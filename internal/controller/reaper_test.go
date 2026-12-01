package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The reaper used to choose what to delete from a tag and a name: every node
// carrying the first default tag whose name no parent wanted. On a tailnet
// where people enrol proxies by hand under the same tag, that is a list of
// other people's nodes. These tests cover the rule that replaced it: the
// reaper acts on what the cluster records as the operator's, and on nothing
// it cannot show to be.
//
// Every test runs the reaper through the client that enforces the shipped
// RBAC, so a pass that needs a verb the manifest does not grant fails here.

// reapErr runs one pass and returns what it logged.
func (w *world) reapErr(rp *Reaper) (*recLog, error) {
	w.t.Helper()
	if rp.Client == nil {
		rp.Client = w.c
	}
	rp.HS, rp.Cfg = w.hs, w.cfg
	l := &recLog{}
	return l, rp.reap(w.ctx, l)
}

func (w *world) reap(rp *Reaper) *recLog {
	w.t.Helper()
	l, err := w.reapErr(rp)
	if err != nil {
		w.t.Fatalf("reap: %v (denied: %v)%s", err, *w.denied, l.dump())
	}
	return l
}

// vanish removes a parent without its finalizer running, the way a parent
// goes when the operator is down and somebody clears the finalizer to get
// rid of it, or when its namespace is force-deleted.
func (w *world) vanish(obj client.Object) {
	w.t.Helper()
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		w.t.Fatal(err)
	}
	obj.SetFinalizers(nil)
	if err := w.admin.Update(w.ctx, obj); err != nil {
		w.t.Fatal(err)
	}
	if err := w.admin.Delete(w.ctx, obj); err != nil {
		w.t.Fatal(err)
	}
}

// exists reports whether obj (by name, in the proxy namespace) is there.
func (w *world) exists(obj client.Object, name string) bool {
	w.t.Helper()
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: name}, obj)
	if err != nil && !apierrors.IsNotFound(err) {
		w.t.Fatal(err)
	}
	return err == nil
}

// keyed is a node that joined with a pre-auth key the test describes.
func keyed(id, name, keyID string, reusable bool, tags ...string) headscale.Node {
	n := node(id, name, name, keyID, tags...)
	n.PreAuthKey.Reusable = reusable
	n.RegisterMethod = "REGISTER_METHOD_AUTH_KEY"
	return n
}

// orphanWorld is a cluster with one live proxy (HTTPRoute "live") and one
// whose Ingress "nas" vanished without its finalizer running. The orphan's
// node was renamed by headscale, as a re-registered node is.
func orphanWorld(t *testing.T) (w *world, liveKey, orphanKey string) {
	t.Helper()
	live := exposedRoute("live", nil, "live.example.com")
	nas := exposedIngress("nas", nil, "nas.example.com")
	w = newWorld(t, live, nas)
	w.mustReconcile(live)
	liveKey = w.joined("1", "live")
	w.mustReconcile(nas)
	orphanKey = w.hs.keys[len(w.hs.keys)-1].ID
	w.hs.nodes = append(w.hs.nodes, node("2", "nas", "nas-1", orphanKey, "tag:svc"))
	w.vanish(nas)
	return w, liveKey, orphanKey
}

// ingressProxyObjects is how many objects an Ingress or HTTPRoute proxy is
// made of: auth-key and state Secrets, Deployment, serve ConfigMap,
// ServiceAccount, Role, RoleBinding.
const ingressProxyObjects = 7

func TestReaperLeavesLiveProxiesAlone(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	ing := exposedIngress("gitlab", nil, "gitlab.example.com")
	svc := egressIn("apps", "ollama")
	w := newWorld(t, route, ing, svc)
	for _, p := range []client.Object{route, ing, svc} {
		w.mustReconcile(p)
	}
	// Each proxy's node, found by the key its Secret records. The route's
	// was renamed by headscale: the old reaper compared names, found no
	// parent wanting "nas-1", and deleted a live proxy's node.
	w.hs.nodes = []headscale.Node{
		node("1", "nas", "nas-1", w.hs.keys[0].ID, "tag:svc"),
		node("2", "gitlab", "gitlab", w.hs.keys[1].ID, "tag:svc"),
		node("3", "egress-apps-ollama", "egress-apps-ollama", w.hs.keys[2].ID, "tag:svc"),
	}

	l := w.reap(&Reaper{ReapUnrecorded: true})

	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted the nodes %v of live proxies", w.hs.deleted)
	}
	for _, proxy := range []string{"nas-mesh", "gitlab-mesh", "egress-apps-ollama"} {
		if w.deployment(proxy) == nil || w.secret(proxy+"-authkey") == nil {
			t.Errorf("live proxy %s was torn down", proxy)
		}
	}
	if len(l.lines) != 0 {
		t.Errorf("a pass with nothing to do logged:%s", l.dump())
	}
	w.noDenials()
}

// F8 on the live tailnet: proxies built by hand share tag:svc with the
// operator's and joined with a pre-auth key, eight of them with one
// reusable key. None of them is the operator's.
func TestReaperNeverReapsNodesItCannotShowToBeItsOwn(t *testing.T) {
	setup := func(t *testing.T) *world {
		live := exposedRoute("live", nil, "live.example.com")
		w := newWorld(t, live)
		w.cfg.AllowedTags = []string{"tag:ai"}
		w.mustReconcile(live)
		w.joined("1", "live")
		w.hs.nodes = append(w.hs.nodes,
			keyed("20", "ollama", "7", true, "tag:ai", "tag:svc"), // hand-built, shared reusable key
			keyed("21", "whisper", "7", true, "tag:svc"),          // another on the same key
			keyed("22", "printer", "8", false, "tag:svc"),         // hand-built, a key of its own
			node("23", "laptop", "laptop", "", "tag:svc"),         // tagged by hand after a login
			keyed("24", "phone", "9", false),                      // key, no tag
			keyed("25", "router", "10", false, "tag:infra"),       // key, somebody else's tag
		)
		return w
	}

	t.Run("by default nothing is removed, and the log says what was left and why", func(t *testing.T) {
		w := setup(t)
		rp := &Reaper{}
		l := w.reap(rp)
		if len(w.hs.deleted) != 0 {
			t.Fatalf("deleted %v", w.hs.deleted)
		}
		if got := l.matching("reusable"); len(got) != 2 {
			t.Errorf("want one line for each node on the reusable key, got:%s", l.dump())
		}
		got := l.matching("REAP_UNRECORDED=true")
		if len(got) != 1 || got[0].value("nodeID") != "22" {
			t.Errorf("want one line naming REAP_UNRECORDED for the unrecorded single-use node 22, got:%s", l.dump())
		}
		if len(l.lines) != 3 {
			t.Errorf("want nothing said about nodes that are plainly not the operator's, got:%s", l.dump())
		}
		// Said once, not every ten minutes.
		if again := w.reap(rp); len(again.lines) != 0 {
			t.Errorf("the second pass repeated itself:%s", again.dump())
		}
		w.noDenials()
	})

	t.Run("REAP_UNRECORDED in a dry run says what it would remove", func(t *testing.T) {
		w := setup(t)
		l := w.reap(&Reaper{ReapUnrecorded: true, DryRun: true})
		if len(w.hs.deleted) != 0 {
			t.Fatalf("a dry run deleted %v", w.hs.deleted)
		}
		got := l.matching("would remove headscale node")
		if len(got) != 1 || got[0].value("nodeID") != "22" {
			t.Errorf("want one would-remove line, for node 22, got:%s", l.dump())
		}
	})

	t.Run("REAP_UNRECORDED removes the single-use node and never the reusable ones", func(t *testing.T) {
		w := setup(t)
		w.reap(&Reaper{ReapUnrecorded: true})
		if !reflect.DeepEqual(w.hs.deleted, []string{"22"}) {
			t.Errorf("deleted %v, want only the unrecorded single-use node 22", w.hs.deleted)
		}
		w.noDenials()
	})
}

// A list that fails must stop the pass. The old reaper took a failed
// HTTPRoute discovery for "there are no routes", which on a cluster where
// every proxy belongs to a route makes all of them look abandoned.
func TestReaperAbortsWhenAnyListFails(t *testing.T) {
	boom := errors.New("etcdserver: request timed out")
	noKind := &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute"}, SearchedVersions: []string{"v1"}}
	isRoutes := func(l client.ObjectList) bool {
		u, ok := l.(*unstructured.UnstructuredList)
		return ok && u.GetKind() == "HTTPRouteList"
	}
	cases := map[string]struct {
		fails func(client.ObjectList) bool
		err   error
		nodes error
	}{
		"Ingresses":                         {fails: func(l client.ObjectList) bool { _, ok := l.(*netv1.IngressList); return ok }, err: boom},
		"HTTPRoutes":                        {fails: isRoutes, err: boom},
		"HTTPRoutes, as an unknown kind":    {fails: isRoutes, err: noKind},
		"Services":                          {fails: func(l client.ObjectList) bool { _, ok := l.(*corev1.ServiceList); return ok }, err: boom},
		"Secrets":                           {fails: func(l client.ObjectList) bool { _, ok := l.(*corev1.SecretList); return ok }, err: boom},
		"Deployments":                       {fails: func(l client.ObjectList) bool { _, ok := l.(*appsv1.DeploymentList); return ok }, err: boom},
		"RoleBindings":                      {fails: func(l client.ObjectList) bool { _, ok := l.(*rbacv1.RoleBindingList); return ok }, err: boom},
		"headscale nodes":                   {nodes: boom},
		"headscale nodes, key rejected":     {nodes: &headscale.APIError{Status: 401, Method: "GET", Path: "/api/v1/node"}},
		"nothing (the fixture is reapable)": {},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, _, _ := orphanWorld(t)
			w.hs.nodes = append(w.hs.nodes, keyed("22", "printer", "8", false, "tag:svc"))
			w.hs.listErr = tc.nodes
			failing := interceptor.NewClient(w.c, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if tc.fails != nil && tc.fails(list) {
						return tc.err
					}
					return c.List(ctx, list, opts...)
				},
			})

			_, err := w.reapErr(&Reaper{Client: failing, ReapUnrecorded: true})

			if tc.fails == nil && tc.nodes == nil {
				if err != nil || len(w.hs.deleted) != 2 || !w.proxyGone("nas-mesh") {
					t.Fatalf("with nothing failing the pass should reap the orphan and the unrecorded node: err %v, deleted %v", err, w.hs.deleted)
				}
				return
			}
			if err == nil {
				t.Errorf("the pass carried on after the list failed")
			}
			if len(w.hs.deleted) != 0 {
				t.Errorf("deleted nodes %v in a pass whose view of the cluster was incomplete", w.hs.deleted)
			}
			if w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil || w.secret("nas-mesh-state") == nil {
				t.Errorf("removed proxy objects in a pass whose view of the cluster was incomplete")
			}
		})
	}
}

// The case the reaper is for: the parent is gone and no finalizer ran. The
// proxy is released as its parent's reconcile would have released it.
func TestReaperReleasesAProxyWhoseParentVanished(t *testing.T) {
	w, _, orphanKey := orphanWorld(t)

	l := w.reap(&Reaper{})

	// By the recorded key, not the name: headscale calls this node "nas-1".
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes %v, want the orphan's node 2 and nothing else", w.hs.deleted)
	}
	if !w.proxyGone("nas-mesh") || w.exists(&corev1.ConfigMap{}, "nas-mesh-serve") ||
		w.exists(&rbacv1.Role{}, "nas-mesh") || w.exists(&rbacv1.RoleBinding{}, "nas-mesh") {
		t.Errorf("the orphaned proxy's objects were left behind")
	}
	if w.deployment("live-mesh") == nil || w.secret("live-mesh-authkey") == nil {
		t.Errorf("the live proxy was torn down")
	}
	if got := l.matching("removed headscale node", "keyID="+orphanKey); len(got) != 1 {
		t.Errorf("want one line for the node removed, got:%s", l.dump())
	}
	if got := l.matching("deleted proxy object"); len(got) != ingressProxyObjects {
		t.Errorf("want one line for each of the %d objects removed, got %d:%s", ingressProxyObjects, len(got), l.dump())
	}
	w.noDenials()

	// Nothing left to do, and nothing to say.
	if again := w.reap(&Reaper{}); len(again.lines) != 0 || len(w.hs.deleted) != 1 {
		t.Errorf("the next pass found more to do:%s", again.dump())
	}
}

func TestReaperDryRunLogsEachRemovalAndRemovesNothing(t *testing.T) {
	w, _, orphanKey := orphanWorld(t)
	rp := &Reaper{DryRun: true}

	for pass := 1; pass <= 2; pass++ {
		l := w.reap(rp)

		if len(w.hs.deleted) != 0 {
			t.Fatalf("a dry run deleted nodes %v", w.hs.deleted)
		}
		if w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil || w.secret("nas-mesh-state") == nil ||
			!w.exists(&corev1.ConfigMap{}, "nas-mesh-serve") || !w.exists(&corev1.ServiceAccount{}, "nas-mesh") ||
			!w.exists(&rbacv1.Role{}, "nas-mesh") || !w.exists(&rbacv1.RoleBinding{}, "nas-mesh") {
			t.Fatalf("a dry run removed proxy objects")
		}
		nodes := l.matching("would remove headscale node")
		if len(nodes) != 1 || nodes[0].value("nodeID") != "2" || nodes[0].value("keyID") != orphanKey {
			t.Errorf("pass %d: want one would-remove line for node 2, got:%s", pass, l.dump())
		}
		objects := l.matching("would delete proxy object")
		if len(objects) != ingressProxyObjects {
			t.Errorf("pass %d: want %d would-delete lines, one per object, got %d:%s", pass, ingressProxyObjects, len(objects), l.dump())
		}
		named := map[string]bool{}
		for _, o := range objects {
			named[o.value("kind").(string)+"/"+o.value("name").(string)] = true
		}
		for _, want := range []string{
			"Secret/nas-mesh-authkey", "Secret/nas-mesh-state", "Deployment/nas-mesh", "ConfigMap/nas-mesh-serve",
			"ServiceAccount/nas-mesh", "Role/nas-mesh", "RoleBinding/nas-mesh",
		} {
			if !named[want] {
				t.Errorf("pass %d: no would-delete line names %s:%s", pass, want, l.dump())
			}
		}
		if len(l.lines) != len(nodes)+len(objects) {
			t.Errorf("pass %d: lines beyond one per node and object:%s", pass, l.dump())
		}
	}
	w.noDenials()
}

// F6 on the live cluster: a ServiceAccount, Role and RoleBinding named
// egress-ollama, labelled for Service coder/ollama, with no Secret, no
// Deployment and no node left. No reconcile will ever look at them: the
// Service is gone, or has neither the annotation nor the finalizer.
func TestReaperRemovesRBACLeftoversOfAnEgressProxy(t *testing.T) {
	gone := &corev1.Service{}
	gone.Namespace, gone.Name = "coder", "ollama"
	spec := legacyEgressProxySpec(gone)
	leftovers := func(cfg Config) []client.Object {
		return []client.Object{
			buildProxyServiceAccount(cfg, spec),
			buildProxyRole(cfg, spec),
			buildProxyRoleBinding(cfg, spec),
		}
	}
	remain := func(w *world) int {
		n := 0
		for _, obj := range []client.Object{&corev1.ServiceAccount{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			if w.exists(obj, "egress-ollama") {
				n++
			}
		}
		return n
	}
	// The Service as it may still be: there, but no longer an egress request.
	unannotated := &corev1.Service{}
	unannotated.Namespace, unannotated.Name = "coder", "ollama"

	for name, parent := range map[string]client.Object{
		"the Service no longer exists":                 nil,
		"the Service no longer carries the annotation": unannotated,
	} {
		t.Run(name, func(t *testing.T) {
			live := exposedRoute("live", nil, "live.example.com")
			objs := []client.Object{live}
			if parent != nil {
				objs = append(objs, parent.DeepCopyObject().(client.Object))
			}
			rbac := loadShippedRBAC(t)
			cfg := cleanupCfg()
			cfg.Namespace = rbac.proxyNamespace(t)
			w := newWorld(t, append(objs, leftovers(cfg)...)...)
			w.mustReconcile(live)
			w.joined("1", "live")
			// A person's node that happens to have the leftover's name. With
			// no key id recorded there is nothing to tie it to the proxy.
			w.hs.nodes = append(w.hs.nodes, keyed("9", "egress-ollama", "55", false, "tag:svc"))

			l := w.reap(&Reaper{DryRun: true})
			if remain(w) != 3 {
				t.Fatalf("a dry run removed %d of the leftovers", 3-remain(w))
			}
			would := l.matching("would delete proxy object", "name=egress-ollama", "parent=Service coder/ollama")
			if len(would) != 3 {
				t.Errorf("want three would-delete lines, one per leftover, got:%s", l.dump())
			}
			if got := l.matching("would remove headscale node"); len(got) != 0 {
				t.Errorf("a node was put up for removal on the strength of its name:%s", l.dump())
			}

			l = w.reap(&Reaper{})
			if remain(w) != 0 {
				t.Errorf("%d of the leftovers remain:%s", remain(w), l.dump())
			}
			if got := l.matching("deleted proxy object"); len(got) != 3 {
				t.Errorf("want three deleted lines, got:%s", l.dump())
			}
			if len(w.hs.deleted) != 0 {
				t.Errorf("deleted nodes %v; nothing recorded a node for these leftovers", w.hs.deleted)
			}
			if w.deployment("live-mesh") == nil {
				t.Errorf("the live proxy was torn down")
			}
			w.noDenials()
		})
	}
}

// F5 on the live cluster: the proxies passed from an Ingress to an HTTPRoute
// before pod templates stopped carrying parent labels. Their Deployments say
// HTTPRoute; their pod templates, and so their ReplicaSets and Pods, still
// say Ingress. The Ingress is gone. Reading that label as an owner would
// find an owner that no longer exists and tear a live proxy down.
func TestStaleParentLabelOnThePodTemplateIsNotAnOwner(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	w.mustReconcile(route)
	w.joined("1", "nas")

	stale := map[string]string{LabelParentKind: "Ingress", LabelParentNamespace: "apps", LabelParentName: "nas-old"}
	dep := w.deployment("nas-mesh")
	for k, v := range stale {
		dep.Spec.Template.Labels[k] = v
	}
	if err := w.admin.Update(w.ctx, dep); err != nil {
		t.Fatal(err)
	}
	if got := w.deployment("nas-mesh").Labels[LabelParentKind]; got != "HTTPRoute" {
		t.Fatalf("fixture: Deployment metadata says %q", got)
	}
	template := w.deployment("nas-mesh").Spec.Template

	// The reaper, with deleting switched on.
	l := w.reap(&Reaper{ReapUnrecorded: true})
	if len(w.hs.deleted) != 0 || w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil {
		t.Fatalf("the proxy was torn down on the strength of a pod template label: nodes %v%s", w.hs.deleted, l.dump())
	}
	if len(l.lines) != 0 {
		t.Errorf("the reaper found something to say about a healthy proxy:%s", l.dump())
	}
	w.wantOwner("nas-mesh", "HTTPRoute apps/nas")

	// The reconcile: no second owner, no handover, and no restart. Putting
	// the label right by itself would restart the pod for tidiness.
	w.mustReconcile(route)
	w.wantOwner("nas-mesh", "HTTPRoute apps/nas")
	if !reflect.DeepEqual(w.deployment("nas-mesh").Spec.Template, template) {
		t.Errorf("the pod template changed, which restarts the proxy:\n got %v\nwant %v",
			w.deployment("nas-mesh").Spec.Template.Labels, template.Labels)
	}
	if len(w.hs.keys) != 1 || len(w.hs.deleted) != 0 {
		t.Errorf("the reconcile minted or deleted: %d keys, deleted %v", len(w.hs.keys), w.hs.deleted)
	}
	w.noDenials()
}

// When the template changes for another reason the pod restarts anyway, and
// the stale labels go in that same update: one restart, not two.
func TestStaleTemplateLabelsAreDroppedInTheUpdateThatRestartsThePod(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	w.mustReconcile(route)

	// As a build before the restricted security context left it.
	dep := w.deployment("nas-mesh")
	dep.Spec.Template.Labels[LabelParentKind] = "Ingress"
	dep.Spec.Template.Labels[LabelParentNamespace] = "apps"
	dep.Spec.Template.Labels[LabelParentName] = "nas-old"
	dep.Spec.Template.Spec.SecurityContext = nil
	dep.Spec.Template.Spec.Containers[0].SecurityContext = nil
	if err := w.admin.Update(w.ctx, dep); err != nil {
		t.Fatal(err)
	}
	before := dep.ResourceVersion

	updates := 0
	counting := interceptor.NewClient(w.c, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*appsv1.Deployment); ok {
				updates++
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	r := &HTTPRouteReconciler{Client: counting, HS: w.hs, Cfg: w.cfg, Recorder: w.events}
	if _, err := r.Reconcile(w.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
		t.Fatal(err)
	}

	got := w.deployment("nas-mesh")
	if got.ResourceVersion == before || updates != 1 {
		t.Fatalf("the Deployment was written %d times, want once", updates)
	}
	if got.Spec.Template.Spec.SecurityContext == nil {
		t.Errorf("the security context was not applied")
	}
	want := httpRouteProxySpec(route, "nas").podLabels()
	if !reflect.DeepEqual(got.Spec.Template.Labels, want) {
		t.Errorf("pod template labels = %v, want %v with no parent labels", got.Spec.Template.Labels, want)
	}
	if got.Labels[LabelParentKind] != "HTTPRoute" {
		t.Errorf("Deployment metadata says %q", got.Labels[LabelParentKind])
	}

	// And then it is settled: the next reconcile changes nothing.
	template := got.Spec.Template
	w.mustReconcile(route)
	if !reflect.DeepEqual(w.deployment("nas-mesh").Spec.Template, template) {
		t.Errorf("the pod template changed again on the next reconcile")
	}
}

// A proxy enrolled under an allowed tag override does not carry the default
// tag. The old reaper looked only at nodes with the first default tag, so
// such a proxy's node was never cleaned up.
func TestReaperReleasesAProxyEnrolledUnderATagOverride(t *testing.T) {
	live := exposedRoute("live", nil, "live.example.com")
	web := exposedIngress("web", map[string]string{AnnTags: "tag:web"}, "web.example.com")
	w := newWorld(t, live, web)
	w.cfg.AllowedTags = []string{"tag:web"}
	w.mustReconcile(live)
	w.joined("1", "live")
	w.mustReconcile(web)
	w.hs.nodes = append(w.hs.nodes, node("2", "web", "web", w.hs.keys[1].ID, "tag:web"))
	w.vanish(web)

	w.reap(&Reaper{})

	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) || !w.proxyGone("web-mesh") {
		t.Errorf("deleted nodes %v; want the tag:web proxy's node 2 removed and its objects gone", w.hs.deleted)
	}
	w.noDenials()
}

// The invariant the reaper has always had. If every list comes back empty
// because of a problem, every proxy looks abandoned at once.
func TestReaperSkipsWhenNothingAtAllIsExposed(t *testing.T) {
	nas := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, nas)
	w.mustReconcile(nas)
	w.joined("2", "nas")
	w.hs.nodes = append(w.hs.nodes, keyed("22", "printer", "8", false, "tag:svc"))
	w.vanish(nas)

	l := w.reap(&Reaper{ReapUnrecorded: true})

	if len(w.hs.deleted) != 0 || w.deployment("nas-mesh") == nil {
		t.Errorf("acted with no exposed parent in the cluster: deleted %v", w.hs.deleted)
	}
	if got := l.matching("skipping reap"); len(got) != 1 {
		t.Errorf("want one line saying the pass was skipped, got:%s", l.dump())
	}

	// With no managed tag there is nothing to recognise a node by either.
	w.cfg.Tags = []string{""}
	l = w.reap(&Reaper{ReapUnrecorded: true})
	if len(w.hs.deleted) != 0 || len(l.matching("no managed tag")) != 1 {
		t.Errorf("acted with no managed tag: deleted %v%s", w.hs.deleted, l.dump())
	}
}

// Two Ingresses publish one hostname; the one that owned the proxy vanishes.
// The release path passes the proxy to the other, and so does the reaper.
func TestReaperPassesAnOrphanedProxyToAnotherClaimant(t *testing.T) {
	first := exposedIngress("nas", nil, "nas.example.com")
	second := exposedIngress("nas-paths", nil, "nas.example.com")
	w := newWorld(t, first, second)
	w.mustReconcile(first)
	w.joined("2", "nas")
	w.mustReconcile(second)
	w.wantOwner("nas-mesh", "Ingress apps/nas")
	w.vanish(first)

	dry := w.reap(&Reaper{DryRun: true})
	w.wantOwner("nas-mesh", "Ingress apps/nas")
	if got := dry.matching("would pass the proxy on", "to=Ingress apps/nas-paths"); len(got) != 1 || len(dry.lines) != 1 {
		t.Errorf("want one line saying the proxy would be passed on, got:%s", dry.dump())
	}

	l := w.reap(&Reaper{})
	w.wantOwner("nas-mesh", "Ingress apps/nas-paths")
	if len(w.hs.deleted) != 0 || w.deployment("nas-mesh") == nil {
		t.Errorf("a proxy another parent still publishes was torn down: deleted %v", w.hs.deleted)
	}
	if got := l.matching("passed the proxy on"); len(got) != 1 {
		t.Errorf("want one line saying the proxy was passed on, got:%s", l.dump())
	}
	w.noDenials()
}

// The key id shows the operator enrolled the node. If it now carries none of
// the operator's tags, somebody has made something else of it.
func TestReaperLeavesAProxyWhoseNodeWasRetagged(t *testing.T) {
	w, _, _ := orphanWorld(t)
	w.hs.nodes[1].Tags = []string{"tag:infra"}

	l := w.reap(&Reaper{})

	if len(w.hs.deleted) != 0 || w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil {
		t.Errorf("removed a node that carries no managed tag, or its proxy: deleted %v", w.hs.deleted)
	}
	if got := l.matching("left alone", "tag:infra"); len(got) != 1 {
		t.Errorf("want one line saying why it was left, got:%s", l.dump())
	}
}

// Every proxy enrolled before key ids were recorded has a node that looks
// unrecorded: tagged, single-use key, no Secret naming that key. With
// REAP_UNRECORDED on, the reaper must not take those for strays.
func TestReaperLeavesTheNodeOfAProxyEnrolledBeforeKeyIDs(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	spec := httpRouteProxySpec(route, "nas")
	w := newWorld(t, route, authKeySecret(cfg, spec, ""), buildStateSecret(cfg, spec))
	w.hs.nodes = []headscale.Node{
		keyed("2", "nas", "5", false, "tag:svc"),
		keyed("22", "printer", "8", false, "tag:svc"),
	}
	// headscale renamed this one; the name it asked for is still the host's.
	w.hs.nodes[0].GivenName = "nas-1"

	l := w.reap(&Reaper{ReapUnrecorded: true})

	if !reflect.DeepEqual(w.hs.deleted, []string{"22"}) {
		t.Errorf("deleted %v, want only the stray 22; node 2 belongs to the proxy nas-mesh", w.hs.deleted)
	}
	if got := l.matching("left alone", "proxy=nas-mesh"); len(got) != 1 || got[0].value("nodeID") != "2" {
		t.Errorf("want one line saying node 2 was taken to be the proxy's, got:%s", l.dump())
	}
}

// The same proxy once its parent is gone: its objects go, but no key id
// names its node, and the reaper does not delete on a name.
func TestReaperRemovesAnUnrecordedProxyButNotANodeByName(t *testing.T) {
	live := exposedRoute("live", nil, "live.example.com")
	gone := exposedIngress("nas", nil, "nas.example.com")
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	spec := ingressProxySpec(gone, "nas")
	w := newWorld(t, live, authKeySecret(cfg, spec, ""), buildStateSecret(cfg, spec),
		buildIngressDeployment(cfg, spec, spec.authKeySecretName()))
	w.mustReconcile(live)
	w.joined("1", "live")
	w.hs.nodes = append(w.hs.nodes, keyed("2", "nas", "5", false, "tag:svc"))

	w.reap(&Reaper{})

	if !w.proxyGone("nas-mesh") {
		t.Errorf("the abandoned proxy's objects were left behind")
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted %v on a name match", w.hs.deleted)
	}
	// Now nothing is left that the node could belong to. It is still not
	// removed unless the operator's owner has asked for that.
	l := w.reap(&Reaper{})
	if len(w.hs.deleted) != 0 || len(l.matching("REAP_UNRECORDED=true")) != 1 {
		t.Errorf("deleted %v; want the node left and reported:%s", w.hs.deleted, l.dump())
	}
	w.noDenials()
}

// With WATCH_HTTPROUTES off the operator has not been asked about routes,
// so it cannot say that one is gone.
func TestReaperLeavesRouteProxiesWhenRoutesAreNotWatched(t *testing.T) {
	live := exposedIngress("live", nil, "live.example.com")
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, live, route)
	w.mustReconcile(live)
	w.joined("1", "live")
	w.mustReconcile(route)
	w.joined("2", "nas")
	w.vanish(route)

	listedRoutes := false
	watching := interceptor.NewClient(w.c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if u, ok := list.(*unstructured.UnstructuredList); ok && strings.HasPrefix(u.GetKind(), "HTTPRoute") {
				listedRoutes = true
			}
			return c.List(ctx, list, opts...)
		},
	})
	l, err := w.reapErr(&Reaper{Client: watching, SkipHTTPRoutes: true})
	if err != nil {
		t.Fatal(err)
	}

	if listedRoutes {
		t.Errorf("listed HTTPRoutes although they are not watched")
	}
	if len(w.hs.deleted) != 0 || w.deployment("nas-mesh") == nil {
		t.Errorf("tore down a route's proxy without being able to see routes: deleted %v", w.hs.deleted)
	}
	if got := l.matching("left alone", "parent=HTTPRoute apps/nas"); len(got) != 1 {
		t.Errorf("want one line saying why it was left, got:%s", l.dump())
	}
}

// Deleting a node that is already gone is the wanted end state; any other
// failure is reported and the pass goes on to whatever else it found.
func TestReaperNodeDeleteFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		wantErr bool
	}{
		"404 on delete is success":     {err: &headscale.APIError{Status: 404}},
		"500 on delete fails the pass": {err: &headscale.APIError{Status: 500}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, _ := orphanWorld(t)
			w.hs.nodes = append(w.hs.nodes, keyed("22", "printer", "8", false, "tag:svc"))
			w.hs.deleteErr = tc.err

			_, err := w.reapErr(&Reaper{ReapUnrecorded: true})

			if (err != nil) != tc.wantErr {
				t.Errorf("reap error = %v, wantErr %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(w.hs.deleted, []string{"2", "22"}) {
				t.Errorf("delete attempts = %v, want both nodes tried", w.hs.deleted)
			}
			// The node could not be removed, so the record of which node it
			// is must still be there for the next pass.
			if tc.wantErr && w.secret("nas-mesh-authkey") == nil {
				t.Errorf("the auth-key Secret was deleted although its node could not be")
			}
		})
	}
}

// A pass that cannot finish must end, and say so. A read through the cache
// waits for an informer to sync, and one that RBAC refuses never does: the
// reaper used to sit in its first pass for the life of the pod, and nothing
// in the log told that from a reaper with nothing to do.
func TestReaperPassHasADeadlineAndSaysWhenItStartsAndEnds(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	w.mustReconcile(route)

	// The read that never returns: it waits, as a cache read does, for as
	// long as its context lets it.
	stuck := interceptor.NewClient(w.c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*corev1.PersistentVolumeClaimList); ok {
				<-ctx.Done()
				return ctx.Err()
			}
			return c.List(ctx, list, opts...)
		},
	})
	rp := &Reaper{Client: stuck, HS: w.hs, Cfg: w.cfg, PassTimeout: 50 * time.Millisecond}
	l := &recLog{}
	done := make(chan struct{})
	go func() { rp.pass(w.ctx, l); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass did not end at its timeout")
	}

	if len(l.matching("reap pass started")) != 1 || len(l.matching("reap pass finished")) != 1 {
		t.Errorf("want one line at the start of the pass and one at the end:%s", l.dump())
	}
	if len(l.matching("gave up at its timeout", "list and watch")) != 1 {
		t.Errorf("the timeout was not reported with what usually causes it:%s", l.dump())
	}

	// A pass that goes through says the same two things and nothing alarming.
	rp = &Reaper{Client: w.c, HS: w.hs, Cfg: w.cfg}
	l = &recLog{}
	rp.pass(w.ctx, l)
	if len(l.matching("reap pass started")) != 1 || len(l.matching("reap pass finished")) != 1 || len(l.matching("failed")) != 0 {
		t.Errorf("an ordinary pass should log its start and its end, and no failure:%s", l.dump())
	}
	w.noDenials()
}

// The timeout is never longer than the gap to the next pass.
func TestReaperPassTimeoutFitsInsideTheInterval(t *testing.T) {
	for _, tc := range []struct{ set, every, want time.Duration }{
		{0, 10 * time.Minute, defaultPassTimeout},
		{0, 30 * time.Second, 30 * time.Second},
		{5 * time.Second, 10 * time.Minute, 5 * time.Second},
	} {
		rp := &Reaper{PassTimeout: tc.set, Cfg: Config{ResyncInterval: tc.every}}
		if got := rp.passTimeout(); got != tc.want {
			t.Errorf("PassTimeout %v with a pass every %v: timeout %v, want %v", tc.set, tc.every, got, tc.want)
		}
	}
}

// A proxy enrolled while a pass is under way. Its Secret is written before
// its node can exist, so reading the nodes first and the Secrets after
// means every node that was seen has its Secret in view. Read the other way
// round, a node that joined between the two reads had no record yet, looked
// unrecorded, and with REAP_UNRECORDED was deleted minutes into its life.
func TestReaperDoesNotTakeAProxyThatJoinsMidPassForUnrecorded(t *testing.T) {
	live := exposedRoute("live", nil, "live.example.com")
	w := newWorld(t, live)
	w.mustReconcile(live)
	w.joined("1", "live")

	// Between the pass's read of the nodes and its read of the Secrets,
	// whichever comes first, a new route is enrolled and its pod joins.
	fresh := exposedRoute("fresh", nil, "fresh.example.com")
	reads := 0
	between := func() {
		if reads++; reads != 2 {
			return
		}
		if err := w.admin.Create(w.ctx, fresh); err != nil {
			t.Fatal(err)
		}
		// Enrolled through the unwrapped client: this is the route's own
		// reconcile, not part of the pass.
		w.mustReconcile(fresh)
		w.joined("2", "fresh")
	}
	plain := w.c
	w.hs.onNodeList = between
	watching := interceptor.NewClient(plain, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*corev1.SecretList); ok {
				lo := &client.ListOptions{}
				lo.ApplyOptions(opts)
				if lo.LabelSelector == nil {
					between()
				}
			}
			return c.List(ctx, list, opts...)
		},
	})

	w.reap(&Reaper{Client: watching, ReapUnrecorded: true})

	if reads < 2 {
		t.Fatalf("the pass made %d of the two reads the test stages a join between", reads)
	}
	w.wantNothingDeleted()
	if !w.hs.hasNode("2") {
		t.Errorf("the node of a proxy that joined during the pass was removed as unrecorded")
	}
	w.noDenials()
}
