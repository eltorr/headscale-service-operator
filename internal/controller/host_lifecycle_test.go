package controller

import (
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover a host that a live parent stops naming. Reconcile used
// to look only at the hosts a parent has now, so a proxy for a host it had
// before stayed published on the tailnet -- pod, Secrets and node -- for as
// long as the parent lived, and after it was deleted too.

// setHosts rewrites a parent's hostnames the way an edit to it would.
func (w *world) setHosts(obj client.Object, hosts ...string) {
	w.t.Helper()
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		w.t.Fatal(err)
	}
	switch p := obj.(type) {
	case *netv1.Ingress:
		p.Spec.Rules = nil
		for _, h := range hosts {
			p.Spec.Rules = append(p.Spec.Rules, netv1.IngressRule{Host: h})
		}
	case *unstructured.Unstructured:
		list := make([]any, 0, len(hosts))
		for _, h := range hosts {
			list = append(list, h)
		}
		if err := unstructured.SetNestedSlice(p.Object, list, "spec", "hostnames"); err != nil {
			w.t.Fatal(err)
		}
	default:
		w.t.Fatalf("cannot set hosts on %T", obj)
	}
	if err := w.admin.Update(w.ctx, obj); err != nil {
		w.t.Fatal(err)
	}
}

// proxyGone reports whether nothing of a proxy is left in the proxy namespace.
func (w *world) proxyGone(proxy string) bool {
	w.t.Helper()
	if w.deployment(proxy) != nil || w.secret(proxy+"-authkey") != nil || w.secret(proxy+"-state") != nil {
		return false
	}
	var sa corev1.ServiceAccount
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: proxy}, &sa)
	return client.IgnoreNotFound(err) == nil && err != nil
}

func hostParents() map[string]func(name string, hosts ...string) client.Object {
	return map[string]func(string, ...string) client.Object{
		"Ingress":   func(name string, hosts ...string) client.Object { return exposedIngress(name, nil, hosts...) },
		"HTTPRoute": func(name string, hosts ...string) client.Object { return exposedRoute(name, nil, hosts...) },
	}
}

func TestRenamedHostIsTornDown(t *testing.T) {
	for kind, parent := range hostParents() {
		t.Run(kind, func(t *testing.T) {
			p := parent("app", "old.example.com")
			w := newWorld(t, p)
			w.mustReconcile(p)
			w.joined("2", "old")

			w.setHosts(p, "new.example.com")
			res := w.mustReconcile(p)

			if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
				t.Errorf("deleted nodes = %v, want the old host's [2]", w.hs.deleted)
			}
			if !w.proxyGone("old-mesh") {
				t.Errorf("the proxy for the old host is still there")
			}
			if w.deployment("new-mesh") == nil {
				t.Errorf("the new host got no proxy")
			}
			if len(w.hs.keys) != 2 {
				t.Errorf("minted %d keys, want one for each host over time", len(w.hs.keys))
			}
			if res.RequeueAfter != w.cfg.ResyncInterval {
				t.Errorf("requeue after %v, want the ordinary resync", res.RequeueAfter)
			}
			w.noDenials()
		})
	}
}

func TestHostDroppedFromParentIsTornDownAndTheRestKept(t *testing.T) {
	for kind, parent := range hostParents() {
		t.Run(kind, func(t *testing.T) {
			p := parent("gitlab", "gitlab.example.com", "registry.example.com")
			w := newWorld(t, p)
			w.mustReconcile(p)
			w.hs.nodes = []headscale.Node{
				node("2", "gitlab", "gitlab", w.hs.keys[0].ID, "tag:svc"),
				node("3", "registry", "registry", w.hs.keys[1].ID, "tag:svc"),
			}

			w.setHosts(p, "gitlab.example.com")
			w.mustReconcile(p)

			if !reflect.DeepEqual(w.hs.deleted, []string{"3"}) {
				t.Errorf("deleted nodes = %v, want only the dropped host's [3]", w.hs.deleted)
			}
			if !w.proxyGone("registry-mesh") {
				t.Errorf("the dropped host's proxy is still there")
			}
			if w.deployment("gitlab-mesh") == nil || w.secret("gitlab-mesh-authkey") == nil {
				t.Errorf("the host that stayed lost its proxy")
			}
			if len(w.hs.keys) != 2 {
				t.Errorf("minted %d keys, want no new one", len(w.hs.keys))
			}
			w.noDenials()
		})
	}
}

// Proxies stranded by a rename before this was fixed are still labelled for
// their parent. Deleting the parent has to find them by that, since the
// parent no longer names the host.
func TestDeletingParentCleansHostRenamedEarlier(t *testing.T) {
	for kind, parent := range hostParents() {
		t.Run(kind, func(t *testing.T) {
			p := parent("app", "old.example.com")
			w := newWorld(t, p)
			w.mustReconcile(p)
			w.joined("2", "old")

			// What the unfixed operator left behind: the parent renamed, the
			// new host enrolled, the old one never looked at again.
			w.setHosts(p, "new.example.com")
			spec := proxySpec{name: "new-mesh", hostname: "new"}
			spec.parentKind, spec.parentNamespace, spec.parentName = kind, "apps", "app"
			for _, obj := range []client.Object{
				authKeySecret(w.cfg, spec, "77"),
				buildStateSecret(w.cfg, spec),
				buildProxyServiceAccount(w.cfg, spec),
				buildProxyRole(w.cfg, spec),
				buildProxyRoleBinding(w.cfg, spec),
				buildServeConfig(w.cfg, spec),
				buildIngressDeployment(w.cfg, spec, spec.authKeySecretName()),
				// From the volume-backed layout; carries no host.
				&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
					Name: "stale-state", Namespace: w.cfg.Namespace,
					Labels: parentLabels(kind, "apps", "app"),
				}},
			} {
				if err := w.admin.Create(w.ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			w.hs.nodes = append(w.hs.nodes, node("3", "new", "new", "77", "tag:svc"))

			res := w.remove(p)

			if !w.gone(p) {
				t.Errorf("the parent is still held by its finalizer (requeue %v)", res.RequeueAfter)
			}
			if got := append([]string(nil), w.hs.deleted...); len(got) != 2 || !(got[0] != got[1] && (got[0] == "2" || got[0] == "3") && (got[1] == "2" || got[1] == "3")) {
				t.Errorf("deleted nodes = %v, want both 2 (the earlier host) and 3", w.hs.deleted)
			}
			if !w.proxyGone("old-mesh") || !w.proxyGone("new-mesh") {
				t.Errorf("a proxy outlived its parent")
			}
			var pvc corev1.PersistentVolumeClaim
			if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: "stale-state"}, &pvc); client.IgnoreNotFound(err) != nil || err == nil {
				t.Errorf("a child with no host label outlived its parent (get: %v)", err)
			}
			w.noDenials()
		})
	}
}

// The claimant rule holds for a rename as it does for a deletion: a host the
// owner stops naming passes to another route that still publishes it.
func TestRenamedHostStillClaimedIsPassedOn(t *testing.T) {
	first := exposedRoute("app-ui", nil, "app.example.com")
	second := exposedRoute("app-api", nil, "app.example.com")
	w := newWorld(t, first, second)
	w.mustReconcile(first)
	w.joined("2", "app")
	w.mustReconcile(second)
	template := w.deployment("app-mesh").Spec.Template

	w.setHosts(first, "other.example.com")
	w.mustReconcile(first)

	if len(w.hs.deleted) != 0 {
		t.Fatalf("deleted nodes %v while another route still publishes the hostname", w.hs.deleted)
	}
	w.wantOwner("app-mesh", "HTTPRoute apps/app-api")
	if !reflect.DeepEqual(w.deployment("app-mesh").Spec.Template, template) {
		t.Errorf("the pod template changed on the way to the next claimant")
	}
	w.wantOwner("other-mesh", "HTTPRoute apps/app-ui")

	// The route it passed to is now the last claimant.
	w.remove(second)
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes = %v, want [2]", w.hs.deleted)
	}
	w.noDenials()
}

// A parent refused for the old name publishes a different hostname. After
// the rename the owner no longer says which hostname the proxy was for; the
// record on the proxy does, and the refused parent must not inherit a node
// that was minted with another parent's tags.
func TestRenamedHostIsNotPassedToAParentThatWasRefused(t *testing.T) {
	owner := exposedIngress("old", nil, "old.example.com")
	refused := exposedIngress("old-staging", map[string]string{AnnTags: "tag:staging"}, "old.staging.example.com")
	w := newWorld(t, owner, refused)
	// These parents ask for a tag of their own, which the owner has allowed.
	w.cfg.AllowedTags = []string{"tag:staging"}
	w.mustReconcile(owner)
	w.joined("2", "old")
	if _, err := w.reconcile(refused); err == nil {
		t.Fatalf("the colliding parent was not refused")
	}

	w.setHosts(owner, "new.example.com")
	w.mustReconcile(owner)

	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Fatalf("deleted nodes = %v, want [2]: the proxy must be torn down, not inherited", w.hs.deleted)
	}
	w.mustReconcile(refused)
	w.wantOwner("old-mesh", "Ingress apps/old-staging")
	if got := w.hs.keys[len(w.hs.keys)-1].ACLTags; !reflect.DeepEqual(got, []string{"tag:staging"}) {
		t.Errorf("the new owner's key carries tags %v, want its own", got)
	}
	w.noDenials()
}

// A headscale that cannot be reached must not lose the record of the old
// host's node, and must not hold up the host the parent names now.
func TestRenamedHostTeardownIsRetriedWhenHeadscaleFails(t *testing.T) {
	p := exposedIngress("app", nil, "old.example.com")
	w := newWorld(t, p)
	w.mustReconcile(p)
	w.joined("2", "old")
	w.hs.deleteErr = &headscale.APIError{Status: 500, Method: "DELETE", Path: "/api/v1/node/2"}

	w.setHosts(p, "new.example.com")
	res := w.mustReconcile(p)

	if res.RequeueAfter != time.Minute {
		t.Errorf("requeue after %v, want a retry in a minute", res.RequeueAfter)
	}
	if w.secret("old-mesh-authkey") == nil {
		t.Errorf("the auth-key Secret, the record of which node to delete, was removed before the node")
	}
	if w.deployment("new-mesh") == nil {
		t.Errorf("the new host was held up by the old one's teardown")
	}

	w.hs.deleteErr = nil
	w.mustReconcile(p)
	if !w.hs.hasNode("2") && w.proxyGone("old-mesh") {
		return
	}
	t.Errorf("the retry did not finish the teardown (node still there: %v)", w.hs.hasNode("2"))
}

// An egress Service has one proxy, but it is found the same way.
func TestEgressDeletionCleansByParent(t *testing.T) {
	svc := egressIn("apps", "ollama")
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	w.joined("2", "egress-apps-ollama")

	w.remove(svc)

	if !w.gone(svc) {
		t.Errorf("the Service is still held by its finalizer")
	}
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes = %v, want [2]", w.hs.deleted)
	}
	if !w.proxyGone("egress-apps-ollama") {
		t.Errorf("the egress proxy outlived its Service")
	}
	w.noDenials()
}

// The parent waiting for a name can be reconciled before the parent that
// just dropped it. The outcome must be the same either way round.
func TestRefusedParentArrivingBeforeTheOwnersReconcileStillEnrolsAfresh(t *testing.T) {
	owner := exposedIngress("old", nil, "old.example.com")
	refused := exposedIngress("old-staging", map[string]string{AnnTags: "tag:staging"}, "old.staging.example.com")
	w := newWorld(t, owner, refused)
	// These parents ask for a tag of their own, which the owner has allowed.
	w.cfg.AllowedTags = []string{"tag:staging"}
	w.mustReconcile(owner)
	w.joined("2", "old")
	if _, err := w.reconcile(refused); err == nil {
		t.Fatalf("the colliding parent was not refused")
	}

	w.setHosts(owner, "new.example.com")
	w.mustReconcile(refused)

	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Fatalf("deleted nodes = %v, want [2]: the old owner's node must not be inherited", w.hs.deleted)
	}
	w.wantOwner("old-mesh", "Ingress apps/old-staging")
	if got := w.hs.keys[len(w.hs.keys)-1].ACLTags; !reflect.DeepEqual(got, []string{"tag:staging"}) {
		t.Errorf("the new owner's key carries tags %v, want its own", got)
	}

	// The old owner, reconciled afterwards, finds nothing left to remove and
	// leaves the new owner's proxy alone.
	w.mustReconcile(owner)
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes = %v after the old owner's reconcile, want still [2]", w.hs.deleted)
	}
	w.wantOwner("old-mesh", "Ingress apps/old-staging")
	w.noDenials()
}

// A parent removed without its finalizer running leaves a proxy labelled for
// nothing. The name must not be blocked for good.
func TestProxyLeftByAVanishedParent(t *testing.T) {
	vanished := exposedIngress("gone", nil, "app.example.com")
	leftover := func(cfg Config, recorded bool) []client.Object {
		spec := ingressProxySpec(vanished, "app")
		secret := authKeySecret(cfg, spec, "41")
		if recorded {
			recordHostnames(secret, spec.hostnames)
		}
		state := buildStateSecret(cfg, spec)
		state.Data = map[string][]byte{"_machinekey": []byte("node-identity")}
		return []client.Object{
			secret, state,
			buildProxyServiceAccount(cfg, spec),
			buildProxyRole(cfg, spec),
			buildProxyRoleBinding(cfg, spec),
			buildServeConfig(cfg, spec),
			buildIngressDeployment(cfg, spec, spec.authKeySecretName()),
		}
	}
	cases := []struct {
		name      string
		recorded  bool
		hostname  string
		wantAdopt bool
	}{
		{"same hostname: carried on in place", true, "app.example.com", true},
		// Written before hostnames were recorded: nothing says otherwise, so
		// it is adopted, as it always was.
		{"no hostname recorded: carried on in place", false, "app.staging.example.com", true},
		{"another hostname: torn down and enrolled afresh", true, "app.staging.example.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newcomer := exposedRoute("app", nil, tc.hostname)
			w := newWorld(t, append(leftover(cleanupCfg(), tc.recorded), newcomer)...)
			w.hs.nodes = []headscale.Node{node("2", "app", "app", "41", "tag:svc")}

			w.mustReconcile(newcomer)

			w.wantOwner("app-mesh", "HTTPRoute apps/app")
			state := string(w.secret("app-mesh-state").Data["_machinekey"])
			if tc.wantAdopt {
				if len(w.hs.deleted) != 0 || len(w.hs.keys) != 0 || state != "node-identity" {
					t.Errorf("deleted %v, minted %d keys, state %q; want the proxy carried on untouched", w.hs.deleted, len(w.hs.keys), state)
				}
			} else {
				if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) || len(w.hs.keys) != 1 || state != "" {
					t.Errorf("deleted %v, minted %d keys, state %q; want the old node gone and a fresh enrolment", w.hs.deleted, len(w.hs.keys), state)
				}
			}
			w.noDenials()
		})
	}
}

// An HTTPRoute takes a proxy over from its Ingress one object at a time,
// auth-key Secret first. If the Ingress is deleted while the rest still carry
// its labels, cleaning up "everything labelled for the Ingress" would delete
// the state Secret out from under the route.
func TestIngressDeletedMidHandoffDeletesNothingOfTheRoutes(t *testing.T) {
	ing := exposedIngress("app", nil, "app.example.com")
	hr := exposedRoute("app", nil, "app.example.com")
	w := newWorld(t, ing, hr)
	w.mustReconcile(ing)
	w.joined("2", "app")
	state := w.secret("app-mesh-state")
	state.Data = map[string][]byte{"_machinekey": []byte("node-identity")}
	if err := w.admin.Update(w.ctx, state); err != nil {
		t.Fatal(err)
	}
	// The route's reconcile got as far as the auth-key Secret.
	secret := w.secret("app-mesh-authkey")
	setLabels(secret, httpRouteProxySpec(hr, "app").labels())
	if err := w.admin.Update(w.ctx, secret); err != nil {
		t.Fatal(err)
	}

	w.remove(ing)

	if !w.gone(ing) {
		t.Errorf("the Ingress is still held by its finalizer")
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes %v", w.hs.deleted)
	}
	if w.deployment("app-mesh") == nil {
		t.Fatalf("the Deployment was deleted with the Ingress")
	}
	if got := string(w.secret("app-mesh-state").Data["_machinekey"]); got != "node-identity" {
		t.Errorf("node state lost: %q", got)
	}
	w.wantOwner("app-mesh", "HTTPRoute apps/app")
	w.noDenials()
}
