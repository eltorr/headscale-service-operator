package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover who a proxy belongs to. A proxy is named after the first
// DNS label of a hostname, so two parents can arrive at the same name; when
// they do, one proxy, one key and one tailnet node must never end up serving
// both by accident, and deleting one parent must never take the other's node.
//
// Everything here runs through the RBAC-enforcing client, so the new paths
// are also shown to work with only what config/deploy.yaml grants.

// world is one fake cluster and one fake headscale, with the three
// reconcilers wired to them the way cmd/main.go wires the real ones.
type world struct {
	t      *testing.T
	ctx    context.Context
	cfg    Config
	c      client.WithWatch
	admin  client.WithWatch
	denied *[]string
	hs     *fakeHeadscale
	events *record.FakeRecorder
	// states is the Events set aside by drainEvents: a device entering
	// Pending or Joined.
	states []string
}

func newWorld(t *testing.T, objs ...client.Object) *world {
	t.Helper()
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	c, admin, denied := rbac.enforcing(t, testScheme(t), objs...)
	return &world{
		t: t, ctx: context.Background(), cfg: cfg,
		c: c, admin: admin, denied: denied,
		// omni is the device the tests' egress Services name.
		hs:     &fakeHeadscale{devices: []headscale.Node{{ID: "9001", Name: "omni", GivenName: "omni", IPAddresses: []string{"100.64.9.1"}}}},
		events: record.NewFakeRecorder(64),
	}
}

// reconcile runs the controller that watches obj's kind, once.
func (w *world) reconcile(obj client.Object) (ctrl.Result, error) {
	w.t.Helper()
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
	switch obj.(type) {
	case *netv1.Ingress:
		return (&IngressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}).Reconcile(w.ctx, req)
	case *unstructured.Unstructured:
		return (&HTTPRouteReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}).Reconcile(w.ctx, req)
	case *corev1.Service:
		return (&EgressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}).Reconcile(w.ctx, req)
	}
	w.t.Fatalf("no controller for %T", obj)
	return ctrl.Result{}, nil
}

func (w *world) mustReconcile(obj client.Object) ctrl.Result {
	w.t.Helper()
	res, err := w.reconcile(obj)
	if err != nil {
		w.t.Fatalf("reconcile %T %s: %v (denied: %v)", obj, obj.GetName(), err, *w.denied)
	}
	return res
}

// remove deletes a parent the way a person would and runs its finalizer.
func (w *world) remove(obj client.Object) ctrl.Result {
	w.t.Helper()
	if err := w.admin.Delete(w.ctx, obj); err != nil {
		w.t.Fatalf("delete %T %s: %v", obj, obj.GetName(), err)
	}
	return w.mustReconcile(obj)
}

func (w *world) gone(obj client.Object) bool {
	w.t.Helper()
	got := obj.DeepCopyObject().(client.Object)
	err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), got)
	if err != nil && !apierrors.IsNotFound(err) {
		w.t.Fatalf("get %T %s: %v", obj, obj.GetName(), err)
	}
	return apierrors.IsNotFound(err)
}

func (w *world) deployment(name string) *appsv1.Deployment {
	w.t.Helper()
	var dep appsv1.Deployment
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: name}, &dep)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatalf("get deployment %s: %v", name, err)
	}
	return &dep
}

func (w *world) secret(name string) *corev1.Secret {
	w.t.Helper()
	var s corev1.Secret
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatalf("get secret %s: %v", name, err)
	}
	return &s
}

// owners is the parent recorded on each object of one proxy, as
// "Kind namespace/name". A proxy with one owner yields one distinct value.
func (w *world) owners(proxy string) []string {
	w.t.Helper()
	seen := map[string]bool{}
	var out []string
	for _, obj := range []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: proxy}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: proxy + "-authkey"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: proxy + "-state"}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: proxy}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: proxy}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: proxy}},
	} {
		obj.SetNamespace(w.cfg.Namespace)
		if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			w.t.Fatalf("get %T %s: %v", obj, obj.GetName(), err)
		}
		l := obj.GetLabels()
		o := l[LabelParentKind] + " " + l[LabelParentNamespace] + "/" + l[LabelParentName]
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out
}

func (w *world) wantOwner(proxy, want string) {
	w.t.Helper()
	if got := w.owners(proxy); !reflect.DeepEqual(got, []string{want}) {
		w.t.Errorf("proxy %s is labelled for %v, want only %q", proxy, got, want)
	}
}

func (w *world) noDenials() {
	w.t.Helper()
	if len(*w.denied) > 0 {
		w.t.Errorf("used verbs %s does not grant: %v", deployManifest, *w.denied)
	}
}

// drainEvents returns the events recorded since the last call, apart from
// the ones that say a device entered Pending or Joined. Every enrolment
// raises those, so they are set aside in w.states for the tests about them
// (status_test.go); the tests that count events are counting refusals,
// retaggings and rejected keys, and go on doing so.
func (w *world) drainEvents() []string {
	var out []string
	for {
		select {
		case e := <-w.events.Events:
			if strings.Contains(e, " "+ReasonDevicePending+" ") || strings.Contains(e, " "+ReasonDeviceJoined+" ") {
				w.states = append(w.states, e)
				continue
			}
			out = append(out, e)
		default:
			return out
		}
	}
}

// joined registers the node a proxy's pod would have created with the key
// most recently minted, and returns that key's id.
func (w *world) joined(nodeID, hostname string) string {
	w.t.Helper()
	if len(w.hs.keys) == 0 {
		w.t.Fatalf("no key minted yet")
	}
	keyID := w.hs.keys[len(w.hs.keys)-1].ID
	w.hs.nodes = append(w.hs.nodes, node(nodeID, hostname, hostname, keyID, "tag:svc"))
	return keyID
}

func exposedRoute(name string, ann map[string]string, hosts ...string) *unstructured.Unstructured {
	a := map[string]string{AnnExpose: "true"}
	for k, v := range ann {
		a[k] = v
	}
	hr := makeHTTPRoute("apps", name, "gateway", "lab", a, hosts...)
	hr.SetFinalizers([]string{finalizer})
	return hr
}

func egressIn(namespace, name string) *corev1.Service {
	svc := egressParent()
	svc.Namespace = namespace
	svc.Name = name
	return svc
}

// Two parents whose hostnames differ but share a first label would both be
// served by the proxy "<label>-mesh". The second must be refused outright and
// the first must not notice.
func TestParentCollidingOnProxyNameIsRefused(t *testing.T) {
	cases := []struct {
		name          string
		first, second client.Object
		firstOwner    string
	}{
		{
			name:       "two Ingresses",
			first:      exposedIngress("gitlab", nil, "gitlab.example.com"),
			second:     exposedIngress("gitlab-staging", map[string]string{AnnTags: "tag:staging"}, "gitlab.staging.example.com"),
			firstOwner: "Ingress apps/gitlab",
		},
		{
			name:       "two HTTPRoutes",
			first:      exposedRoute("gitlab", nil, "gitlab.example.com"),
			second:     exposedRoute("gitlab-staging", nil, "gitlab.staging.example.com"),
			firstOwner: "HTTPRoute apps/gitlab",
		},
		{
			// An HTTPRoute takes a proxy over from an Ingress only when it
			// publishes the same hostname; that is a migration. A different
			// hostname is a collision like any other.
			name:       "an HTTPRoute against an Ingress with another hostname",
			first:      exposedIngress("gitlab", nil, "gitlab.example.com"),
			second:     exposedRoute("gitlab-staging", nil, "gitlab.staging.example.com"),
			firstOwner: "Ingress apps/gitlab",
		},
		{
			name:       "an Ingress against an HTTPRoute with another hostname",
			first:      exposedRoute("gitlab", nil, "gitlab.example.com"),
			second:     exposedIngress("gitlab-staging", nil, "gitlab.staging.example.com"),
			firstOwner: "HTTPRoute apps/gitlab",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.first, tc.second)
			// These parents ask for a tag of their own, which the owner has allowed.
			w.cfg.AllowedTags = []string{"tag:staging"}

			w.mustReconcile(tc.first)
			w.joined("2", "gitlab")
			before := w.deployment("gitlab-mesh")
			if before == nil {
				t.Fatalf("the first parent's proxy was not created")
			}
			w.drainEvents()

			_, err := w.reconcile(tc.second)
			if err == nil {
				t.Errorf("the colliding parent reconciled without error; it must be refused and retried with backoff")
			}
			if len(w.hs.keys) != 1 {
				t.Errorf("minted %d keys, want 1: a refused parent must not mint", len(w.hs.keys))
			}
			after := w.deployment("gitlab-mesh")
			if after.ResourceVersion != before.ResourceVersion {
				t.Errorf("the owner's Deployment was written by the refused parent")
			}
			w.wantOwner("gitlab-mesh", tc.firstOwner)
			events := w.drainEvents()
			if len(events) != 1 || !strings.HasPrefix(events[0], "Warning ") ||
				!strings.Contains(events[0], "gitlab.staging.example.com") || !strings.Contains(events[0], "gitlab.example.com") {
				t.Errorf("events on the refused parent = %q, want one Warning naming both hostnames", events)
			}

			// The owner carries on as if nothing happened.
			w.mustReconcile(tc.first)
			w.wantOwner("gitlab-mesh", tc.firstOwner)
			if len(w.hs.keys) != 1 {
				t.Errorf("the owner minted again after the refusal")
			}

			// Deleting the refused parent must not reach the owner's proxy or
			// node, and must not leave the parent stuck in Terminating.
			w.remove(tc.second)
			if !w.gone(tc.second) {
				t.Errorf("the refused parent is still held by its finalizer")
			}
			if len(w.hs.deleted) != 0 {
				t.Errorf("deleting the refused parent deleted nodes %v", w.hs.deleted)
			}
			if w.deployment("gitlab-mesh") == nil {
				t.Errorf("deleting the refused parent removed the owner's proxy")
			}

			// And the owner's own deletion still cleans up.
			w.remove(tc.first)
			if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
				t.Errorf("deleted nodes = %v, want [2]", w.hs.deleted)
			}
			if w.deployment("gitlab-mesh") != nil {
				t.Errorf("the owner's proxy outlived the owner")
			}
			w.noDenials()
		})
	}
}

// Once the owner is gone a refused parent gets a proxy of its own, minted
// with its own tags, not the previous owner's node.
func TestRefusedParentEnrolsAfresh(t *testing.T) {
	first := exposedIngress("gitlab", nil, "gitlab.example.com")
	second := exposedIngress("gitlab-staging", map[string]string{AnnTags: "tag:staging"}, "gitlab.staging.example.com")
	w := newWorld(t, first, second)
	// These parents ask for a tag of their own, which the owner has allowed.
	w.cfg.AllowedTags = []string{"tag:staging"}

	w.mustReconcile(first)
	w.joined("2", "gitlab")
	if _, err := w.reconcile(second); err == nil {
		t.Fatalf("the colliding parent was not refused")
	}
	w.remove(first)
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Fatalf("deleted nodes = %v, want [2]: the staging Ingress must not inherit the node", w.hs.deleted)
	}

	w.mustReconcile(second)
	if len(w.hs.keys) != 2 {
		t.Fatalf("minted %d keys, want a second one for the new owner", len(w.hs.keys))
	}
	if got := w.hs.keys[1].ACLTags; !reflect.DeepEqual(got, []string{"tag:staging"}) {
		t.Errorf("the new owner's key carries tags %v, want its own", got)
	}
	w.wantOwner("gitlab-mesh", "Ingress apps/gitlab-staging")
	w.noDenials()
}

// Several HTTPRoutes (or Ingresses) for one hostname is ordinary: paths split
// across routes. The first to reconcile owns the proxy, the rest ride along,
// and the node lives until the last of them is gone.
func TestParentsSharingAHostnameShareOneProxy(t *testing.T) {
	cases := []struct {
		name          string
		first, second client.Object
		firstOwner    string
		secondOwner   string
	}{
		{
			name:        "HTTPRoutes",
			first:       exposedRoute("app-ui", nil, "app.example.com"),
			second:      exposedRoute("app-api", nil, "app.example.com"),
			firstOwner:  "HTTPRoute apps/app-ui",
			secondOwner: "HTTPRoute apps/app-api",
		},
		{
			name:        "Ingresses",
			first:       exposedIngress("app-ui", nil, "app.example.com"),
			second:      exposedIngress("app-api", nil, "app.example.com"),
			firstOwner:  "Ingress apps/app-ui",
			secondOwner: "Ingress apps/app-api",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.first, tc.second)

			w.mustReconcile(tc.first)
			w.joined("2", "app")
			w.mustReconcile(tc.second)
			if len(w.hs.keys) != 1 {
				t.Fatalf("minted %d keys, want 1 for the shared hostname", len(w.hs.keys))
			}
			// The second claimant must not fight the first for the labels.
			w.wantOwner("app-mesh", tc.firstOwner)
			if events := w.drainEvents(); len(events) != 0 {
				t.Errorf("sharing a hostname raised events: %q", events)
			}
			template := w.deployment("app-mesh").Spec.Template
			state := w.secret("app-mesh-state")
			state.Data = map[string][]byte{"_machinekey": []byte("node-identity")}
			if err := w.admin.Update(w.ctx, state); err != nil {
				t.Fatal(err)
			}

			// The owner goes first. The proxy passes to the claimant that is
			// left, in place: same pod, same state, same node.
			w.remove(tc.first)
			if !w.gone(tc.first) {
				t.Errorf("the first claimant is still held by its finalizer")
			}
			if len(w.hs.deleted) != 0 {
				t.Fatalf("deleted nodes %v while another claimant still wants the hostname", w.hs.deleted)
			}
			dep := w.deployment("app-mesh")
			if dep == nil {
				t.Fatalf("the proxy was removed while another claimant still wants the hostname")
			}
			if !reflect.DeepEqual(dep.Spec.Template, template) {
				t.Errorf("the pod template changed on the way to the next claimant, which restarts the proxy")
			}
			if got := string(w.secret("app-mesh-state").Data["_machinekey"]); got != "node-identity" {
				t.Errorf("node state lost when the proxy changed hands: %q", got)
			}
			w.wantOwner("app-mesh", tc.secondOwner)

			w.mustReconcile(tc.second)
			if len(w.hs.keys) != 1 {
				t.Errorf("the remaining claimant minted a new key for a proxy that was handed to it")
			}

			// The last claimant goes: now, and only now, the node does too.
			w.remove(tc.second)
			if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
				t.Errorf("deleted nodes = %v, want [2]", w.hs.deleted)
			}
			if w.deployment("app-mesh") != nil || w.secret("app-mesh-authkey") != nil || w.secret("app-mesh-state") != nil {
				t.Errorf("the proxy outlived its last claimant")
			}
			w.noDenials()
		})
	}
}

// A claimant that is not the owner leaves without touching anything.
func TestAdditionalClaimantLeavingChangesNothing(t *testing.T) {
	first := exposedRoute("app-ui", nil, "app.example.com")
	second := exposedRoute("app-api", nil, "app.example.com")
	w := newWorld(t, first, second)

	w.mustReconcile(first)
	w.joined("2", "app")
	w.mustReconcile(second)
	before := w.deployment("app-mesh").ResourceVersion

	w.remove(second)
	if !w.gone(second) {
		t.Errorf("the claimant is still held by its finalizer")
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes %v", w.hs.deleted)
	}
	if got := w.deployment("app-mesh").ResourceVersion; got != before {
		t.Errorf("the owner's Deployment was rewritten")
	}
	w.wantOwner("app-mesh", "HTTPRoute apps/app-ui")
	w.noDenials()
}

// Egress proxies used to be named for the Service alone, so the same Service
// name in two namespaces shared one Deployment, one key and one node, each
// reconcile pointing it at its own target.
func TestEgressProxiesAreNamedForNamespaceAndService(t *testing.T) {
	apps := egressIn("apps", "ollama")
	dev := egressIn("dev", "ollama")
	dev.Annotations[AnnEgressTarget] = "other.example.com:8080"
	w := newWorld(t, apps, dev)
	w.hs.devices = append(w.hs.devices, headscale.Node{ID: "9002", GivenName: "other", IPAddresses: []string{"100.64.9.2"}})

	w.mustReconcile(apps)
	w.joined("2", "egress-apps-ollama")
	w.mustReconcile(dev)
	w.joined("3", "egress-dev-ollama")

	if len(w.hs.keys) != 2 {
		t.Fatalf("minted %d keys, want one per Service", len(w.hs.keys))
	}
	for name, target := range map[string]string{
		"egress-apps-ollama": "100.64.9.1:11434",
		"egress-dev-ollama":  "100.64.9.2:8080",
	} {
		dep := w.deployment(name)
		if dep == nil {
			t.Fatalf("no Deployment %s", name)
		}
		if args := dep.Spec.Template.Spec.Containers[1].Args; !strings.HasSuffix(args[1], ":"+target) {
			t.Errorf("%s forwards to %v, want %s", name, args, target)
		}
	}
	if w.deployment("egress-ollama") != nil {
		t.Errorf("a proxy without the namespace in its name was created")
	}
	w.wantOwner("egress-apps-ollama", "Service apps/ollama")
	w.wantOwner("egress-dev-ollama", "Service dev/ollama")

	var mesh corev1.Service
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "dev", Name: "ollama-mesh"}, &mesh); err != nil {
		t.Fatal(err)
	}
	if want := "egress-dev-ollama." + w.cfg.Namespace + ".svc.cluster.local"; mesh.Spec.ExternalName != want {
		t.Errorf("dev mesh Service points at %q, want %q", mesh.Spec.ExternalName, want)
	}

	w.remove(dev)
	if !reflect.DeepEqual(w.hs.deleted, []string{"3"}) {
		t.Errorf("deleted nodes = %v, want only dev's [3]", w.hs.deleted)
	}
	if w.deployment("egress-apps-ollama") == nil {
		t.Errorf("deleting dev/ollama removed apps/ollama's proxy")
	}
	w.noDenials()
}

// legacyEgressChildren is an egress proxy as a build before the rename left
// it: named "egress-<service>", labelled for its Service.
func legacyEgressChildren(cfg Config, svc *corev1.Service, keyID string) []client.Object {
	spec := legacyEgressProxySpec(svc)
	return []client.Object{
		authKeySecret(cfg, spec, keyID),
		buildStateSecret(cfg, spec),
		buildProxyServiceAccount(cfg, spec),
		buildProxyRole(cfg, spec),
		buildProxyRoleBinding(cfg, spec),
		buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "100.64.9.1", 11434),
		buildEgressProxyService(cfg, spec, 11434),
		buildMeshService(cfg, svc, spec),
	}
}

// Upgrading must not strand the proxies already running under the old name:
// renaming one would mint a new key, start a second node and leave the first
// with nothing to delete it.
func TestEgressUpgradeKeepsOldNamedProxyOfTheSameService(t *testing.T) {
	apps := egressIn("apps", "ollama")
	dev := egressIn("dev", "ollama")
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	w := newWorld(t, append(legacyEgressChildren(cfg, apps, "41"), apps, dev)...)
	w.hs.nodes = []headscale.Node{node("7", "egress-ollama", "egress-ollama", "41", "tag:svc")}
	template := w.deployment("egress-ollama").Spec.Template

	w.mustReconcile(apps)
	if len(w.hs.keys) != 0 {
		t.Fatalf("minted %d keys for a Service whose proxy already exists under the old name", len(w.hs.keys))
	}
	if w.deployment("egress-apps-ollama") != nil {
		t.Errorf("a second proxy was created beside the old-named one")
	}
	if !reflect.DeepEqual(w.deployment("egress-ollama").Spec.Template, template) {
		t.Errorf("the old-named proxy's pod template changed on upgrade, which restarts it")
	}
	var mesh corev1.Service
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "apps", Name: "ollama-mesh"}, &mesh); err != nil {
		t.Fatal(err)
	}
	if want := "egress-ollama." + w.cfg.Namespace + ".svc.cluster.local"; mesh.Spec.ExternalName != want {
		t.Errorf("mesh Service points at %q, want the old-named proxy %q", mesh.Spec.ExternalName, want)
	}

	// The same Service name in another namespace no longer lands on it.
	w.mustReconcile(dev)
	if w.deployment("egress-dev-ollama") == nil {
		t.Fatalf("dev/ollama did not get a proxy of its own")
	}
	w.wantOwner("egress-ollama", "Service apps/ollama")
	if len(w.hs.keys) != 1 {
		t.Errorf("minted %d keys, want 1 (dev's)", len(w.hs.keys))
	}

	// The reaper must leave the old-named proxy and its node where they are.
	w.reap(&Reaper{ReapUnrecorded: true})
	if len(w.hs.deleted) != 0 || w.deployment("egress-ollama") == nil || w.deployment("egress-dev-ollama") == nil {
		t.Errorf("the reaper removed something of a live egress proxy: nodes %v", w.hs.deleted)
	}

	// Deleting the Service removes the old-named proxy and its node.
	w.remove(apps)
	if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) {
		t.Errorf("deleted nodes = %v, want [7]", w.hs.deleted)
	}
	if w.deployment("egress-ollama") != nil || w.secret("egress-ollama-authkey") != nil {
		t.Errorf("the old-named proxy outlived its Service")
	}
	if w.deployment("egress-dev-ollama") == nil {
		t.Errorf("deleting apps/ollama removed dev/ollama's proxy")
	}
	w.noDenials()
}

// Where two namespaces were already sharing "egress-<name>" before the
// upgrade, it stays with whichever Service its labels name; the other gets a
// proxy of its own under the new name.
func TestEgressOldNamedProxyOfAnotherServiceIsLeftAlone(t *testing.T) {
	apps := egressIn("apps", "ollama")
	dev := egressIn("dev", "ollama")
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	w := newWorld(t, append(legacyEgressChildren(cfg, dev, "41"), apps, dev)...)
	before := w.deployment("egress-ollama").ResourceVersion

	w.mustReconcile(apps)
	if w.deployment("egress-apps-ollama") == nil {
		t.Fatalf("apps/ollama did not get a proxy of its own")
	}
	if got := w.deployment("egress-ollama").ResourceVersion; got != before {
		t.Errorf("apps/ollama rewrote dev/ollama's old-named proxy")
	}
	w.wantOwner("egress-ollama", "Service dev/ollama")
	w.noDenials()
}

func TestEgressProxyNames(t *testing.T) {
	if got := egressProxySpec(egressIn("apps", "ollama")); got.name != "egress-apps-ollama" || got.hostname != "egress-apps-ollama" {
		t.Errorf("name %q hostname %q, want egress-apps-ollama for both", got.name, got.hostname)
	}

	// The name is also a Service name, an "app" label value and a tailnet
	// hostname, all capped at 63 characters. Long pairs are cut and given a
	// digest so two that share a long prefix still differ.
	long := strings.Repeat("n", 40)
	a := egressProxySpec(egressIn(long, strings.Repeat("s", 40)+"-a")).name
	b := egressProxySpec(egressIn(long, strings.Repeat("s", 40)+"-b")).name
	for _, n := range []string{a, b} {
		if errs := validation.IsDNS1035Label(n); len(errs) > 0 {
			t.Errorf("%q is not usable as a Service name: %v", n, errs)
		}
	}
	if a == b {
		t.Errorf("two long names were cut to the same proxy name %q", a)
	}
}

// Joining namespace and name with a dash is readable but not unique:
// a-b/c and a/b-c meet. The ownership check catches what the name cannot.
func TestEgressNameClashAcrossNamespacesIsRefused(t *testing.T) {
	first := egressIn("a-b", "c")
	second := egressIn("a", "b-c")
	w := newWorld(t, first, second)

	w.mustReconcile(first)
	before := w.deployment("egress-a-b-c").ResourceVersion
	w.drainEvents()

	if _, err := w.reconcile(second); err == nil {
		t.Errorf("the second Service was not refused")
	}
	if len(w.hs.keys) != 1 {
		t.Errorf("minted %d keys, want 1", len(w.hs.keys))
	}
	if got := w.deployment("egress-a-b-c").ResourceVersion; got != before {
		t.Errorf("the refused Service rewrote the owner's Deployment")
	}
	w.wantOwner("egress-a-b-c", "Service a-b/c")
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "a", Name: "b-c-mesh"}, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Errorf("a mesh Service was created for the refused Service (get: %v)", err)
	}
	if events := w.drainEvents(); len(events) != 1 || !strings.HasPrefix(events[0], "Warning ") {
		t.Errorf("events = %q, want one Warning", events)
	}
	w.noDenials()
}

// Two reconciles can both find the auth-key Secret missing: the cache has not
// caught up with the first one's create, or two parents arrive at one proxy
// name together. The one that loses the create must stop, not carry on and
// put its labels on the winner's proxy, and must not leave its key valid.
func TestLosingTheRaceToCreateTheAuthKeyStopsAndWithdrawsTheKey(t *testing.T) {
	ctx := context.Background()
	cfg := cleanupCfg()
	winner := ingressProxySpec(exposedIngress("gitlab", nil, "gitlab.example.com"), "gitlab")
	loser := ingressProxySpec(exposedIngress("gitlab-staging", nil, "gitlab.staging.example.com"), "gitlab")
	w := newWorld(t, authKeySecret(cfg, winner, "41"))

	// The read that happens before the winner's create is visible.
	stale := interceptor.NewClient(w.c, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	if _, err := ensureIngressProxy(ctx, stale, w.hs, cfg, loser, cfg.Tags, nil, nil); err == nil {
		t.Errorf("no error; the reconcile must be retried so it can see whose proxy this is")
	}
	// Withdrawn by its id, which is the only thing headscale expires a key by.
	if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.hs.expired, []string{w.hs.keys[0].ID}) {
		t.Errorf("minted %d keys, expired %v; want the one minted key withdrawn by its id %q", len(w.hs.keys), w.hs.expired, w.hs.keys[0].ID)
	}
	if exp := w.hs.keys[0].Expiration; exp.After(time.Now()) {
		t.Errorf("the key that lost the race is still valid until %v", exp)
	}
	if got := w.secret("gitlab-mesh-authkey").Labels[LabelParentName]; got != "gitlab" {
		t.Errorf("the winner's Secret is now labelled for %q", got)
	}
	if w.deployment("gitlab-mesh") != nil {
		t.Errorf("the loser went on to create a Deployment")
	}
}
