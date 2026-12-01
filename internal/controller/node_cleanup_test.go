package controller

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover what a finalizer is allowed to delete on the tailnet.
// The API key the operator holds can delete any node, so "which node" must
// never be answered by a name alone: a person's laptop can be called "nas",
// and headscale renames a proxy that registers twice to "nas-1".

// keyIDLabel is spelled out rather than taken from the package constant so
// the label name is pinned: it is read back from Secrets written by earlier
// builds, and renaming it would silently turn every proxy into a legacy one.
var keyIDLabel = Domain() + "/preauth-key-id"

func cleanupCfg() Config {
	return Config{
		Egress:         true,
		TailnetDomain:  "example.com",
		IngressClass:   "cilium",
		Namespace:      "headscale-system",
		TargetService:  "kube-system/cilium-ingress",
		TargetPort:     443,
		LoginServer:    "https://headscale.example.com",
		User:           "owner@example.com",
		Tags:           []string{"tag:svc"},
		ProxyImage:     "tailscale/tailscale:v1",
		ForwarderImage: "alpine/socat:1.8",
		ResyncInterval: time.Minute,
		// The tests of publishing Services need it on; the ones about it
		// being off say so.
		PublishServices: true,
	}
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func exposedIngress(name string, ann map[string]string, hosts ...string) *netv1.Ingress {
	class := "cilium"
	a := map[string]string{AnnExpose: "true"}
	for k, v := range ann {
		a[k] = v
	}
	ing := &netv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "apps",
			Annotations: a,
			Finalizers:  []string{finalizer},
		},
		Spec: netv1.IngressSpec{IngressClassName: &class},
	}
	for _, h := range hosts {
		ing.Spec.Rules = append(ing.Spec.Rules, netv1.IngressRule{Host: h})
	}
	return ing
}

// authKeySecret is the Secret a proxy joined with. keyID "" reproduces one
// written by a build that did not record which key it minted.
func authKeySecret(cfg Config, spec proxySpec, keyID string) *corev1.Secret {
	s := buildAuthKeySecret(cfg, spec, "hskey-auth-test")
	if keyID != "" {
		s.Labels[keyIDLabel] = keyID
	}
	return s
}

func node(id, name, givenName, keyID string, tags ...string) headscale.Node {
	n := headscale.Node{ID: id, Name: name, GivenName: givenName, Tags: tags}
	if keyID != "" {
		n.PreAuthKey = &headscale.PreAuthKey{ID: keyID}
	}
	return n
}

// deleteAndReconcileIngress marks ing deleted and runs its finalizer once.
func deleteAndReconcileIngress(t *testing.T, c client.Client, hs headscale.API, cfg Config, ing *netv1.Ingress) ctrl.Result {
	t.Helper()
	ctx := context.Background()
	if err := c.Delete(ctx, ing); err != nil {
		t.Fatalf("delete ingress: %v", err)
	}
	r := &IngressReconciler{Client: c, HS: hs, Cfg: cfg}
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ing)})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return res
}

// ingressGone reports whether the finalizer was released: the fake client
// removes an object as soon as its last finalizer goes.
func ingressGone(t *testing.T, c client.Client, ing *netv1.Ingress) bool {
	t.Helper()
	var got netv1.Ingress
	err := c.Get(context.Background(), client.ObjectKeyFromObject(ing), &got)
	if apierrors.IsNotFound(err) {
		return true
	}
	if err != nil {
		t.Fatalf("get ingress: %v", err)
	}
	return false
}

func TestIngressFinalizerDeletesNodeByRecordedKeyID(t *testing.T) {
	cases := []struct {
		name        string
		recordedKey string
		nodes       []headscale.Node
		wantDeleted []string
		wantKept    []string
	}{
		{
			// The person's node sorts first, so a name lookup returns it.
			name:        "same-named node of a person is left, the proxy's goes",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("1", "nas", "nas", ""),
				node("2", "nas", "nas-1", "41", "tag:svc"),
			},
			wantDeleted: []string{"2"},
			wantKept:    []string{"1"},
		},
		{
			// headscale suffixed the proxy because the name was taken, or
			// because it registered a second time. Neither name field of
			// node 7 equals "nas" any more, so a name lookup misses it.
			name:        "a renamed node that used the recorded key is the one deleted",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("7", "nas-1", "nas-1", "41", "tag:svc"),
			},
			wantDeleted: []string{"7"},
		},
		{
			// The key was minted but the proxy never joined. The only node
			// called "nas" is a person's and must survive even though it is
			// the sole name match.
			name:        "recorded key that no node used deletes nothing",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("1", "nas", "nas", ""),
			},
			wantKept: []string{"1"},
		},
		{
			// A recorded key is authoritative: a tagged, key-registered node
			// with the right name but a different key belongs to something
			// else, and the name fallback must not run.
			name:        "recorded key never falls back to the name",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("3", "nas", "nas", "99", "tag:svc"),
			},
			wantKept: []string{"3"},
		},
		{
			// The key id is a label, and a label can be forged by whoever
			// may edit the Secret. A device with no tag is a person's.
			name:        "a recorded key that names an untagged node deletes nothing",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("9", "laptop", "laptop", "41"),
			},
			wantKept: []string{"9"},
		},
		{
			// Enrolled by hand on a shared key, under the operator's own tag.
			name:        "a recorded key that names a node on a reusable key deletes nothing",
			recordedKey: "41",
			nodes: []headscale.Node{
				keyed("9", "printer", "41", true, "tag:svc"),
			},
			wantKept: []string{"9"},
		},
		{
			// The proxy's tag has since left the allow-list. The node is
			// still the proxy's, and goes with it.
			name:        "a node whose tag is no longer allowed still goes with its proxy",
			recordedKey: "41",
			nodes: []headscale.Node{
				node("2", "nas", "nas", "41", "tag:retired"),
			},
			wantDeleted: []string{"2"},
		},
		{
			name: "legacy secret: a person's untagged node is never deleted",
			nodes: []headscale.Node{
				node("1", "nas", "nas", ""),
			},
			wantKept: []string{"1"},
		},
		{
			// Untagged but registered with a pre-auth key: people enrol
			// devices with keys too, so the key alone proves nothing.
			name: "legacy secret: untagged node that used a key is skipped",
			nodes: []headscale.Node{
				node("1", "nas", "nas", "5"),
			},
			wantKept: []string{"1"},
		},
		{
			// Tagged by hand (headscale nodes tag) after an interactive
			// login: no key, so not something this operator enrolled.
			name: "legacy secret: tagged node without a key is skipped",
			nodes: []headscale.Node{
				node("1", "nas", "nas", "", "tag:svc"),
			},
			wantKept: []string{"1"},
		},
		{
			name: "legacy secret: tagged, key-registered node is deleted",
			nodes: []headscale.Node{
				node("2", "nas", "nas", "5", "tag:svc"),
			},
			wantDeleted: []string{"2"},
		},
		{
			// The person's node comes first in the list. Stopping at the
			// first name match would skip it and never reach the proxy.
			name: "legacy secret: an untagged namesake does not hide the proxy's node",
			nodes: []headscale.Node{
				node("1", "nas", "nas", ""),
				node("2", "nas", "nas-1", "5", "tag:svc"),
			},
			wantDeleted: []string{"2"},
			wantKept:    []string{"1"},
		},
		{
			// A proxy somebody enrolled by hand under the same tag, with the
			// reusable key they keep for that. The operator has never minted
			// a reusable key, so this cannot be the proxy being torn down.
			name: "legacy secret: a namesake that joined with a reusable key is skipped",
			nodes: []headscale.Node{
				keyed("3", "nas", "6", true, "tag:svc"),
				node("2", "nas", "nas-1", "5", "tag:svc"),
			},
			wantDeleted: []string{"2"},
			wantKept:    []string{"3"},
		},
		{
			name: "legacy secret: a tag that is not the operator's is skipped",
			nodes: []headscale.Node{
				node("1", "nas", "nas", "5", "tag:laptop"),
			},
			wantKept: []string{"1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cleanupCfg()
			ing := exposedIngress("nas", nil, "nas.example.com")
			spec := ingressProxySpec(ing, "nas")
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(
				ing, authKeySecret(cfg, spec, tc.recordedKey),
			).Build()
			hs := &fakeHeadscale{nodes: tc.nodes}

			deleteAndReconcileIngress(t, c, hs, cfg, ing)

			if !reflect.DeepEqual(hs.deleted, tc.wantDeleted) {
				t.Errorf("deleted node ids = %v, want %v", hs.deleted, tc.wantDeleted)
			}
			for _, id := range tc.wantKept {
				if !hs.hasNode(id) {
					t.Errorf("node %s was deleted and must not have been", id)
				}
			}
			// Skipping a node is a decision, not a failure: the parent must
			// still be released, or it sits in Terminating forever.
			if !ingressGone(t, c, ing) {
				t.Errorf("finalizer still present after cleanup")
			}
		})
	}
}

// With no tags configured and none requested there is no way to tell an
// operator node from anyone else's, so the fallback must delete nothing.
func TestLegacyFallbackWithoutAnyManagedTagDeletesNothing(t *testing.T) {
	cfg := cleanupCfg()
	cfg.Tags = nil
	ing := exposedIngress("nas", nil, "nas.example.com")
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ing).Build()
	hs := &fakeHeadscale{nodes: []headscale.Node{node("2", "nas", "nas", "5")}}

	deleteAndReconcileIngress(t, c, hs, cfg, ing)

	if len(hs.deleted) != 0 {
		t.Errorf("deleted node ids = %v, want none", hs.deleted)
	}
	if !ingressGone(t, c, ing) {
		t.Errorf("finalizer still present after cleanup")
	}
}

func TestFinalizerDeleteNotFoundIsSuccess(t *testing.T) {
	cfg := cleanupCfg()
	ing := exposedIngress("nas", nil, "nas.example.com")
	spec := ingressProxySpec(ing, "nas")
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(
		ing, authKeySecret(cfg, spec, "41"),
	).Build()
	// The node was listed and then removed by someone else before the delete
	// landed. A finalizer that treats that as an error retries forever.
	hs := &fakeHeadscale{
		nodes:     []headscale.Node{node("2", "nas", "nas", "41", "tag:svc")},
		deleteErr: &headscale.APIError{Status: 404, Method: "DELETE", Path: "/api/v1/node/2"},
	}

	res := deleteAndReconcileIngress(t, c, hs, cfg, ing)

	if !reflect.DeepEqual(hs.deleted, []string{"2"}) {
		t.Errorf("delete attempts = %v, want [2]", hs.deleted)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("requeued after a 404; already gone is the desired end state")
	}
	if !ingressGone(t, c, ing) {
		t.Errorf("finalizer kept after a 404 on delete")
	}
}

func TestFinalizerKeepsFinalizerAndRequeuesOnHeadscaleFailure(t *testing.T) {
	cases := []struct {
		name string
		hs   *fakeHeadscale
	}{
		{"500 on delete", &fakeHeadscale{
			nodes:     []headscale.Node{node("2", "nas", "nas", "41", "tag:svc")},
			deleteErr: &headscale.APIError{Status: 500, Method: "DELETE", Path: "/api/v1/node/2"},
		}},
		{"headscale unreachable while resolving the node", &fakeHeadscale{
			listErr: errors.New("dial tcp: connection refused"),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cleanupCfg()
			ing := exposedIngress("nas", nil, "nas.example.com")
			spec := ingressProxySpec(ing, "nas")
			secret := authKeySecret(cfg, spec, "41")
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ing, secret).Build()

			res := deleteAndReconcileIngress(t, c, tc.hs, cfg, ing)

			if res.RequeueAfter == 0 {
				t.Errorf("no requeue; the finalizer must retry, not give up")
			}
			if ingressGone(t, c, ing) {
				t.Fatalf("finalizer released although the node may still exist")
			}
			// The Secret holds the only record of which node is ours. It must
			// outlive a failed attempt, or the retry is reduced to guessing
			// by name.
			var got corev1.Secret
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), &got); err != nil {
				t.Errorf("authkey secret removed before the node was: %v", err)
			}
		})
	}
}

// End to end through the Ingress reconciler: the key id headscale returns at
// mint time must land on the Secret, and teardown must use it.
func TestIngressRecordsKeyIDAtMintAndDeletesByIt(t *testing.T) {
	ctx := context.Background()
	cfg := cleanupCfg()
	ing := exposedIngress("nas", nil, "nas.example.com")
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ing).Build()
	hs := &fakeHeadscale{}
	r := &IngressReconciler{Client: c, HS: hs, Cfg: cfg}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ing)}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(hs.keys) != 1 {
		t.Fatalf("minted %d keys, want 1", len(hs.keys))
	}
	var secret corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "nas-mesh-authkey"}, &secret); err != nil {
		t.Fatalf("get authkey secret: %v", err)
	}
	if got := secret.Labels[keyIDLabel]; got != hs.keys[0].ID {
		t.Fatalf("recorded key id = %q, want %q", got, hs.keys[0].ID)
	}

	// A second pass relabels existing children; the record must survive it.
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(&secret), &secret); err != nil {
		t.Fatal(err)
	}
	if got := secret.Labels[keyIDLabel]; got != hs.keys[0].ID {
		t.Fatalf("key id lost on re-reconcile: %q", got)
	}
	if len(hs.keys) != 1 {
		t.Fatalf("second reconcile minted another key")
	}

	hs.nodes = []headscale.Node{
		node("1", "nas", "nas", ""),
		node("2", "nas", "nas-1", hs.keys[0].ID, "tag:svc"),
	}
	deleteAndReconcileIngress(t, c, hs, cfg, ing)

	if !reflect.DeepEqual(hs.deleted, []string{"2"}) {
		t.Errorf("deleted node ids = %v, want [2]", hs.deleted)
	}
	if !hs.hasNode("1") {
		t.Errorf("the person's node was deleted")
	}
}

func TestHTTPRouteFinalizerDeletesNodeByRecordedKeyID(t *testing.T) {
	ctx := context.Background()
	cfg := cleanupCfg()
	hr := makeHTTPRoute("apps", "nas", "gateway", "lab", map[string]string{AnnExpose: "true"}, "nas.example.com")
	hr.SetFinalizers([]string{finalizer})
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(hr).Build()
	hs := &fakeHeadscale{}
	r := &HTTPRouteReconciler{Client: c, HS: hs, Cfg: cfg}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "nas"}}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(hs.keys) != 1 {
		t.Fatalf("minted %d keys, want 1", len(hs.keys))
	}
	hs.nodes = []headscale.Node{
		node("1", "nas", "nas", ""),
		node("2", "nas", "nas-1", hs.keys[0].ID, "tag:svc"),
	}

	if err := c.Delete(ctx, hr); err != nil {
		t.Fatalf("delete httproute: %v", err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("delete reconcile: %v", err)
	}

	if !reflect.DeepEqual(hs.deleted, []string{"2"}) {
		t.Errorf("deleted node ids = %v, want [2]", hs.deleted)
	}
	if !hs.hasNode("1") {
		t.Errorf("the person's node was deleted")
	}
	if err := c.Get(ctx, req.NamespacedName, newHTTPRoute()); !apierrors.IsNotFound(err) {
		t.Errorf("finalizer still present after cleanup (get: %v)", err)
	}
}

func TestHTTPRouteFinalizerLegacyFallbackIsGuarded(t *testing.T) {
	ctx := context.Background()
	cfg := cleanupCfg()
	hr := makeHTTPRoute("apps", "nas", "gateway", "lab", map[string]string{AnnExpose: "true"}, "nas.example.com")
	hr.SetFinalizers([]string{finalizer})
	spec := httpRouteProxySpec(hr, "nas")
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(
		hr, authKeySecret(cfg, spec, ""),
	).Build()
	hs := &fakeHeadscale{nodes: []headscale.Node{
		node("1", "nas", "nas", ""),
		node("2", "nas", "nas-1", "5", "tag:svc"),
	}}
	r := &HTTPRouteReconciler{Client: c, HS: hs, Cfg: cfg}

	if err := c.Delete(ctx, hr); err != nil {
		t.Fatalf("delete httproute: %v", err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "nas"}}); err != nil {
		t.Fatalf("delete reconcile: %v", err)
	}

	if !reflect.DeepEqual(hs.deleted, []string{"2"}) {
		t.Errorf("deleted node ids = %v, want [2]", hs.deleted)
	}
}

func egressParent() *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "ollama",
			Namespace:   "apps",
			Annotations: map[string]string{AnnEgressTarget: "omni.example.com:11434"},
			Finalizers:  []string{finalizer},
		},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 11434}}},
	}
}

func TestEgressFinalizerDeletesNodeByRecordedKeyID(t *testing.T) {
	ctx := context.Background()
	cfg := cleanupCfg()
	svc := egressParent()
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(svc).Build()
	hs := &fakeHeadscale{devices: []headscale.Node{{ID: "9001", GivenName: "omni", IPAddresses: []string{"100.64.9.1"}}}}
	r := &EgressReconciler{Client: c, HS: hs, Cfg: cfg}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(svc)}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(hs.keys) != 1 {
		t.Fatalf("minted %d keys, want 1", len(hs.keys))
	}
	var secret corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "egress-apps-ollama-authkey"}, &secret); err != nil {
		t.Fatalf("get authkey secret: %v", err)
	}
	if got := secret.Labels[keyIDLabel]; got != hs.keys[0].ID {
		t.Fatalf("recorded key id = %q, want %q", got, hs.keys[0].ID)
	}

	hs.nodes = []headscale.Node{
		// Someone's own machine that happens to be called egress-apps-ollama.
		node("1", "egress-apps-ollama", "egress-apps-ollama", ""),
		node("2", "egress-apps-ollama", "egress-apps-ollama-1", hs.keys[0].ID, "tag:svc"),
	}
	if err := c.Delete(ctx, svc); err != nil {
		t.Fatalf("delete service: %v", err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("delete reconcile: %v", err)
	}

	if !reflect.DeepEqual(hs.deleted, []string{"2"}) {
		t.Errorf("deleted node ids = %v, want [2]", hs.deleted)
	}
	if !hs.hasNode("1") {
		t.Errorf("the person's node was deleted")
	}
	if err := c.Get(ctx, req.NamespacedName, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Errorf("finalizer still present after cleanup (get: %v)", err)
	}
}

func TestEgressFinalizerLegacyFallbackAndFailures(t *testing.T) {
	cases := []struct {
		name        string
		hs          *fakeHeadscale
		wantDeleted []string
		wantKept    []string
		wantRelease bool
	}{
		{
			name: "untagged namesake is skipped, tagged key-registered node deleted",
			hs: &fakeHeadscale{nodes: []headscale.Node{
				node("1", "egress-apps-ollama", "egress-apps-ollama", ""),
				node("2", "egress-apps-ollama", "egress-apps-ollama-1", "5", "tag:svc"),
			}},
			wantDeleted: []string{"2"},
			wantKept:    []string{"1"},
			wantRelease: true,
		},
		{
			name: "404 on delete is success",
			hs: &fakeHeadscale{
				nodes:     []headscale.Node{node("2", "egress-apps-ollama", "egress-apps-ollama", "5", "tag:svc")},
				deleteErr: &headscale.APIError{Status: 404},
			},
			wantDeleted: []string{"2"},
			wantRelease: true,
		},
		{
			name: "500 on delete keeps the finalizer",
			hs: &fakeHeadscale{
				nodes:     []headscale.Node{node("2", "egress-apps-ollama", "egress-apps-ollama", "5", "tag:svc")},
				deleteErr: &headscale.APIError{Status: 500},
			},
			wantDeleted: []string{"2"},
			wantRelease: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cfg := cleanupCfg()
			svc := egressParent()
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(
				svc, authKeySecret(cfg, egressProxySpec(svc), ""),
			).Build()
			r := &EgressReconciler{Client: c, HS: tc.hs, Cfg: cfg}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(svc)}

			if err := c.Delete(ctx, svc); err != nil {
				t.Fatalf("delete service: %v", err)
			}
			res, err := r.Reconcile(ctx, req)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}

			if !reflect.DeepEqual(tc.hs.deleted, tc.wantDeleted) {
				t.Errorf("delete attempts = %v, want %v", tc.hs.deleted, tc.wantDeleted)
			}
			for _, id := range tc.wantKept {
				if !tc.hs.hasNode(id) {
					t.Errorf("node %s was deleted and must not have been", id)
				}
			}
			released := apierrors.IsNotFound(c.Get(ctx, req.NamespacedName, &corev1.Service{}))
			if released != tc.wantRelease {
				t.Errorf("finalizer released = %v, want %v", released, tc.wantRelease)
			}
			if !tc.wantRelease && res.RequeueAfter == 0 {
				t.Errorf("no requeue after a failed delete")
			}
		})
	}
}
