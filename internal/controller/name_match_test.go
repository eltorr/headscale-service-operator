package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// A name is not an identity. These tests cover the one place a node is still
// looked for by name -- the teardown of a proxy enrolled before key ids were
// recorded -- and every way that lookup used to be reached from somewhere
// else, or used to take more than the one node it was after.
//
// The tailnet in each has a node the operator did not enrol: built by hand,
// under the same tag and with a single-use key of its own, as the service
// proxies that predate the operator were. It must survive every one.

// handBuilt is somebody's proxy: the operator's tag, a single-use key, and
// no Secret anywhere that records it.
func handBuilt(id, hostname, givenName string) headscale.Node {
	n := node(id, hostname, givenName, "9"+id, "tag:svc")
	n.RegisterMethod = "REGISTER_METHOD_AUTH_KEY"
	return n
}

// legacyProxy puts in the cluster what an earlier build left for parent's
// proxy on host: an auth-key Secret with no key id, holding key.
func (w *world) legacyProxy(spec proxySpec, key string) {
	w.t.Helper()
	s := buildAuthKeySecret(w.cfg, spec, key)
	recordHostnames(s, spec.hostnames)
	if err := w.admin.Create(w.ctx, s); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) wantNothingDeleted() {
	w.t.Helper()
	if len(w.hs.deleted) != 0 {
		w.t.Errorf("deleted node ids = %v, want none", w.hs.deleted)
	}
}

// Scenario (a). The legacy proxy "nas" and a hand-built node whose hostname
// is also "nas" both pass every guard. Deleting the Ingress used to delete
// both. Two candidates means the name has not identified anything.
func TestNameMatchWithTwoCandidatesDeletesNeither(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.legacyProxy(ingressProxySpec(ing, "nas"), "not-a-whole-key")
	w.hs.nodes = []headscale.Node{
		node("1", "nas", "nas", "5", "tag:svc"),
		handBuilt("2", "nas", "nas-x7f2"),
	}

	w.remove(ing)

	w.wantNothingDeleted()
	if !w.gone(ing) {
		t.Errorf("the Ingress is still held by its finalizer; leaving a node is a decision, not a failure")
	}
	w.wantOneEvent("Warning", ReasonNodeNotRemoved, `"nas"`, "by hand")
	w.noDenials()
}

// The same tailnet, but the Secret still holds the key the proxy joined
// with and headscale shows which node used it. That is identity: the
// proxy's node goes and the namesake stays, with no name consulted.
func TestLegacyTeardownPrefersTheKeyInTheSecretToTheName(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.legacyProxy(ingressProxySpec(ing, "nas"), legacyKey)
	w.hs.nodes = []headscale.Node{
		handBuilt("2", "nas", "nas-x7f2"),
		joinedWith("1", "nas-1", "5", legacyKeyShown, "tag:svc"),
	}

	w.remove(ing)

	if !reflect.DeepEqual(w.hs.deleted, []string{"1"}) {
		t.Errorf("deleted node ids = %v, want [1], the node that joined with the key in the Secret", w.hs.deleted)
	}
	if !w.hs.hasNode("2") {
		t.Errorf("the hand-built namesake was deleted")
	}
	w.noDenials()
}

// A node that joined with some other key than the one the Secret holds is
// shown by headscale not to be this proxy's, whatever it is called.
func TestNameMatchSkipsANodeThatJoinedWithAnotherKey(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.legacyProxy(ingressProxySpec(ing, "nas"), legacyKey)
	w.hs.nodes = []headscale.Node{
		joinedWith("2", "nas", "92", "hskey-auth-ZyXwVuTsRqPo-", "tag:svc"),
	}

	w.remove(ing)

	w.wantNothingDeleted()
	if !w.gone(ing) {
		t.Errorf("the Ingress is still held by its finalizer")
	}
}

// Scenario (b). A teardown that got as far as deleting the Secrets and then
// failed is retried with only a ServiceAccount left. The retry has no record
// of which node was the proxy's, and used to take that as leave to delete
// whichever node was called "nas".
func TestMissingAuthKeySecretDeletesNoNode(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	if err := w.admin.Create(w.ctx, buildProxyServiceAccount(w.cfg, ingressProxySpec(ing, "nas"))); err != nil {
		t.Fatal(err)
	}
	w.hs.nodes = []headscale.Node{handBuilt("2", "nas", "nas")}

	w.remove(ing)

	w.wantNothingDeleted()
	if !w.gone(ing) {
		t.Errorf("the Ingress is still held by its finalizer")
	}
	if w.exists(&corev1.ServiceAccount{}, "nas-mesh") {
		t.Errorf("the leftover ServiceAccount was not cleaned up")
	}
	w.noDenials()
}

// Scenario (c). A live route with a leftover object labelled for it and for
// a host it does not name. Its ordinary reconcile cleans the leftover up,
// and used to delete the node called "grafana" while it was there.
func TestLiveParentReconcileNeverNameMatches(t *testing.T) {
	web := exposedRoute("web", nil, "web.example.com")
	w := newWorld(t, web)
	stray := httpRouteProxySpec(web, "grafana")
	for _, obj := range []client.Object{buildProxyServiceAccount(w.cfg, stray)} {
		if err := w.admin.Create(w.ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	w.hs.nodes = []headscale.Node{handBuilt("2", "grafana", "grafana")}

	w.mustReconcile(web)

	w.wantNothingDeleted()
	w.noDenials()
}

// The same on a live parent whose leftover is a whole legacy proxy: a host
// it used to name, enrolled before key ids were recorded. Dropping a host
// is not the parent's teardown, and its node is not looked for by name.
func TestRenamedHostOfALegacyProxyNeverNameMatches(t *testing.T) {
	web := exposedRoute("web", nil, "web.example.com")
	w := newWorld(t, web)
	w.legacyProxy(httpRouteProxySpec(web, "grafana"), "not-a-whole-key")
	w.hs.nodes = []headscale.Node{handBuilt("2", "grafana", "grafana")}

	w.mustReconcile(web)

	w.wantNothingDeleted()
	if w.secret("grafana-mesh-authkey") != nil {
		t.Errorf("the proxy for the host the route no longer names was not removed")
	}
	w.noDenials()
}

// Scenario (d). A route arrives at a proxy name still recorded for an
// Ingress that is gone, with a legacy Secret and another hostname. The
// newcomer's reconcile releases the leftover, and used to delete the node
// called "nas" on the way: a node the newcomer has nothing to do with.
func TestSettlingAnOrphanNeverNameMatches(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	gone := exposedIngress("old", nil, "nas.old.example.com")
	w.legacyProxy(ingressProxySpec(gone, "nas"), "not-a-whole-key")
	w.hs.nodes = []headscale.Node{handBuilt("2", "nas", "nas")}

	w.mustReconcile(route)

	w.wantNothingDeleted()
	if len(w.hs.keys) != 1 {
		t.Errorf("%d keys minted, want one: the route enrols a proxy of its own rather than inherit the leftover", len(w.hs.keys))
	}
	w.wantOwner("nas-mesh", "HTTPRoute apps/nas")
	w.noDenials()
}

// Whether a node is the operator's is decided by the tags the operator
// hands out, never by what the parent's annotation says today: anybody who
// can edit the parent can write any tag there.
func TestNameMatchRecognisesOnlyTheOperatorsTags(t *testing.T) {
	for name, tc := range map[string]struct {
		allowed     []string
		wantDeleted []string
	}{
		"a tag only the annotation names": {nil, nil},
		"the same tag once it is allowed": {[]string{"tag:storage"}, []string{"2"}},
	} {
		t.Run(name, func(t *testing.T) {
			ing := exposedIngress("nas", map[string]string{AnnTags: "tag:storage"}, "nas.example.com")
			w := newWorld(t, ing)
			w.cfg.AllowedTags = tc.allowed
			w.legacyProxy(ingressProxySpec(ing, "nas"), "not-a-whole-key")
			w.hs.nodes = []headscale.Node{node("2", "nas", "nas", "5", "tag:storage")}

			w.remove(ing)

			if !reflect.DeepEqual(w.hs.deleted, tc.wantDeleted) {
				t.Errorf("deleted node ids = %v, want %v", w.hs.deleted, tc.wantDeleted)
			}
		})
	}
}

// A Secret that could not be read is not a Secret that is not there. Read as
// "nothing recorded", the failure used to send teardown to the name match;
// now it would have teardown delete the proxy's objects and leave its node.
// Either way the answer is to stop and try again.
func TestAuthKeySecretReadErrorStopsTeardown(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.mustReconcile(ing)
	keyID := w.joined("1", "nas")

	// The Secret is read twice in a teardown: to see whose the proxy is, and
	// then for the key id. It is the second read that fails here; the first
	// failing is TestProxyWhoseRecordCannotBeReadIsNotAdopted's business.
	inner := w.c
	failing, reads := true, 0
	w.c = interceptor.NewClient(inner, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && failing && strings.HasSuffix(key.Name, "-authkey") {
				if reads++; reads > 1 {
					return errors.New("the API server is having a moment")
				}
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	res := w.remove(ing)

	w.wantNothingDeleted()
	if w.gone(ing) || res.RequeueAfter == 0 {
		t.Errorf("the finalizer was released (requeue %v) although the proxy's record could not be read", res.RequeueAfter)
	}
	if w.secret("nas-mesh-authkey") == nil || w.deployment("nas-mesh") == nil {
		t.Errorf("proxy objects were deleted although the node they record was not removed")
	}

	failing = false
	w.mustReconcile(ing)
	if !reflect.DeepEqual(w.hs.deleted, []string{"1"}) || !w.gone(ing) {
		t.Errorf("after the read recovered: deleted %v, Ingress gone %v; want node 1 (key %s) removed and the Ingress released",
			w.hs.deleted, w.gone(ing), keyID)
	}
}

// The name is consulted only on a parent's own teardown: it is being
// deleted, or it carries an expose annotation that says false. A parent
// that a setting merely no longer selects -- an INGRESS_CLASS or
// GATEWAY_NAME that is wrong, which is exactly how every proxy comes to
// look unwanted at once -- has its proxy torn down, braked and dry-run
// gated like any other, and no node looked for by name. So has a parent
// with no expose annotation at all: it was published by DEFAULT_EXPOSE,
// and whether that was turned off or the annotation taken off cannot be
// told apart; either way the parent itself said nothing.
func TestNameFallbackOnlyOnTheParentsOwnTeardown(t *testing.T) {
	type stage struct {
		parent client.Object
		spec   proxySpec
	}
	ingressNas := func() stage {
		ing := exposedIngress("nas", nil, "nas.example.com")
		return stage{ing, ingressProxySpec(ing, "nas")}
	}
	routeNas := func() stage {
		hr := exposedRoute("nas", nil, "nas.example.com")
		return stage{hr, httpRouteProxySpec(hr, "nas")}
	}
	unexpose := func(w *world, obj client.Object) {
		live := w.live(obj)
		ann := live.GetAnnotations()
		ann[AnnExpose] = "false"
		live.SetAnnotations(ann)
		if err := w.admin.Update(w.ctx, live); err != nil {
			w.t.Fatal(err)
		}
	}
	unannotate := func(w *world, obj client.Object) {
		live := w.live(obj)
		ann := live.GetAnnotations()
		delete(ann, AnnExpose)
		live.SetAnnotations(ann)
		if err := w.admin.Update(w.ctx, live); err != nil {
			w.t.Fatal(err)
		}
	}
	// published by DEFAULT_EXPOSE alone, which is then turned off.
	byDefault := func(st func() stage) func() stage {
		return func() stage {
			s := st()
			ann := s.parent.GetAnnotations()
			delete(ann, AnnExpose)
			s.parent.SetAnnotations(ann)
			return s
		}
	}
	defaultOff := func(w *world, _ client.Object) { w.cfg.DefaultExpose = false }
	remove := func(w *world, obj client.Object) {
		if err := w.admin.Delete(w.ctx, obj); err != nil {
			w.t.Fatal(err)
		}
	}
	cases := []struct {
		name     string
		stage    func() stage
		change   func(w *world, obj client.Object)
		byName   bool
		settings string
	}{
		{"Ingress, expose set to false", ingressNas, unexpose, true, ""},
		{"Ingress, expose set to false with DEFAULT_EXPOSE on", ingressNas, func(w *world, obj client.Object) {
			w.cfg.DefaultExpose = true
			unexpose(w, obj)
		}, true, ""},
		{"Ingress, expose annotation removed", ingressNas, unannotate, false, "DEFAULT_EXPOSE"},
		{"Ingress, DEFAULT_EXPOSE turned off", byDefault(ingressNas), defaultOff, false, "DEFAULT_EXPOSE"},
		{"Ingress, deleted", ingressNas, remove, true, ""},
		{"Ingress, published by DEFAULT_EXPOSE, deleted", byDefault(ingressNas), remove, true, ""},
		{"Ingress, INGRESS_CLASS no longer matches", ingressNas, func(w *world, _ client.Object) { w.cfg.IngressClass = "nginx" }, false, "INGRESS_CLASS"},
		{"HTTPRoute, expose set to false", routeNas, unexpose, true, ""},
		{"HTTPRoute, expose annotation removed", routeNas, unannotate, false, "DEFAULT_EXPOSE"},
		{"HTTPRoute, DEFAULT_EXPOSE turned off", byDefault(routeNas), defaultOff, false, "DEFAULT_EXPOSE"},
		{"HTTPRoute, deleted", routeNas, remove, true, ""},
		{"HTTPRoute, GATEWAY_NAME no longer matches", routeNas, func(w *world, _ client.Object) { w.cfg.GatewayName = "gateway/not-the-one" }, false, "GATEWAY_NAME"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.stage()
			w := newWorld(t, st.parent)
			w.legacyProxy(st.spec, "not-a-whole-key")
			w.hs.nodes = []headscale.Node{node("1", "nas", "nas", "5", "tag:svc")}
			tc.change(w, st.parent)
			logs := w.captureLogs()

			w.mustReconcile(st.parent)

			if !w.proxyGone("nas-mesh") {
				t.Errorf("the proxy was not torn down")
			}
			if tc.byName {
				if !reflect.DeepEqual(w.hs.deleted, []string{"1"}) {
					t.Errorf("deleted %v; on the parent's own teardown the one node of its name, under the operator's tag, goes", w.hs.deleted)
				}
				return
			}
			w.wantNothingDeleted()
			if !strings.Contains(strings.Join(*logs, "\n"), tc.settings) {
				t.Errorf("the log does not name %s as why the proxy went:\n%s", tc.settings, strings.Join(*logs, "\n"))
			}
			w.noDenials()
		})
	}
}
