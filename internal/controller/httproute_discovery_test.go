package controller

import (
	"context"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// These tests cover what "no such kind" for HTTPRoutes means when a proxy's
// fate depends on whether a route wants it. On a cluster without the Gateway
// API it means there are no routes. On a cluster where the operator watches
// routes it means discovery is failing for a moment, and reading that as "no
// routes" tears down a proxy a live route was about to inherit, or one a live
// route owns.

// withoutHTTPRouteDiscovery makes every read of HTTPRoutes answer the way a
// client does when the API server's discovery does not list the kind. It
// returns a func that brings discovery back.
func (w *world) withoutHTTPRouteDiscovery() (restore func()) {
	w.t.Helper()
	noKind := &meta.NoKindMatchError{
		GroupKind:        schema.GroupKind{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute"},
		SearchedVersions: []string{"v1"},
	}
	isRoute := func(obj any) bool {
		switch u := obj.(type) {
		case *unstructured.Unstructured:
			return u.GetKind() == "HTTPRoute"
		case *unstructured.UnstructuredList:
			return u.GetKind() == "HTTPRouteList"
		}
		return false
	}
	working := w.c
	w.c = interceptor.NewClient(working, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if isRoute(obj) {
				return noKind
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if isRoute(list) {
				return noKind
			}
			return c.List(ctx, list, opts...)
		},
	})
	return func() { w.c = working }
}

// An Ingress is deleted while the HTTPRoute replacing it has not yet taken
// its proxy over. The finalizer must hand the proxy to the route; if it
// cannot find out whether there is one, it must wait.
func TestFinalizerWaitsWhenWatchedHTTPRoutesCannotBeListed(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, ing, route)
	w.mustReconcile(ing)
	w.joined("2", "nas")
	w.wantOwner("nas-mesh", "Ingress apps/nas")

	restore := w.withoutHTTPRouteDiscovery()
	res := w.remove(ing)

	if w.gone(ing) {
		t.Fatalf("the Ingress was let go although its proxy's other claimants could not be listed")
	}
	if res.RequeueAfter == 0 {
		t.Errorf("the finalizer did not ask to be retried")
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes %v during a discovery failure; a live HTTPRoute publishes this hostname", w.hs.deleted)
	}
	if w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil {
		t.Errorf("the proxy was torn down during a discovery failure")
	}

	// Discovery comes back: the route inherits the proxy, node and all.
	restore()
	w.mustReconcile(ing)
	if !w.gone(ing) {
		t.Errorf("the Ingress is still held by its finalizer after discovery recovered")
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes %v; the route should have inherited the proxy", w.hs.deleted)
	}
	w.wantOwner("nas-mesh", "HTTPRoute apps/nas")
	w.noDenials()
}

// The same failure seen from the other side: a parent arrives at a proxy
// name an HTTPRoute owns, and the route cannot be looked up. It must not be
// taken for gone and have its proxy released.
func TestOwningHTTPRouteIsNotTakenForGoneWhenItsKindCannotBeFound(t *testing.T) {
	route := exposedRoute("gitlab", nil, "gitlab.example.com")
	ing := exposedIngress("gitlab-staging", nil, "gitlab.staging.example.com")
	w := newWorld(t, route, ing)
	w.mustReconcile(route)
	w.joined("2", "gitlab")

	restore := w.withoutHTTPRouteDiscovery()
	if _, err := w.reconcile(ing); err == nil {
		t.Errorf("the Ingress reconciled without error although the proxy's owner could not be looked up; it must be retried")
	}
	if len(w.hs.deleted) != 0 || len(w.hs.keys) != 1 {
		t.Errorf("deleted nodes %v and minted %d keys during a discovery failure; want the route's proxy untouched", w.hs.deleted, len(w.hs.keys))
	}
	w.wantOwner("gitlab-mesh", "HTTPRoute apps/gitlab")

	// Once the route can be seen again the Ingress is refused in the
	// ordinary way, for a name that is taken.
	restore()
	if _, err := w.reconcile(ing); err == nil {
		t.Errorf("the colliding Ingress was not refused once the owner could be looked up")
	}
	w.wantOwner("gitlab-mesh", "HTTPRoute apps/gitlab")
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes %v", w.hs.deleted)
	}
	w.noDenials()
}

// With HTTPRoute watching off (WATCH_HTTPROUTES=false) the kind is not
// expected to exist, and its absence is what it always was: no routes. An
// Ingress-only cluster must still be able to delete an Ingress.
func TestIngressOnlyClusterStillCleansUpWithoutTheHTTPRouteKind(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	second := exposedIngress("nas-staging", nil, "nas.staging.example.com")
	w := newWorld(t, ing, second)
	w.cfg.SkipHTTPRoutes = true
	w.withoutHTTPRouteDiscovery()

	w.mustReconcile(ing)
	w.joined("2", "nas")
	// A colliding parent looks the owner up; an Ingress owner is found
	// whatever the state of the HTTPRoute kind.
	if _, err := w.reconcile(second); err == nil {
		t.Errorf("the colliding Ingress was not refused")
	}

	res := w.remove(ing)
	if !w.gone(ing) || res.RequeueAfter != 0 {
		t.Fatalf("the Ingress was not let go on a cluster with no HTTPRoute kind (requeue %v)", res.RequeueAfter)
	}
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes = %v, want [2]", w.hs.deleted)
	}
	if !w.proxyGone("nas-mesh") {
		t.Errorf("the proxy outlived its Ingress")
	}
	w.noDenials()
}

// A proxy recorded for an HTTPRoute, on an operator told not to watch them:
// "no such kind" there still reads as the route being gone, as it did.
func TestUnwatchedHTTPRouteOwnerWithNoKindCountsAsGone(t *testing.T) {
	route := exposedRoute("gitlab", nil, "gitlab.example.com")
	ing := exposedIngress("gitlab-staging", nil, "gitlab.staging.example.com")
	w := newWorld(t, route, ing)
	w.mustReconcile(route)
	w.joined("2", "gitlab")

	w.cfg.SkipHTTPRoutes = true
	w.withoutHTTPRouteDiscovery()
	w.mustReconcile(ing)

	w.wantOwner("gitlab-mesh", "Ingress apps/gitlab-staging")
	if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
		t.Errorf("deleted nodes = %v, want the vanished route's node [2]", w.hs.deleted)
	}
}
