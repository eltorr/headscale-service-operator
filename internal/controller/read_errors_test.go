package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// An error is not an answer. Each test here fails one read that decides
// whether a proxy is still wanted, or whose it is, and checks that the
// operator stops and asks again instead of reading the failure as "gone" or
// "nobody's". Every one of these could be dropped from the code without
// another test noticing.

var errAPIServer = errors.New("etcdserver: request timed out")

// failing wraps the operator's client so that get and list fail where the
// test says. Either may be nil.
func (w *world) failing(get func(client.ObjectKey, client.Object) bool, list func(client.ObjectList, *client.ListOptions) bool) {
	w.c = interceptor.NewClient(w.c, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if get != nil && get(key, obj) {
				return errAPIServer
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			if list != nil && list(l, lo) {
				return errAPIServer
			}
			return c.List(ctx, l, opts...)
		},
	})
}

// ownedByIngress is a proxy "nas-mesh" owned by a live Ingress publishing
// nas.a.example.com, with its node on the tailnet, and a route publishing a
// different hostname that reduces to the same proxy name.
func ownedByIngress(t *testing.T) (w *world, owner *netv1.Ingress, rival client.Object) {
	t.Helper()
	owner = exposedIngress("owner", nil, "nas.a.example.com")
	rival = exposedRoute("rival", nil, "nas.b.example.com")
	w = newWorld(t, owner, rival)
	w.mustReconcile(owner)
	w.joined("1", "nas")
	w.drainEvents()
	return w, owner, rival
}

func (w *world) wantProxyUntouched(owner string) {
	w.t.Helper()
	w.wantNothingDeleted()
	if w.deployment("nas-mesh") == nil || w.secret("nas-mesh-authkey") == nil {
		w.t.Fatalf("the proxy was torn down")
	}
	w.wantOwner("nas-mesh", owner)
	if len(w.hs.keys) != 1 {
		w.t.Errorf("%d keys minted in all; the proxy was re-enrolled for somebody else", len(w.hs.keys))
	}
}

// liveClaim: the owner could not be read. Read as "the owner is gone", the
// rival releases the proxy on its behalf and takes the name.
func TestOwnerThatCannotBeReadIsNotTakenToBeGone(t *testing.T) {
	w, _, rival := ownedByIngress(t)
	w.failing(func(_ client.ObjectKey, obj client.Object) bool {
		_, isIngress := obj.(*netv1.Ingress)
		return isIngress
	}, nil)

	if _, err := w.reconcile(rival); !errors.Is(err, errAPIServer) {
		t.Errorf("reconcile returned %v, want the read failure, to be retried", err)
	}
	w.wantProxyUntouched("Ingress apps/owner")
}

// proxyOwner: the proxy's record could not be read. Skipped, the proxy
// looks unowned, and whoever is reconciling adopts it.
func TestProxyWhoseRecordCannotBeReadIsNotAdopted(t *testing.T) {
	w, _, rival := ownedByIngress(t)
	// An earlier cleanup took the Deployment, so the Secret is the only
	// record of whose the proxy is.
	if err := w.admin.Delete(w.ctx, w.deployment("nas-mesh")); err != nil {
		t.Fatal(err)
	}
	// Only the first read fails: the one that asks whose the proxy is.
	failed := false
	w.failing(func(key client.ObjectKey, obj client.Object) bool {
		if _, isSecret := obj.(*corev1.Secret); isSecret && key.Name == "nas-mesh-authkey" && !failed {
			failed = true
			return true
		}
		return false
	}, nil)

	if _, err := w.reconcile(rival); !errors.Is(err, errAPIServer) {
		t.Errorf("reconcile returned %v, want the read failure, to be retried", err)
	}
	w.wantNothingDeleted()
	if got := w.secret("nas-mesh-authkey").Labels[LabelParentName]; got != "owner" {
		t.Errorf("the proxy's auth-key Secret is now labelled for %q; it was adopted on a failed read", got)
	}
	if w.deployment("nas-mesh") != nil {
		t.Errorf("a Deployment was created for a proxy whose owner could not be read")
	}
}

// claimsOn: the Ingresses that might still want a host could not be listed.
// Read as "none do", the proxy another Ingress shares is torn down.
func TestClaimantsThatCannotBeListedAreNotTakenToBeNone(t *testing.T) {
	first := exposedIngress("first", nil, "nas.example.com")
	second := exposedIngress("second", nil, "nas.example.com")
	w := newWorld(t, first, second)
	w.mustReconcile(first)
	w.joined("1", "nas")
	w.mustReconcile(second)
	w.failing(nil, func(l client.ObjectList, _ *client.ListOptions) bool {
		_, isIngresses := l.(*netv1.IngressList)
		return isIngresses
	})

	if err := w.admin.Delete(w.ctx, first); err != nil {
		t.Fatal(err)
	}
	res := w.mustReconcile(first)

	if w.gone(first) || res.RequeueAfter == 0 {
		t.Errorf("the owner was let go (requeue %v) although who else wants its proxy is not known", res.RequeueAfter)
	}
	w.wantProxyUntouched("Ingress apps/first")
}

// planRelease: a parent's teardown finds something of its own under a proxy
// that another parent owns: here a published Service's device, which no
// route or Ingress can claim or inherit. With no claimant in sight the
// proxy looks like the parent's to tear down, and the node that goes is the
// one the proxy's Secret records: the Service's.
func TestTeardownLeavesAProxyOwnedByAnotherParent(t *testing.T) {
	svc := publishedService("nas", nil, tcpPort("https", 443))
	w := newWorld(t, svc)
	w.mustPublish(svc)
	keyID := w.joined("1", "nas")
	// A leftover of the Ingress that had the name before: still labelled
	// for it, for the same host.
	old := exposedIngress("old", nil, "nas.a.example.com")
	if err := w.admin.Create(w.ctx, old); err != nil {
		t.Fatal(err)
	}
	leftover := buildServeConfig(w.cfg, ingressProxySpec(old, "nas"))
	leftover.Name = "nas-mesh-serve-old"
	if err := w.admin.Create(w.ctx, leftover); err != nil {
		t.Fatal(err)
	}

	w.remove(old)

	if !w.gone(old) {
		t.Errorf("the Ingress is still held by its finalizer")
	}
	if len(w.hs.deleted) != 0 {
		t.Fatalf("deleted nodes %v: the node of the Service's device (key %s) went with an Ingress that did not own it", w.hs.deleted, keyID)
	}
	w.wantProxyUntouched("PublishedService apps/nas")
	w.noDenials()
}

// liveClaim: a proxy recorded for a kind this build does not know, as one
// enrolled by a newer build would be. It cannot be shown to be gone, so it
// is live: the newcomer is refused, and the proxy stays.
func TestParentOfAnUnknownKindIsTakenToBeLive(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	stranger := proxySpec{name: "nas-mesh", hostname: "nas", hostnames: []string{"nas.example.com"},
		parentKind: "TCPRoute", parentNamespace: "apps", parentName: "nas"}
	secret := authKeySecret(w.cfg, stranger, "41")
	recordHostnames(secret, stranger.hostnames)
	if err := w.admin.Create(w.ctx, secret); err != nil {
		t.Fatal(err)
	}
	w.hs.nodes = append(w.hs.nodes, node("1", "nas", "nas", "41", "tag:svc"))
	notedOnce.Delete("unknown-kind/TCPRoute apps/nas/nas")
	logs := w.captureLogs()

	if _, err := w.reconcile(route); !errors.Is(err, errProxyConflict) {
		t.Errorf("reconcile returned %v, want the route refused: the name is taken", err)
	}

	w.wantNothingDeleted()
	if got := w.secret("nas-mesh-authkey"); got == nil || got.Labels[LabelParentKind] != "TCPRoute" {
		t.Errorf("the proxy of a parent kind this build does not know was removed or taken over")
	}
	if len(w.hs.keys) != 0 {
		t.Errorf("a key was minted for a name that is taken")
	}
	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "does not know") && strings.Contains(line, "TCPRoute") {
			said++
		}
	}
	if said == 0 {
		t.Errorf("nothing was logged about a parent kind that could not be checked:\n%s", strings.Join(*logs, "\n"))
	}
}

// The reaper's view of the same thing, and of the one list no other test
// fails by itself: the Services across the cluster, which the egress and
// published proxies' parents are read from. The proxy namespace's own
// Services are a different list, read first.
func TestReaperAbortsWhenTheParentServicesCannotBeListed(t *testing.T) {
	route := exposedRoute("live", nil, "live.example.com")
	svc := egressIn("apps", "ollama")
	w := newWorld(t, route, svc)
	w.mustReconcile(route)
	w.joined("1", "live")
	w.mustReconcile(svc)
	w.joined("2", "egress-apps-ollama")
	w.failing(nil, func(l client.ObjectList, lo *client.ListOptions) bool {
		_, isServices := l.(*corev1.ServiceList)
		return isServices && lo.Namespace == ""
	})

	_, err := w.reapErr(&Reaper{ReapUnrecorded: true})

	if !errors.Is(err, errAPIServer) {
		t.Errorf("the pass returned %v, want it ended by the failed list", err)
	}
	w.wantNothingDeleted()
	if w.deployment("egress-apps-ollama") == nil || w.secret("egress-apps-ollama-authkey") == nil {
		t.Errorf("the egress proxy of a live Service was removed in a pass that could not list Services")
	}
}

func TestReaperLeavesAProxyOfAnUnknownParentKind(t *testing.T) {
	route := exposedRoute("live", nil, "live.example.com")
	w := newWorld(t, route)
	w.mustReconcile(route)
	w.joined("1", "live")
	stranger := proxySpec{name: "nas-mesh", hostname: "nas", parentKind: "TCPRoute", parentNamespace: "apps", parentName: "nas"}
	if err := w.admin.Create(w.ctx, authKeySecret(w.cfg, stranger, "41")); err != nil {
		t.Fatal(err)
	}
	w.hs.nodes = append(w.hs.nodes, node("2", "nas", "nas", "41", "tag:svc"))

	l := w.reap(&Reaper{ReapUnrecorded: true})

	w.wantNothingDeleted()
	if w.secret("nas-mesh-authkey") == nil {
		t.Errorf("the proxy of a parent kind this build does not know was removed")
	}
	if len(l.matching("left alone", "TCPRoute")) != 1 {
		t.Errorf("want one line saying the proxy was left alone and why:%s", l.dump())
	}
	w.noDenials()
}
