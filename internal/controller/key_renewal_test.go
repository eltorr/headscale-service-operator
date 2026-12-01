package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover a proxy whose key can no longer get it onto the tailnet.
// A pre-auth key registers one node, once, within a day. The operator minted
// one when the auth-key Secret was first created and never again, so a pod
// that could not start for a day, or whose node was deleted in headscale,
// retried a dead key for ever.
//
// The rule under test: a new key is minted only when no node registered with
// the recorded key AND that key is used up or lapsed. A proxy that has a
// node, or is still waiting on a good key, is left exactly as it is.

// restartAnnotation is spelled out so the name is pinned: it is compared
// against Deployments written by earlier reconciles, and a rename would
// restart every proxy that ever had its key replaced.
var restartAnnotation = Domain() + "/restart-for-key"

// renewalWorld is a world with a clock that the reconciler and the fake
// control plane share, and one Ingress proxy already enrolled.
type renewalWorld struct {
	*world
	now    time.Time
	parent client.Object
	oldKey headscale.PreAuthKey
}

func newRenewalWorld(t *testing.T, parent client.Object) *renewalWorld {
	t.Helper()
	rw := &renewalWorld{world: newWorld(t, parent), parent: parent}
	rw.now = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return rw.now }
	rw.cfg.Clock = clock
	rw.hs.clock = clock

	rw.mustReconcile(parent)
	if len(rw.hs.keys) != 1 {
		t.Fatalf("minted %d keys at enrolment, want 1", len(rw.hs.keys))
	}
	rw.oldKey = rw.hs.keys[0]
	// The pod has run: containerboot wrote its node identity.
	state := rw.secret(rw.proxy() + "-state")
	state.Data = map[string][]byte{"_machinekey": []byte("old-identity")}
	if err := rw.admin.Update(rw.ctx, state); err != nil {
		t.Fatal(err)
	}
	// Other people's nodes: a tailnet on which no node at all shows the key
	// it joined with is a listing that is not believed (see
	// TestKeyNotRenewedOnAListingThatShowsNoNodesOrNoKeys).
	rw.hs.nodes = []headscale.Node{handBuilt("91", "elsewhere", "elsewhere")}
	rw.hs.keyLists, rw.hs.nodeLookups = 0, 0
	return rw
}

func (rw *renewalWorld) proxy() string {
	if _, ok := rw.parent.(*corev1.Service); ok {
		return "egress-apps-ollama"
	}
	return "nas-mesh"
}

// keyUsed marks the enrolment key as having registered a node.
func (rw *renewalWorld) keyUsed() {
	rw.hs.keys[0].Used = true
}

func (rw *renewalWorld) nodeJoined() {
	rw.keyUsed()
	rw.hs.nodes = []headscale.Node{node("2", strings.TrimSuffix(rw.proxy(), "-mesh"), strings.TrimSuffix(rw.proxy(), "-mesh"), rw.oldKey.ID, "tag:svc")}
}

func authKeyOf(s *corev1.Secret) string {
	if v, ok := s.StringData["TS_AUTHKEY"]; ok {
		return v
	}
	return string(s.Data["TS_AUTHKEY"])
}

// wantRenewed asserts the whole of a renewal: a new key in the Secret with
// its id recorded, the stale node identity gone, and the pod made to restart.
func (rw *renewalWorld) wantRenewed() headscale.PreAuthKey {
	rw.t.Helper()
	if len(rw.hs.keys) != 2 {
		rw.t.Fatalf("minted %d keys in all, want the enrolment key and one replacement", len(rw.hs.keys))
	}
	fresh := rw.hs.keys[1]
	secret := rw.secret(rw.proxy() + "-authkey")
	if got := authKeyOf(secret); got != fresh.Key {
		rw.t.Errorf("Secret holds key %q, want the replacement %q", got, fresh.Key)
	}
	if got := secret.Labels[keyIDLabel]; got != fresh.ID {
		rw.t.Errorf("recorded key id = %q, want the replacement's %q", got, fresh.ID)
	}
	if secret.Labels[LabelParentName] != rw.parent.GetName() {
		rw.t.Errorf("the Secret lost its parent labels: %v", secret.Labels)
	}
	if state := rw.secret(rw.proxy() + "-state"); state == nil || len(state.Data) != 0 {
		rw.t.Errorf("the state Secret still holds the old node identity (or is gone): %v", state)
	}
	if got := rw.deployment(rw.proxy()).Spec.Template.Annotations[restartAnnotation]; got != fresh.ID {
		rw.t.Errorf("pod template %s = %q, want %q so the pod restarts onto the new key", restartAnnotation, got, fresh.ID)
	}
	return fresh
}

// wantUntouched asserts that nothing about the proxy's credentials moved.
func (rw *renewalWorld) wantUntouched() {
	rw.t.Helper()
	if len(rw.hs.keys) != 1 {
		rw.t.Errorf("minted %d keys in all, want only the enrolment key", len(rw.hs.keys))
	}
	if len(rw.hs.expired) != 0 {
		rw.t.Errorf("expired keys %v", rw.hs.expired)
	}
	secret := rw.secret(rw.proxy() + "-authkey")
	if got := authKeyOf(secret); got != rw.oldKey.Key {
		rw.t.Errorf("Secret holds key %q, want the enrolment key left in place", got)
	}
	if got := string(rw.secret(rw.proxy() + "-state").Data["_machinekey"]); got != "old-identity" {
		rw.t.Errorf("node identity in the state Secret = %q, want it left alone", got)
	}
	if ann := rw.deployment(rw.proxy()).Spec.Template.Annotations; len(ann) != 0 {
		rw.t.Errorf("pod template annotations %v would restart the proxy", ann)
	}
}

// The node was deleted in headscale. The key that made it is used up, so the
// pod can never register again with it.
func TestKeyRenewedWhenNodeIsGoneAndKeyWasUsed(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()

	rw.mustReconcile(rw.parent)

	rw.wantRenewed()
	// Used but not yet lapsed: withdrawn before being replaced, and named by
	// its id. Headscale 0.29 expires a key by id only; the key string the
	// operator used to send does not withdraw anything there.
	if !reflect.DeepEqual(rw.hs.expired, []string{rw.oldKey.ID}) {
		t.Errorf("expired keys = %v, want the old key's id %q", rw.hs.expired, rw.oldKey.ID)
	}
	if exp := rw.hs.keys[0].Expiration; exp.After(rw.now) {
		t.Errorf("the used key is still current until %v after being replaced", exp)
	}

	// The replacement is valid and unused; the next pass must wait on it, and
	// must not restart the pod a second time.
	template := rw.deployment(rw.proxy()).Spec.Template
	rw.mustReconcile(rw.parent)
	if len(rw.hs.keys) != 2 {
		t.Errorf("a second reconcile minted again: %d keys", len(rw.hs.keys))
	}
	if !reflect.DeepEqual(rw.deployment(rw.proxy()).Spec.Template, template) {
		t.Errorf("a second reconcile changed the pod template again")
	}
	rw.noDenials()
}

// The pod could not start for a day. Nothing ever used the key.
func TestKeyRenewedWhenKeyLapsedUnused(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.now = rw.now.Add(25 * time.Hour)

	rw.mustReconcile(rw.parent)

	fresh := rw.wantRenewed()
	if len(rw.hs.expired) != 0 {
		t.Errorf("expired keys %v; a key that has already lapsed needs no withdrawing", rw.hs.expired)
	}
	if !fresh.Expiration.Equal(rw.now.Add(24 * time.Hour)) {
		t.Errorf("replacement expires %v, want a day from now", fresh.Expiration)
	}
	rw.noDenials()
}

func TestKeyRenewedForEgressProxy(t *testing.T) {
	rw := newRenewalWorld(t, egressIn("apps", "ollama"))
	rw.keyUsed()

	rw.mustReconcile(rw.parent)

	rw.wantRenewed()
	rw.noDenials()
}

// The ordinary state of every healthy proxy: joined long ago, key used and
// lapsed. It must cost one node lookup and no key listing.
func TestKeyNotRenewedWhileNodeExists(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.nodeJoined()
	rw.now = rw.now.Add(30 * 24 * time.Hour)

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	if rw.hs.keyLists != 0 {
		t.Errorf("listed keys %d times for a proxy whose node exists", rw.hs.keyLists)
	}
	if rw.hs.nodeLookups != 1 {
		t.Errorf("looked the node up %d times, want once", rw.hs.nodeLookups)
	}
	rw.noDenials()
}

// Minted, pod still pulling its image: the key is good and waiting.
func TestKeyNotRenewedWhileValidAndUnused(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.now = rw.now.Add(23 * time.Hour)

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	rw.noDenials()
}

// A Secret written before key ids were recorded gives nothing to look a node
// up by. Guessing by name is what the id replaced; leave it alone.
func TestLegacySecretWithoutKeyIDIsLeftAlone(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	secret := rw.secret("nas-mesh-authkey")
	delete(secret.Labels, keyIDLabel)
	if err := rw.admin.Update(rw.ctx, secret); err != nil {
		t.Fatal(err)
	}
	before := rw.secret("nas-mesh-authkey").ResourceVersion
	rw.keyUsed()
	rw.now = rw.now.Add(25 * time.Hour)

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	if got := rw.secret("nas-mesh-authkey").ResourceVersion; got != before {
		t.Errorf("the legacy Secret was rewritten")
	}
	if rw.hs.keyLists != 0 || rw.hs.nodeLookups != 0 {
		t.Errorf("asked headscale about a proxy with no recorded key id (%d key lists, %d node lookups)", rw.hs.keyLists, rw.hs.nodeLookups)
	}
	rw.noDenials()
}

// The pod registers between the node lookup and the key listing. The key now
// reads as used, and acting on the earlier "no node" would wipe the identity
// of a proxy that has just joined and send it round again as "nas-1".
func TestKeyNotRenewedWhenNodeJoinsBetweenTheTwoChecks(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.hs.onKeyList = rw.nodeJoined

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	rw.noDenials()
}

// The Secret's copy of the key is gone, and the only key string left is the
// one in headscale's listing, which is masked. The old key must still be
// withdrawn, by its id; the masked string names nothing and used to be sent.
func TestUsedKeyIsWithdrawnWithoutItsKeyString(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	secret := rw.secret("nas-mesh-authkey")
	secret.Data, secret.StringData = nil, nil
	if err := rw.admin.Update(rw.ctx, secret); err != nil {
		t.Fatal(err)
	}

	rw.mustReconcile(rw.parent)

	rw.wantRenewed()
	if !reflect.DeepEqual(rw.hs.expired, []string{rw.oldKey.ID}) {
		t.Errorf("expired keys = %v, want the old key's id %q", rw.hs.expired, rw.oldKey.ID)
	}
	rw.noDenials()
}

// The replacement key could not be stored, so nothing will ever use it. It
// is withdrawn, again by id.
func TestReplacementKeyThatCannotBeStoredIsWithdrawn(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	refused := errors.New("the object has been modified")
	failing := interceptor.NewClient(rw.c, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if s, ok := obj.(*corev1.Secret); ok && s.Name == "nas-mesh-authkey" && s.Annotations[restartAnnotation] != "" {
				return refused
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	spec := ingressProxySpec(rw.parent.(*netv1.Ingress), "nas")

	renewed, err := renewDeadAuthKey(rw.ctx, failing, rw.hs, rw.cfg, spec, rw.secret("nas-mesh-authkey"), rw.cfg.Tags, "")
	if renewed.renewed || !errors.Is(err, refused) {
		t.Fatalf("renewDeadAuthKey = %v, %v; want the store failure reported", renewed, err)
	}
	if len(rw.hs.keys) != 2 {
		t.Fatalf("minted %d keys in all, want the enrolment key and one replacement", len(rw.hs.keys))
	}
	if want := []string{rw.oldKey.ID, rw.hs.keys[1].ID}; !reflect.DeepEqual(rw.hs.expired, want) {
		t.Errorf("expired keys = %v, want the old key and the unstored replacement, by id: %v", rw.hs.expired, want)
	}
	if got := authKeyOf(rw.secret("nas-mesh-authkey")); got != rw.oldKey.Key {
		t.Errorf("the Secret holds %q after a failed store", got)
	}
}

// A replacement whose mint is refused leaves the proxy with the node identity
// it has: emptied first, it would have had neither.
func TestARefusedReplacementLeavesTheNodeIdentity(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	state := rw.secret("nas-mesh-state")
	state.Data = map[string][]byte{"_machinekey": []byte("kept")}
	if err := rw.admin.Update(rw.ctx, state); err != nil {
		t.Fatal(err)
	}
	spec := ingressProxySpec(rw.parent.(*netv1.Ingress), "nas")
	wrong := alteredMint{rw.hs, func(k *headscale.PreAuthKey) { k.Reusable = true }}
	if _, err := renewDeadAuthKey(rw.ctx, rw.c, wrong, rw.cfg, spec, rw.secret("nas-mesh-authkey"), rw.cfg.Tags, ""); err == nil {
		t.Fatal("a reusable replacement was accepted")
	}
	if got := rw.secret("nas-mesh-state").Data["_machinekey"]; string(got) != "kept" {
		t.Errorf("the node identity was emptied before the mint was known to be good")
	}
}

// Headscale lists every user's keys in one answer, so the recorded key is
// found by its id whoever it was minted under: here, under a user that
// HEADSCALE_USER no longer names.
func TestKeyRenewedWhenItWasMintedUnderAnotherUser(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.cfg.User = "someone-else@example.com"

	rw.mustReconcile(rw.parent)

	rw.wantRenewed()
	rw.noDenials()
}

// Not being able to list keys is not the same as the key not being listed.
func TestKeyNotRenewedWhenTheKeyListingFails(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.hs.keyListErr = errors.New("dial tcp: connection refused")

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	rw.noDenials()
}

// A key headscale does not list cannot be shown to be spent or lapsed.
func TestKeyNotRenewedWhenHeadscaleDoesNotListIt(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.hs.keys[0].ID = "moved"

	rw.mustReconcile(rw.parent)

	if len(rw.hs.keys) != 1 || authKeyOf(rw.secret("nas-mesh-authkey")) != rw.oldKey.Key {
		t.Errorf("replaced a key whose state is unknown")
	}
	rw.noDenials()
}

// A control plane that cannot be asked is not evidence of anything, and must
// not stop the rest of the proxy from being kept up to date.
func TestKeyNotRenewedWhenHeadscaleCannotBeAsked(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.hs.listErr = errors.New("dial tcp: connection refused")
	before := rw.deployment("nas-mesh").ResourceVersion

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
	if got := rw.deployment("nas-mesh").ResourceVersion; got == before {
		t.Errorf("the Deployment was not reconciled because the key check failed")
	}
	rw.noDenials()
}

// The new key reaches the Secret in one write and the restart reaches the
// Deployment in another. If the second is lost, the pod goes on retrying the
// dead key while the Secret holds a good one that nothing will ever replace.
func TestRestartIsNotLostWhenTheDeploymentWriteFails(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.mustReconcile(rw.parent)
	fresh := rw.wantRenewed()

	// As if the Deployment update had been refused: the template is as it was.
	dep := rw.deployment("nas-mesh")
	dep.Spec.Template.Annotations = nil
	if err := rw.admin.Update(rw.ctx, dep); err != nil {
		t.Fatal(err)
	}

	rw.mustReconcile(rw.parent)

	if got := rw.deployment("nas-mesh").Spec.Template.Annotations[restartAnnotation]; got != fresh.ID {
		t.Errorf("pod template %s = %q after the retry, want %q", restartAnnotation, got, fresh.ID)
	}
	if len(rw.hs.keys) != 2 {
		t.Errorf("the retry minted again: %d keys", len(rw.hs.keys))
	}
	rw.noDenials()
}

// nodeIDAnnotation and keyRenewedAtAnnotation are spelled out so the names
// are pinned: both are read back from Secrets written by earlier runs.
var (
	nodeIDAnnotation       = Domain() + "/node-id"
	keyRenewedAtAnnotation = Domain() + "/key-renewed-at"
)

// noNodes and noKeyIDs are two ways a node listing can come back wrong with
// a 200: empty, and in a shape that drops the key each node joined with.
func noNodes([]headscale.Node) []headscale.Node { return nil }

func noKeyIDs(nodes []headscale.Node) []headscale.Node {
	for i := range nodes {
		nodes[i].PreAuthKey = nil
	}
	return nodes
}

// joinedAndSeen is a proxy whose node joined and was seen by a reconcile,
// so that what the operator knows of it is on record.
func joinedAndSeen(t *testing.T) *renewalWorld {
	t.Helper()
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.nodeJoined()
	rw.hs.nodes = append(rw.hs.nodes, handBuilt("90", "bystander", "bystander"))
	rw.mustReconcile(rw.parent)
	rw.hs.keyLists, rw.hs.nodeLookups, rw.hs.nodeGets = 0, 0, 0
	return rw
}

// A renewal wipes the proxy's node identity, so "no node joined with this
// key" has to be true, not merely what a listing said. A listing that comes
// back empty, or without the key each node joined with, says it about every
// proxy at once, and each then had its state wiped and its key replaced on
// every resync.
func TestKeyNotRenewedOnAListingThatShowsNoNodesOrNoKeys(t *testing.T) {
	for name, view := range map[string]func([]headscale.Node) []headscale.Node{
		"an empty listing":             noNodes,
		"a listing that drops key ids": noKeyIDs,
	} {
		t.Run(name, func(t *testing.T) {
			rw := joinedAndSeen(t)
			rw.hs.listView = view
			// Said once per process for a proxy, and both cases share a name.
			notedOnce.Delete("listing/nas-mesh")
			notedOnce.Delete("node-still-there/2/nas-mesh")
			logs := rw.captureLogs()

			// Resync after resync, for as long as headscale answers like this.
			for i := 0; i < 5; i++ {
				rw.mustReconcile(rw.parent)
				rw.now = rw.now.Add(10 * time.Minute)
			}

			rw.wantUntouched()
			if !rw.hs.hasNode("2") {
				t.Errorf("the proxy's node was removed")
			}
			said := 0
			for _, line := range *logs {
				if strings.Contains(line, "is not taken to mean the proxy has no node") || strings.Contains(line, "the listing is not believed") {
					said++
				}
			}
			if said == 0 {
				t.Errorf("nothing was logged about a node listing that was not believed:\n%s", strings.Join(*logs, "\n"))
			}
			rw.noDenials()
		})
	}
}

// The same on a tailnet that has never had a keyed node in its listing: a
// proxy whose key was used, with no record of its node anywhere.
func TestKeyNotRenewedOnAnEmptyListingWithNoNodeOnRecord(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.hs.nodes = nil

	rw.mustReconcile(rw.parent)

	rw.wantUntouched()
}

// The node the proxy was last seen as is on record. Before its identity is
// wiped, headscale is asked about that node by id, and only "not found"
// lets the renewal go ahead.
func TestKeyNotRenewedWhileTheRecordedNodeStillExists(t *testing.T) {
	// Its own node comes back without a key; the bystander's keeps its key,
	// so the listing does not look wrong as a whole.
	partial := func(nodes []headscale.Node) []headscale.Node {
		for i := range nodes {
			if nodes[i].ID == "2" {
				nodes[i].PreAuthKey = nil
			}
		}
		return nodes
	}

	t.Run("recorded on the Secret", func(t *testing.T) {
		rw := joinedAndSeen(t)
		if got := rw.secret("nas-mesh-authkey").Annotations[nodeIDAnnotation]; got != "2" {
			t.Fatalf("node id recorded on the Secret = %q, want 2", got)
		}
		rw.hs.listView = partial

		rw.mustReconcile(rw.parent)

		rw.wantUntouched()
		if rw.hs.nodeGets == 0 {
			t.Errorf("headscale was not asked about the recorded node by id")
		}
	})

	t.Run("recorded only in the status annotation", func(t *testing.T) {
		rw := joinedAndSeen(t)
		s := rw.secret("nas-mesh-authkey")
		delete(s.Annotations, nodeIDAnnotation)
		if err := rw.admin.Update(rw.ctx, s); err != nil {
			t.Fatal(err)
		}
		if st := rw.status(rw.parent); len(st) != 1 || st[0].NodeID != "2" {
			t.Fatalf("status = %+v, want node 2 reported", st)
		}
		rw.hs.listView = partial

		rw.mustReconcile(rw.parent)

		rw.wantUntouched()
	})

	t.Run("headscale cannot say whether it exists", func(t *testing.T) {
		rw := joinedAndSeen(t)
		rw.hs.listView = partial
		rw.hs.getErr = &headscale.APIError{Status: 500, Method: "GET", Path: "/api/v1/node/2"}

		rw.mustReconcile(rw.parent)

		rw.wantUntouched()
	})

	t.Run("it is gone, and the key is replaced", func(t *testing.T) {
		rw := joinedAndSeen(t)
		rw.hs.nodes = rw.hs.nodes[1:] // deleted in headscale; the bystander stays

		rw.mustReconcile(rw.parent)

		rw.wantRenewed()
		if rw.hs.nodeGets != 1 {
			t.Errorf("GetNode calls = %d, want the one that confirmed the node is gone", rw.hs.nodeGets)
		}
		if got, ok := rw.secret("nas-mesh-authkey").Annotations[nodeIDAnnotation]; ok {
			t.Errorf("the Secret still records node %q, which the replacement key has nothing to do with", got)
		}
	})
}

// The node id is written once, when the node is first seen, and a healthy
// proxy costs no write after that.
func TestNodeIDIsRecordedOnceWhenTheNodeIsSeen(t *testing.T) {
	rw := joinedAndSeen(t)
	version := rw.secret("nas-mesh-authkey").ResourceVersion

	rw.mustReconcile(rw.parent)
	rw.mustReconcile(rw.parent)

	if got := rw.secret("nas-mesh-authkey"); got.Annotations[nodeIDAnnotation] != "2" || got.ResourceVersion != version {
		t.Errorf("node id %q, Secret rewritten %v; want it recorded and the Secret left alone afterwards",
			got.Annotations[nodeIDAnnotation], got.ResourceVersion != version)
	}
	rw.noDenials()
}

// However the evidence was arrived at, one proxy is re-keyed at most once a
// day. A wrong conclusion then costs one restart, not one every resync.
func TestKeyIsRenewedAtMostOnceADay(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.keyUsed()
	rw.mustReconcile(rw.parent)
	first := rw.wantRenewed()
	if got := rw.secret("nas-mesh-authkey").Annotations[keyRenewedAtAnnotation]; got != rw.now.UTC().Format(time.RFC3339) {
		t.Fatalf("renewal time on the Secret = %q, want %s", got, rw.now.UTC().Format(time.RFC3339))
	}

	// The replacement is used up in turn and its node is nowhere to be seen:
	// the same evidence, an hour later, and every resync after that.
	rw.hs.keys[1].Used = true
	logs := rw.captureLogs()
	for i := 0; i < 6; i++ {
		rw.now = rw.now.Add(time.Hour)
		rw.mustReconcile(rw.parent)
	}
	if len(rw.hs.keys) != 2 || authKeyOf(rw.secret("nas-mesh-authkey")) != first.Key {
		t.Fatalf("the key was replaced again within a day: %d keys minted in all", len(rw.hs.keys))
	}
	if len(rw.hs.expired) != 1 {
		t.Errorf("expired keys %v; the held renewal must not withdraw the key either", rw.hs.expired)
	}
	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "at most once in 24h") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("%d lines say the renewal is being held, want one:\n%s", said, strings.Join(*logs, "\n"))
	}

	rw.now = rw.now.Add(18 * time.Hour)
	rw.mustReconcile(rw.parent)
	if len(rw.hs.keys) != 3 {
		t.Errorf("%d keys minted in all a day after the first renewal, want the second replacement", len(rw.hs.keys))
	}
	rw.noDenials()
}
