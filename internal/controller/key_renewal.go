// Replacing a pre-auth key that can no longer get its proxy onto the tailnet.
//
// A key registers one node, once, within a day of being minted. It used to be
// minted only when the auth-key Secret did not exist, so nothing recovered a
// proxy whose pod could not start for a day (the key lapsed unused) or whose
// node was deleted in headscale (the key is used up): the pod retried a dead
// key for as long as it lived.
//
// The evidence that a key is dead has to be strict, because the remedy wipes
// the proxy's node identity. All of these must hold:
//
//   - no node registered with the recorded key, in a listing that shows at
//     least one node with a key (an empty one, or one that leaves keys out,
//     is not believed);
//   - headscale reports that key as used, or as past its expiry;
//   - the node the proxy was last seen as, when one is on record, is
//     answered "not found" when asked for by id;
//   - the proxy's key has not been replaced already in the last 24 hours.
//
// A node existing settles it at once -- the proxy is on the tailnet, whatever
// its key looks like -- and is also the cheap question, so it is asked first
// and a healthy proxy costs one node lookup per reconcile and no key listing.
// A key that is unused and unexpired is simply still waiting for its pod.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// AnnRestartForKey carries the id of a replacement key, on the auth-key
// Secret and on the proxy's pod template.
//
// A pod reads its key from the Secret once, at start, so a new key means
// nothing until the pod restarts; changing the pod template is what makes
// the Deployment do that. The annotation is written to the Secret in the
// same update as the key itself and copied to the template on every
// reconcile after, so a Deployment write that fails is made good on the
// retry. Without the copy on the Secret the retry would find a valid, unused
// key, rightly decline to replace it, and never restart the pod onto it.
//
// A proxy whose key was never replaced has neither annotation, so upgrading
// the operator restarts nothing.
var AnnRestartForKey = key("restart-for-key")

var (
	// AnnNodeID records, on a proxy's auth-key Secret, the id of the node
	// that joined with its key, from the first reconcile that sees it.
	AnnNodeID = key("node-id")
	// AnnKeyRenewedAt records, on the same Secret, when its key was last
	// replaced.
	AnnKeyRenewedAt = key("key-renewed-at")
)

// renewalInterval is the least time between two replacements of one
// proxy's key. It is also how long a fresh key lasts, so a replacement that
// was simply never used is replaced again as soon as it lapses.
const renewalInterval = authKeyTTL

// authKeyData is the key under which the pre-auth key sits in its Secret,
// named after the environment variable containerboot reads it into.
const authKeyData = "TS_AUTHKEY"

// notedOnce remembers what has already been logged about a proxy, so a state
// that will not change by itself is reported once per process rather than on
// every resync.
var notedOnce sync.Map

func noteOnce(what, proxy string) bool {
	_, seen := notedOnce.LoadOrStore(what+"/"+proxy, true)
	return !seen
}

// mintKey asks headscale for a single-use key carrying tags and takes the
// answer only if it is that. Everything recorded about the proxy afterwards,
// its tags above all, is what was asked for; a headscale that handed back a
// reusable key, or one with other tags or none, would otherwise put a node
// on the tailnet with the reach of the operator's user while the status said
// tag:svc. Such a key is withdrawn and the mint fails.
func mintKey(ctx context.Context, hs headscale.API, cfg Config, tags []string) (*headscale.PreAuthKey, error) {
	key, err := hs.CreatePreAuthKey(ctx, cfg.User, tags, authKeyTTL)
	if err != nil {
		return nil, fmt.Errorf("mint pre-auth key: %w", err)
	}
	if key == nil {
		return nil, errors.New("headscale answered a mint with no key")
	}
	if why := mintedWrong(key, tags); why != "" {
		if xerr := expireMinted(ctx, hs, key); xerr != nil {
			log.FromContext(ctx).Error(xerr, "expiring a pre-auth key that is not what was asked for; it lapses by itself", "keyID", key.ID)
			return nil, fmt.Errorf("headscale minted a pre-auth key that is not what was asked for (%s); it is not used, but it could not be withdrawn and stays valid until it lapses: %v", why, xerr)
		}
		return nil, fmt.Errorf("headscale minted a pre-auth key that is not what was asked for (%s); it was withdrawn and is not used", why)
	}
	return key, nil
}

// mintedWrong says how a minted key differs from a single-use key with
// exactly tags, or "" when it is one.
func mintedWrong(key *headscale.PreAuthKey, tags []string) string {
	switch {
	case key == nil:
		return "no key in the answer"
	case key.Key == "":
		return "no key string in the answer"
	case key.Reusable:
		return "it is reusable"
	case !sameTags(key.ACLTags, tags):
		return fmt.Sprintf("it carries tags %v, not %v", key.ACLTags, tags)
	}
	return ""
}

// sameTags is whether two tag lists name the same tags, in any order.
func sameTags(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, t := range a {
		seen[t]++
	}
	for _, t := range b {
		if seen[t] == 0 {
			return false
		}
		seen[t]--
	}
	return true
}

// expireMinted withdraws a key this process has just minted and will not
// use. The id is in the answer to the mint, so it is always to hand here. A
// headscale that sent none has given nothing to name the key by; that is an
// error for the caller to log, and the key then lapses at its own date.
func expireMinted(ctx context.Context, hs headscale.API, key *headscale.PreAuthKey) error {
	if key == nil || key.ID == "" {
		return errors.New("headscale returned no id for the key it minted, so the key cannot be withdrawn")
	}
	// The caller may be on its way out: a shutdown between the mint and the
	// store cancels its context, and the key would stay valid for a day.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return withdrawMinted(ctx, hs, key.ID)
}

// withdrawMinted expires a just-minted key through whatever stands between
// the caller and headscale. The dry-run guard refuses ExpirePreAuthKey; it
// lets this through, and says why (dryRunAPI.withdrawMinted).
func withdrawMinted(ctx context.Context, hs headscale.API, id string) error {
	if w, ok := hs.(interface {
		withdrawMinted(context.Context, string) error
	}); ok {
		return w.withdrawMinted(ctx, id)
	}
	return hs.ExpirePreAuthKey(ctx, id)
}

// keyCheck is what renewDeadAuthKey found out about a proxy.
type keyCheck struct {
	// renewed is whether the key was replaced.
	renewed bool
	// node is the node that joined with the recorded key, nil when there is
	// none. It is passed back because the lookup is the one call to
	// headscale a healthy proxy costs per reconcile, and whoever reports on
	// the proxy afterwards must not pay for it a second time.
	node *headscale.Node
	// nodeKnown is whether headscale answered that question at all. It did
	// not for a proxy with no recorded key id, or when the call failed.
	nodeKnown bool
}

// renewDeadAuthKey replaces the key in secret when it can be shown to be
// dead, and otherwise leaves everything exactly as it is. It reports whether
// it replaced the key, and the proxy's node as it found it. An error means
// nothing was decided; the next reconcile asks again.
//
// reported is the node id the parent's status annotation last gave for this
// proxy, "" when it gave none; see confirmNodeGone.
func renewDeadAuthKey(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, secret *corev1.Secret, tags []string, reported string) (keyCheck, error) {
	l := log.FromContext(ctx).WithValues("host", spec.hostname, "proxy", spec.name)

	keyID := secret.Labels[LabelKeyID]
	if keyID == "" {
		// Written before key ids were recorded. Without the id the only way
		// to look for this proxy's node is by name, and a name match is not
		// evidence of anything. Whether it joined cannot be known, so its
		// key is not touched.
		if noteOnce("legacy", spec.name) {
			l.V(1).Info("auth-key Secret has no recorded key id; whether its proxy joined cannot be checked, so its key is left alone")
		}
		return keyCheck{}, nil
	}

	n, err := hs.FindNodeByKeyID(ctx, keyID)
	if err != nil {
		return keyCheck{}, fmt.Errorf("looking for the node of key %s: %w", keyID, err)
	}
	if n != nil {
		return seen(ctx, c, secret, n), nil
	}
	// As far as that answer goes, no node has joined with this key.
	none := keyCheck{nodeKnown: true}

	// One listing of every key on the tailnet: headscale has no narrower
	// call, and it is reached only for a proxy with no node. The key is
	// picked out by its id, so it is found whichever user it was minted under.
	key, err := hs.FindPreAuthKey(ctx, keyID)
	if err != nil {
		return none, fmt.Errorf("listing pre-auth keys: %w", err)
	}
	if key == nil {
		// Deleted in headscale. It cannot be shown to be used or lapsed, so
		// it is not replaced.
		if noteOnce("unlisted", spec.name) {
			l.Info("no node has joined with the recorded pre-auth key, and headscale does not list that key; leaving it alone. If the proxy is not on the tailnet, "+reenrolByHand(spec)+". If headscale has no node for it, start at the Secrets",
				"keyID", keyID, "secret", secret.Name)
		}
		return none, nil
	}

	lapsed := key.Expired(cfg.now())
	if !key.Used && !lapsed {
		// Good and waiting. The pod has not got as far as using it yet.
		return none, nil
	}

	// The key is dead on headscale's word. What follows wipes the proxy's
	// node identity, so "it has no node" now has to be true and not merely
	// what one lookup said.
	//
	// The nodes are read again, as a whole. "No node" was read before "key
	// used", and a pod can register in between: acting on the stale answer
	// would wipe the identity of a proxy that has just joined and send it
	// round again as "<name>-1". And a listing can come back with a 200 and
	// be wrong: empty, or in a shape that leaves out the key each node
	// joined with. Either says "no node" about every proxy at once, and
	// each then had its state wiped and its key replaced on every resync.
	// A listing in which no node at all shows a key is therefore not
	// believed, at the price of not renewing on a tailnet that truly has
	// no other keyed node; a person can still re-enrol that proxy by hand.
	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		return keyCheck{}, fmt.Errorf("listing nodes to confirm that none joined with key %s: %w", keyID, err)
	}
	keyed := 0
	for i := range nodes {
		switch nodes[i].KeyID() {
		case keyID:
			return seen(ctx, c, secret, &nodes[i]), nil
		case "":
		default:
			keyed++
		}
	}
	if keyed == 0 {
		if noteOnce("listing", spec.name) {
			l.Info("the proxy's pre-auth key is used or lapsed and no node shows it, but headscale's node listing shows no node with any pre-auth key at all, which is not taken to mean the proxy has no node; its key and node state are left alone. If the proxy really is off the tailnet, "+reenrolByHand(spec),
				"keyID", keyID, "nodesListed", len(nodes))
		}
		return keyCheck{}, nil
	}
	if gone, err := confirmNodeGone(ctx, hs, spec, secret, reported, keyID); err != nil || !gone {
		return keyCheck{}, err
	}

	// A proxy is re-keyed at most once a day, whatever the evidence. Every
	// check above can be satisfied by an answer that is wrong in a way
	// nobody has thought of yet, and this is what keeps such an answer from
	// restarting a proxy on every resync.
	if at, err := time.Parse(time.RFC3339, secret.Annotations[AnnKeyRenewedAt]); err == nil {
		if next := at.Add(renewalInterval); cfg.now().Before(next) {
			if noteOnce("renewal-held/"+secret.Annotations[AnnKeyRenewedAt], spec.name) {
				l.Info("the proxy's pre-auth key can no longer register it, but the key was already replaced once in the last day, and a proxy is re-keyed at most once in 24h; leaving it until then. If it is still off the tailnet after that it is replaced again",
					"keyID", keyID, "replacedAt", at.UTC().Format(time.RFC3339), "notBefore", next.UTC().Format(time.RFC3339))
			}
			return none, nil
		}
	}

	if cfg.DryRun {
		wouldDo(ctx, "replace a pre-auth key that can no longer register the proxy: expire it, empty the proxy's state Secret, mint a new key and restart the pod onto it",
			"keyID", keyID, "keyUsed", key.Used, "keyLapsed", lapsed, "why", "no node has joined with the key, and headscale reports it as used or lapsed")
		return none, nil
	}
	// Before the brake and the key: a state Secret that is another domain's
	// stays so, and every look at it would take a turn other proxies need.
	if err := checkForeign(ctx, c, cfg, spec.stateSecretName(), &corev1.Secret{}); err != nil {
		return none, err
	}
	// However good the evidence, no more keys are replaced in a window than
	// MAX_TEARDOWNS allows proxies to be torn down: a replacement empties
	// the node state and restarts the pod, and the answers it rests on come
	// from one headscale, which can be wrong about every proxy at once.
	if !brakeChange(ctx, cfg, brakeRenewals, spec.name, "keyID", keyID) {
		return none, nil
	}

	if !lapsed {
		// Used up, but headscale still counts it as current until its date.
		// Withdraw it so no live key is left behind by the replacement. It is
		// named by its recorded id: that is all headscale expires a key by,
		// and the key string in the listing is masked and names nothing.
		if err := hs.ExpirePreAuthKey(ctx, keyID); err != nil {
			return none, fmt.Errorf("expiring pre-auth key %s: %w", keyID, err)
		}
	}

	// The key comes before the node state goes. A mint that fails, or whose
	// answer is refused, then leaves the proxy as it was and not emptied.
	fresh, err := mintReplacementKey(ctx, hs, cfg, spec, tags)
	if err != nil {
		return none, err
	}
	// The node identity in the state Secret belongs to a node headscale no
	// longer has (or never had); with it in place tailscaled would try to
	// come back as that node instead of registering with the new key.
	if err := wipeNodeState(ctx, c, cfg, spec); err != nil {
		if xerr := expireMinted(ctx, hs, fresh); xerr != nil {
			l.Error(xerr, "expiring a replacement pre-auth key that was not used; it lapses by itself", "keyID", fresh.ID)
		}
		return none, err
	}

	// The Secret is rewritten, not deleted and recreated. It is the record of
	// who owns the proxy, and a moment without it is a moment in which
	// another parent could take the name. One update carries the key, its
	// id and the instruction to restart, so there is no state in which the
	// Secret holds a new key that nothing will ever restart the pod for.
	secret.StringData = map[string]string{authKeyData: fresh.Key}
	delete(secret.Labels, LabelKeyID)
	recorded := recordKeyID(secret, fresh.ID)
	// The node that registers with the new key gets the tags asked for now,
	// which may not be the ones the dead key carried.
	recordTags(secret, tags, tags)
	// Whatever node the old key made is gone; the new one has none yet.
	delete(secret.Annotations, AnnNodeID)
	secret.Annotations[AnnKeyRenewedAt] = cfg.now().UTC().Format(time.RFC3339)
	secret.Annotations[AnnRestartForKey] = fresh.ID
	if !recorded {
		// Still has to differ from last time, or the pod is not restarted.
		secret.Annotations[AnnRestartForKey] = cfg.now().UTC().Format("20060102T150405Z")
	}
	if err := c.Update(ctx, secret); err != nil {
		// Nothing holds the new key, so nothing will use it.
		if xerr := expireMinted(ctx, hs, fresh); xerr != nil {
			l.Error(xerr, "expiring a replacement pre-auth key that could not be stored; it lapses by itself", "keyID", fresh.ID)
		}
		return none, fmt.Errorf("storing replacement pre-auth key: %w", err)
	}

	l.Info("replaced a pre-auth key that could no longer register the proxy; its pod will restart onto the new one",
		"oldKeyID", keyID, "oldKeyUsed", key.Used, "oldKeyLapsed", lapsed,
		"keyID", fresh.ID, "keyIDRecorded", recorded, "tags", tags)
	return keyCheck{renewed: true, nodeKnown: true}, nil
}

// seen is the answer for a proxy whose node is on the tailnet, and the
// moment its node id is written down. The id is not needed to find the node
// -- the key id does that -- but it is the one thing that can still be
// asked about when a listing says the node is not there (confirmNodeGone).
// It is written once; a write that fails is made on a later reconcile.
func seen(ctx context.Context, c client.Client, secret *corev1.Secret, n *headscale.Node) keyCheck {
	if n.ID != "" && annotate(secret, AnnNodeID, n.ID) {
		if err := c.Update(ctx, secret); err != nil {
			delete(secret.Annotations, AnnNodeID)
			log.FromContext(ctx).Error(err, "could not record the proxy's node id on its auth-key Secret; will try again on the next reconcile", "secret", secret.Name, "nodeID", n.ID)
		}
	}
	return keyCheck{node: n, nodeKnown: true}
}

// confirmNodeGone asks headscale, by id, about each node this proxy is on
// record as having been: the id on its auth-key Secret, and the one its
// parent's status annotation reported. Only "not found" for each lets a
// renewal go on. A node that is still there means the listing that did not
// show it was wrong, and the proxy is left alone; an error means headscale
// could not say, which is not "gone" either.
//
// With no id on record there is nothing to ask, and the listing stands.
func confirmNodeGone(ctx context.Context, hs headscale.API, spec proxySpec, secret *corev1.Secret, reported, keyID string) (bool, error) {
	l := log.FromContext(ctx).WithValues("host", spec.hostname, "proxy", spec.name)
	asked := map[string]bool{}
	for _, id := range []string{secret.Annotations[AnnNodeID], reported} {
		if id == "" || asked[id] {
			continue
		}
		asked[id] = true
		n, err := hs.GetNode(ctx, id)
		if headscale.NotFound(err) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("asking headscale whether node %s, which the proxy was last seen as, still exists: %w", id, err)
		}
		if noteOnce("node-still-there/"+id, spec.name) {
			l.Info("the proxy's pre-auth key is used or lapsed and no listed node shows it, but the node the proxy was last seen as still exists in headscale; the listing is not believed, and the proxy's key and node state are left alone",
				"keyID", keyID, "nodeID", id, "nodeName", nodeName(n))
		}
		return false, nil
	}
	return true, nil
}

// restartFor stamps the pod template so the Deployment restarts its pod once
// for each replacement key and not again.
func restartFor(dep *appsv1.Deployment, id string) {
	if id == "" {
		return
	}
	if dep.Spec.Template.Annotations == nil {
		dep.Spec.Template.Annotations = map[string]string{}
	}
	dep.Spec.Template.Annotations[AnnRestartForKey] = id
}
