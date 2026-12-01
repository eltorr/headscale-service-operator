// Finding the key id of a proxy enrolled before key ids were recorded.
//
// Such a proxy's auth-key Secret says nothing about which node is its own,
// so its key was never renewed, its tags never followed its parent, and its
// node could be removed only on a guarded name match. The Secret does still
// hold the key the proxy joined with, and headscale shows the first part of
// that key on the node that used it. Where the two meet the id can be
// recorded after all, and from then on the proxy is like any other.
//
// The id decides which node is deleted when the proxy goes, so it is
// recorded only on a match that leaves no doubt. All of these must hold:
//
//   - the Secret holds a whole key;
//   - exactly one node joined with a key that begins the way headscale shows
//     it, and headscale shows enough of it to tell keys apart;
//   - that key is single-use, as every key the operator mints is;
//   - the node carries one of the operator's tags.
//
// Anything else records nothing and changes nothing. No key is minted and no
// pod restarted either way: the proxy is already on the tailnet.
package controller

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// authKeyIn is the key a proxy's auth-key Secret holds. The API server keeps
// it under data; stringData is how a Secret reads before it has been stored.
func authKeyIn(secret *corev1.Secret) string {
	if v, ok := secret.Data[authKeyData]; ok {
		return string(v)
	}
	return secret.StringData[authKeyData]
}

// nodesIssuedAs is the nodes that joined with key, going by the part of each
// node's key headscale still shows.
func nodesIssuedAs(nodes []headscale.Node, key string) []*headscale.Node {
	var out []*headscale.Node
	for i := range nodes {
		if k := nodes[i].PreAuthKey; k != nil && k.IssuedAs(key) {
			out = append(out, &nodes[i])
		}
	}
	return out
}

// reenrolByHand is how a person has a proxy enrolled afresh, for the log
// lines that leave a proxy as it is. The order is the point. The proxy's
// Secrets used to be all the advice named, and deleting those alone leaves
// its old node holding the name in headscale: the proxy registers again
// beside it under a suffixed name, and the old node is then nobody's to
// clean up.
func reenrolByHand(spec proxySpec) string {
	return fmt.Sprintf("to have it enrolled afresh, in this order: delete its node in headscale (find it with `headscale nodes list`), then both of its Secrets (%s and %s), and once the operator has recreated them, its pod. Deleting the Secrets without the node first leaves the old node holding the name, and the proxy comes back beside it under a suffixed one",
		spec.authKeySecretName(), spec.stateSecretName())
}

// backfillKeyID records the id of the key in secret when the node that
// joined with it can be identified beyond doubt, and reports whether it did.
// An error means headscale could not be asked; the next reconcile asks again.
//
// No part of the key is logged, the part headscale shows included: a log
// line is read by more people than a Secret is.
func backfillKeyID(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, secret *corev1.Secret) (bool, error) {
	l := log.FromContext(ctx).WithValues("host", spec.hostname, "proxy", spec.name, "secret", secret.Name)

	key := authKeyIn(secret)
	if !headscale.LooksLikeAuthKey(key) {
		// Nothing to match with, so nothing to ask headscale. The legacy
		// notes in renewDeadAuthKey and syncTags say what follows from it.
		return false, nil
	}

	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		return false, fmt.Errorf("listing nodes to find the one that joined with the key in %s: %w", secret.Name, err)
	}
	matches := nodesIssuedAs(nodes, key)

	stays := func(why string, kv ...any) (bool, error) {
		// Once: none of these changes by itself, and the proxy works as it is.
		if noteOnce("backfill", spec.name) {
			l.Info("the proxy stays without a recorded key id: "+why+". Its key is not renewed and its tags are not kept up to date. It works as it is; "+reenrolByHand(spec), kv...)
		}
		return false, nil
	}
	switch len(matches) {
	case 0:
		return stays("no node on the tailnet joined with the key in its auth-key Secret, going by the part of each key headscale shows")
	case 1:
	default:
		return stays(fmt.Sprintf("%d nodes joined with the key in its auth-key Secret, and a key the operator minted registers one", len(matches)))
	}

	n := matches[0]
	kv := []any{"nodeID", n.ID, "nodeName", nodeName(n), "nodeTags", n.Tags}
	switch {
	case n.PreAuthKey.Reusable:
		return stays("the node that joined with its key did so with a reusable key, which the operator never mints", kv...)
	case !hasAnyTag(n, cfg.allowedTags()):
		return stays("the node that joined with its key carries none of the operator's tags", append(kv, "managedTags", cfg.allowedTags())...)
	case n.KeyID() == "":
		return stays("headscale gave no id for the key its node joined with", kv...)
	}

	if !recordKeyID(secret, n.KeyID()) {
		return stays("the id headscale gives the key its node joined with cannot be written as a label", kv...)
	}
	if err := c.Update(ctx, secret); err != nil {
		delete(secret.Labels, LabelKeyID)
		return false, fmt.Errorf("recording key id %s on %s: %w", n.KeyID(), secret.Name, err)
	}
	l.Info("recorded the id of the pre-auth key this proxy joined with, found by matching the key in its Secret to the one node that registered with it; the proxy was enrolled before ids were kept and is now handled like any other",
		append(kv, "keyID", n.KeyID())...)
	return true, nil
}
