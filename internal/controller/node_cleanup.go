// Deciding which headscale node a proxy's teardown may delete.
//
// The operator's API key can delete any node on the tailnet, and a node's
// name says nothing about whose it is: a person's device can be called
// "nas", and headscale renames a second registration to "nas-1". So the
// operator records the id of each pre-auth key it mints and, at teardown,
// deletes the node that registered with that key -- and no other.
package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// LabelKeyID records, on a proxy's auth-key Secret, the headscale id of the
// pre-auth key inside it. The id is not a credential -- it cannot register
// anything -- so it can sit in metadata, where teardown reads it without
// touching the key and where it survives the relabelling a parent handoff
// does. It is a label rather than an annotation because everything else the
// operator knows about a child (parent, host) is a label, and a label can be
// selected on: `kubectl get secret -l headscale.local/preauth-key-id=41`
// answers "which proxy does this headscale key belong to".
var LabelKeyID = key("preauth-key-id")

// authKeySecretName is the Secret holding the key a proxy joins with.
func (s proxySpec) authKeySecretName() string { return s.name + authKeySuffix }

// authKeySuffix ends the name of every proxy's auth-key Secret.
const authKeySuffix = "-authkey"

// recordKeyID stamps the minted key's id onto its Secret. An id headscale
// did not return, or one that is not a legal label value, is left off rather
// than failing the create: the proxy still works, and teardown treats it as
// a legacy proxy (removeLegacyProxyNode).
func recordKeyID(secret *corev1.Secret, keyID string) bool {
	if keyID == "" || len(validation.IsValidLabelValue(keyID)) > 0 {
		return false
	}
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	secret.Labels[LabelKeyID] = keyID
	return true
}

// managedTagsOf merges tag lists, keeping each tag once and dropping blanks.
func managedTagsOf(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, group := range groups {
		for _, t := range group {
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func hasAnyTag(n *headscale.Node, tags []string) bool {
	for _, t := range tags {
		if n.HasTag(t) {
			return true
		}
	}
	return false
}

// deleteNode removes a node by id, treating "already gone" as done whatever
// sits behind the interface. The finalizer wants the node absent; an error
// here would have it retry forever against something that no longer exists.
func deleteNode(ctx context.Context, hs headscale.API, id string) error {
	err := hs.DeleteNode(ctx, id)
	if headscale.NotFound(err) {
		return nil
	}
	return err
}

// releaser says on whose behalf a proxy is being released. It decides what
// may be done for a proxy with no recorded key id, and where a person is
// told about a node that was left for them to remove.
type releaser struct {
	// rec and obj are the parent being reconciled, for Warnings. obj is nil
	// where there is no such object: the reaper acts for parents that are
	// gone.
	rec record.EventRecorder
	obj runtime.Object
	// own is set only when the release is the parent's own teardown: it is
	// being deleted, or its expose annotation says false (ownTeardown).
	// Nothing else may look for a node by name. A parent dropping one of
	// several hosts, a newcomer releasing what a vanished parent left, the
	// reaper, a parent that a setting such as INGRESS_CLASS or GATEWAY_NAME
	// no longer selects, and one with no expose annotation that
	// DEFAULT_EXPOSE no longer publishes all act on a proxy whose history
	// they know less about, or on the word of a setting that may be wrong,
	// and a name that happens to match is all they would be going on.
	own bool
	// why is the reason for the release, for the log line a dry run writes
	// in place of carrying it out.
	why string
}

// ownTeardown is the releaser for a parent that is not, or no longer,
// published. deleting is whether it is being deleted; selected is whether
// the operator's settings still select it (its ingress class, its Gateway);
// expose is its expose annotation, "" when it has none. Only two things are
// the parent's own teardown: its deletion, and an expose annotation that
// says false on a parent the settings still select. Everything else is
// torn down all the same, braked and held by DRY_RUN like any other, but
// without the name fallback. A parent the settings no longer select is how
// a wrong setting makes every proxy look unwanted at once, and it is no
// evidence about a node's name. Nor is a parent with no expose annotation,
// published only by DEFAULT_EXPOSE: turning that off, which every such
// parent sees at once, cannot be told apart from the annotation being
// taken off, so an absent annotation is never the parent's own word,
// whatever DEFAULT_EXPOSE is. setting names what deselected it, for the
// log.
func ownTeardown(rec record.EventRecorder, obj runtime.Object, deleting, selected bool, expose, setting string) releaser {
	by := releaser{rec: rec, obj: obj}
	switch {
	case deleting:
		by.own, by.why = true, "its parent is being deleted"
	case !selected:
		by.why = "its parent is no longer selected by the operator's " + setting + " setting"
	case expose == "false":
		by.own, by.why = true, "its parent's expose annotation was set to false"
	default:
		by.why = "its parent has no expose annotation saying true, and DEFAULT_EXPOSE does not publish it; that may be DEFAULT_EXPOSE turned off as much as the annotation taken off"
	}
	return by
}

// warn puts a Warning on the parent, when there is one to put it on.
func (by releaser) warn(reason, msg string) {
	if by.rec != nil && by.obj != nil {
		by.rec.Event(by.obj, corev1.EventTypeWarning, reason, msg)
	}
}

// removeProxyNode deletes the headscale node belonging to one proxy.
//
// It must run before the proxy's children are deleted: the auth-key Secret
// carries the only record of which node is the proxy's. Any error means "try
// again later" and leaves that Secret in place for the retry.
//
// An absent record is not evidence of anything. With no auth-key Secret
// there is nothing that says which node was the proxy's, so none is deleted:
// this is where a teardown retried after its Secrets had gone used to delete
// whichever node carried the proxy's name. A Secret that could not be read
// is an error, never "nothing recorded".
func removeProxyNode(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, by releaser) error {
	l := log.FromContext(ctx).WithValues("host", spec.hostname)

	var secret corev1.Secret
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: spec.authKeySecretName()}, &secret)
	if apierrors.IsNotFound(err) {
		l.Info("no headscale node removed: the proxy's auth-key Secret is gone, and with it the record of which node was the proxy's. If a node for this hostname is still on the tailnet and was this proxy's, remove it by hand",
			"secret", spec.authKeySecretName())
		by.warn(ReasonNodeNotRemoved, fmt.Sprintf(
			"No tailnet node was removed for %q: the proxy's auth-key Secret %s/%s is gone, and with it the record of which node was the proxy's. If `headscale nodes list` still shows a node for %q that was this proxy's, remove it by hand.",
			spec.hostname, cfg.Namespace, spec.authKeySecretName(), spec.hostname))
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s to find which node is the proxy's: %w", spec.authKeySecretName(), err)
	}

	if keyID := secret.Labels[LabelKeyID]; keyID != "" {
		n, err := hs.FindNodeByKeyID(ctx, keyID)
		if err != nil {
			return err
		}
		if n == nil {
			// The key is single-use, so no node with it means the proxy never
			// joined or its node is already gone. A node that merely has the
			// right name is somebody else's; do not go looking for one.
			l.Info("no headscale node registered with the recorded pre-auth key; nothing to remove", "keyID", keyID)
			return withdrawUnusedKey(ctx, hs, cfg, keyID)
		}
		// The key id is a label on a Secret, and whoever can edit that
		// Secret can write any id there. Every node the operator enrolled is
		// tagged and joined with a single-use key; a person's own device, or
		// one enrolled by hand on a shared key, is not the proxy's whatever
		// the label says. Which tags is not asked: a proxy keeps its node
		// after its tag has left the allow-list, and that node is still to
		// be removed with it.
		if why := notEnrolledByKey(n); why != "" {
			l.Info("no headscale node removed: the node that joined with the recorded pre-auth key is not one the operator would have enrolled. If it was this proxy's, remove it by hand",
				"id", n.ID, "keyID", keyID, "nodeName", n.GivenName, "why", why)
			by.warn(ReasonNodeNotRemoved, fmt.Sprintf(
				"No tailnet node was removed for %q: node %s joined with the pre-auth key recorded for the proxy, but %s. If it was this proxy's, remove it by hand.",
				spec.hostname, n.ID, why))
			return nil
		}
		if err := deleteNode(ctx, hs, n.ID); err != nil {
			return err
		}
		l.Info("removed headscale node", "id", n.ID, "keyID", keyID, "nodeName", n.GivenName)
		return nil
	}

	if !by.own {
		l.Info("no headscale node removed: no key id was recorded for this proxy, and a node is looked for without one only when the proxy's own parent is torn down (deleted, or its expose annotation set to false). If the proxy's node is still on the tailnet, remove it by hand",
			"secret", secret.Name, "why", by.why)
		by.warn(ReasonNodeNotRemoved, fmt.Sprintf(
			"No tailnet node was removed for %q: the proxy %s/%s was enrolled before key ids were recorded, so its node cannot be identified from here. If `headscale nodes list` still shows the node that was this proxy's, remove it by hand.",
			spec.hostname, cfg.Namespace, spec.name))
		return nil
	}
	return removeLegacyProxyNode(ctx, hs, cfg, spec, &secret, by)
}

// withdrawUnusedKey expires the key of a device that is being taken down and
// that nothing ever joined with. Left alone it would go on enrolling a
// device, with the tags it was minted for, until its date, for whoever read
// it while its Secret was there: a key must not outlive what it was minted
// for. A key that is used, lapsed or gone from headscale has nothing left to
// withdraw. An error holds the teardown, and with it the record of the key,
// for the retry.
func withdrawUnusedKey(ctx context.Context, hs headscale.API, cfg Config, keyID string) error {
	key, err := hs.FindPreAuthKey(ctx, keyID)
	if err != nil {
		return fmt.Errorf("reading pre-auth key %s to see whether it is still live: %w", keyID, err)
	}
	if key == nil || key.Used || key.Expired(cfg.now()) {
		return nil
	}
	if err := hs.ExpirePreAuthKey(ctx, keyID); err != nil {
		return fmt.Errorf("withdrawing pre-auth key %s, which nothing joined with: %w", keyID, err)
	}
	log.FromContext(ctx).Info("withdrew the pre-auth key nothing had joined with", "keyID", keyID)
	return nil
}

// notEnrolledByKey says why a node found by a recorded key id cannot be one
// the operator enrolled with that key, or "" when nothing rules it out.
func notEnrolledByKey(n *headscale.Node) string {
	switch {
	case len(n.Tags) == 0:
		return "it carries no tag, and the operator enrols no node without one"
	case n.PreAuthKey.Reusable:
		return "it joined with a reusable pre-auth key, which the operator never mints"
	}
	return ""
}

// whyNotOperators says why a node cannot be one the operator enrolled, or ""
// when nothing rules it out. The operator hands out only the tags in its
// allow-list and mints only single-use keys. The tags a parent's annotation
// names today are deliberately not consulted: whoever can edit the parent
// can write any tag there, and that must not widen what may be deleted.
func whyNotOperators(n *headscale.Node, allowed []string) string {
	switch {
	case len(allowed) == 0:
		return "the operator has no tags configured to recognise its nodes by"
	case !hasAnyTag(n, allowed):
		return "it carries none of the operator's tags"
	case n.KeyID() == "":
		return "it did not register with a pre-auth key"
	case n.PreAuthKey.Reusable:
		// People enrol proxies by hand under the same tags with one reusable
		// key between them, and one of those may share this name.
		return "it joined with a reusable pre-auth key, which the operator never mints"
	}
	return ""
}

// removeLegacyProxyNode handles the teardown, by its own parent, of a proxy
// enrolled before key ids were recorded. Its Secret exists and names no key.
//
// What identifies a node is the key it joined with, so that is tried first:
// the Secret still holds the key, headscale shows the first part of each
// node's, and one node matching is the proxy's (the rule key_backfill.go
// records ids by). Only when that says nothing is the name consulted, and a
// name is acted on only when it singles out one node: the one node called
// by the hostname that carries an operator tag, joined with a single-use
// key, and is not shown by headscale to have joined with some other key
// than the Secret's. A person's device normally fails the first test; a
// node tagged by hand after an interactive login fails the second; a proxy
// enrolled by hand with a shared key fails the third.
//
// No candidate, or more than one, deletes nothing. It used to delete every
// match, and a proxy somebody built by hand under the same tag with the
// same hostname went with the operator's. The parent gets a Warning naming
// the hostname, because leaking a node is recoverable by a person and
// deleting someone's device is not recoverable by anybody.
func removeLegacyProxyNode(ctx context.Context, hs headscale.API, cfg Config, spec proxySpec, secret *corev1.Secret, by releaser) error {
	hostname := spec.hostname
	l := log.FromContext(ctx).WithValues("host", hostname)
	allowed := cfg.allowedTags()

	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		return err
	}

	left := func(why string, kv ...any) error {
		l.Info("no headscale node removed: no key id was recorded for this proxy, and "+why+". If the proxy's node is still on the tailnet, remove it by hand", kv...)
		by.warn(ReasonNodeNotRemoved, fmt.Sprintf(
			"No tailnet node was removed for %q: the proxy %s/%s was enrolled before key ids were recorded, and %s. If `headscale nodes list` still shows the node that was this proxy's, remove it by hand.",
			hostname, cfg.Namespace, spec.name, why))
		return nil
	}

	key := authKeyIn(secret)
	wholeKey := headscale.LooksLikeAuthKey(key)
	if wholeKey {
		switch joined := nodesIssuedAs(nodes, key); len(joined) {
		case 0:
		case 1:
			n := joined[0]
			if why := whyNotOperators(n, allowed); why != "" {
				return left("the one node that joined with the key in its Secret is not one the operator would have enrolled: "+why,
					"id", n.ID, "nodeName", nodeName(n), "nodeTags", n.Tags)
			}
			if err := deleteNode(ctx, hs, n.ID); err != nil {
				return err
			}
			l.Info("removed headscale node: it is the one node that joined with the key in the proxy's Secret (no key id recorded)",
				"id", n.ID, "nodeName", nodeName(n), "keyID", n.KeyID())
			return nil
		default:
			return left(fmt.Sprintf("%d nodes joined with the key in its Secret, where a key the operator minted registers one", len(joined)))
		}
	}

	var candidates []*headscale.Node
	named := 0
	for i := range nodes {
		n := &nodes[i]
		if n.GivenName != hostname && n.Name != hostname {
			continue
		}
		named++
		why := whyNotOperators(n, allowed)
		if why == "" && wholeKey && n.PreAuthKey.ShowsKey() {
			// No node joined with the Secret's key, or the match above would
			// have found it; this one shows which key it did join with.
			why = "it joined with a different pre-auth key than the one in the proxy's Secret"
		}
		if why != "" {
			l.Info("skipped headscale node with the proxy's name: "+why,
				"id", n.ID, "nodeName", nodeName(n), "nodeTags", n.Tags, "managedTags", allowed)
			continue
		}
		candidates = append(candidates, n)
	}
	switch len(candidates) {
	case 1:
		n := candidates[0]
		if err := deleteNode(ctx, hs, n.ID); err != nil {
			return err
		}
		l.Info("removed headscale node: the only node with the proxy's name that carries an operator tag and joined with a single-use pre-auth key (no key id recorded)",
			"id", n.ID, "nodeName", nodeName(n), "keyID", n.KeyID())
		return nil
	case 0:
		return left(fmt.Sprintf("of the %d nodes called %q none can be shown to be one the operator enrolled", named, hostname))
	}
	ids := make([]string, len(candidates))
	for i, n := range candidates {
		ids[i] = n.ID
	}
	return left(fmt.Sprintf("%d nodes called %q (ids %s) could each be it, so the name does not say which", len(candidates), hostname, strings.Join(ids, ", ")),
		"candidates", ids)
}
