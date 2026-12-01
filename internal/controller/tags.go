// Deciding which ACL tags a proxy's node carries.
//
// A tag is what a headscale policy grants access by, and the operator mints
// every key with the admin API key, which may hand out any tag the policy
// knows. The tags annotation used to be passed straight into that request,
// so the right to edit a Service, Ingress or HTTPRoute was the right to put
// a node on the tailnet under any tag -- an admin one included.
//
// So the operator owns the tags, the way Tailscale's operator does. A node
// gets the defaults (NODE_TAGS), or an override that the operator's owner
// has approved (ALLOWED_TAGS). A parent asking for anything else is refused
// as a whole: dropping the bad tag and carrying on would put its service on
// the tailnet under a different identity than its author meant, and ACLs
// written for the tag they asked for would silently not apply.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

const (
	// ReasonTagsRefused is the Event reason on a parent whose tags
	// annotation asks for a tag the operator does not hand out.
	ReasonTagsRefused = "TagsNotAllowed"
	// ReasonTagsApplied is the Event reason on a parent whose node was
	// retagged to follow it.
	ReasonTagsApplied = "TagsApplied"

	// ReasonTagsDiffer is the Event reason on a parent whose node was found
	// carrying tags the parent does not ask for, and was left with them.
	ReasonTagsDiffer = "TagsDiffer"
)

var (
	// AnnAppliedTags records, on a proxy's auth-key Secret, the tags its node
	// has as far as the operator knows: the ones its key was minted with, or
	// the ones last set on the node. Sorted and comma-separated. While it
	// equals what the parent asks for there is nothing to do and headscale is
	// not asked; without it every reconcile would have to read the node to
	// find out whether an annotation had been edited.
	AnnAppliedTags = key("applied-tags")

	// AnnRequestedTags records, beside AnnAppliedTags, the tags the parent
	// was asking for when the node's tags were last settled. A node is
	// retagged when what the parent asks for differs from this, and not
	// merely because it differs from what the node carries: tags found on a
	// node the first time it is looked at were put there by somebody, and
	// are not the operator's to overwrite. A Secret without it was written
	// when the applied tags were always the ones asked for, and is read so.
	AnnRequestedTags = key("requested-tags")
)

// errTagsRefused is returned from a reconcile that refused a parent's tags,
// so the workqueue retries with its usual backoff: the refusal ends when the
// annotation is corrected (which also wakes the reconcile) or when the
// operator is restarted with a longer ALLOWED_TAGS.
var errTagsRefused = errors.New("requested tags are not allowed")

// validateTag checks the shape headscale and Tailscale give an ACL tag. It
// does not check the tag exists in the policy; headscale does that, and says
// so when a key is minted.
func validateTag(tag string) error {
	name, ok := strings.CutPrefix(tag, "tag:")
	switch {
	case !ok:
		return fmt.Errorf("%q does not start with \"tag:\"", tag)
	case name == "":
		return fmt.Errorf("%q has no name after \"tag:\"", tag)
	case strings.ContainsFunc(tag, unicode.IsSpace):
		return fmt.Errorf("%q contains whitespace", tag)
	}
	return nil
}

// splitTags is a comma-separated list with the padding and the empty entries
// taken out, and each tag kept once, in the order written.
func splitTags(v string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range strings.Split(v, ",") {
		if t = strings.TrimSpace(t); t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// TagSettings parses NODE_TAGS and ALLOWED_TAGS as given to the operator. It
// is strict because both are read once, at startup, when failing is cheap: a
// typo found here would otherwise surface as every mint being refused by
// headscale, or as an override list that quietly allows nothing.
func TagSettings(nodeTags, allowedTags string) (tags, allowed []string, err error) {
	parse := func(setting, v string) ([]string, error) {
		out := splitTags(v)
		for _, t := range out {
			if err := validateTag(t); err != nil {
				return nil, fmt.Errorf("%s: %w; want a comma-separated list such as \"tag:svc,tag:web\"", setting, err)
			}
		}
		return out, nil
	}
	if tags, err = parse("NODE_TAGS", nodeTags); err != nil {
		return nil, nil, err
	}
	if len(tags) == 0 {
		// A node enrolled with no tag belongs to the key's user and inherits
		// that person's ACL rights, which is never what a service should have.
		return nil, nil, fmt.Errorf("NODE_TAGS names no tag; every proxy needs at least one, such as \"tag:svc\"")
	}
	if allowed, err = parse("ALLOWED_TAGS", allowedTags); err != nil {
		return nil, nil, err
	}
	return tags, allowed, nil
}

// VMTagSetting parses VM_TAGS. Whether a VM may carry them is decided by its
// namespace, as for any tag asked for; here they only have to be tags.
func VMTagSetting(v string) ([]string, error) {
	out := splitTags(v)
	for _, t := range out {
		if err := validateTag(t); err != nil {
			return nil, fmt.Errorf("VM_TAGS: %w; want a comma-separated list such as \"tag:vm\"", err)
		}
	}
	return out, nil
}

// allowedTags is every tag some parent may end up with: the defaults, which
// need no permission, and the overrides the operator's owner listed, for
// every namespace or for one. It is what a node of the operator's may carry;
// what a given parent may ask for is allowedTagsIn.
func (c Config) allowedTags() []string {
	return managedTagsOf(c.Tags, c.AllowedTags, c.namespaceTags())
}

// allowedTagsIn is every tag a parent in namespace may end up with.
func (c Config) allowedTagsIn(namespace string) []string {
	return managedTagsOf(c.Tags, c.AllowedTags, c.NamespaceTags[namespace])
}

// tagRefusal is why a parent's tags annotation was not honoured.
type tagRefusal struct {
	// rejected is each offending tag as written, with the reason when the
	// reason is its shape rather than its absence from the list.
	rejected []string
	allowed  []string
}

func (r *tagRefusal) Error() string {
	return fmt.Sprintf("the %s annotation asks for %s; the operator allows only %s",
		AnnTags, strings.Join(r.rejected, ", "), strings.Join(r.allowed, ", "))
}

func (r *tagRefusal) Unwrap() error { return errTagsRefused }

// requestedTags is the tags a parent's proxy should carry: the annotation's
// when it names any, the defaults otherwise. A blank annotation falls back
// rather than produce an untagged node. One tag that is malformed or outside
// the allow-list refuses the whole request.
//
// A parent in a namespace that may not publish is refused whatever it asks.
func requestedTags(cfg Config, namespace string, ann map[string]string) ([]string, error) {
	if !cfg.namespaceAllowed(namespace) {
		return nil, &namespaceRefusal{namespace: namespace}
	}
	tags := splitTags(ann[AnnTags])
	if len(tags) == 0 {
		return cfg.Tags, nil
	}
	allowed := cfg.allowedTagsIn(namespace)
	ok := map[string]bool{}
	for _, t := range allowed {
		ok[t] = true
	}
	var rejected []string
	for _, t := range tags {
		if err := validateTag(t); err != nil {
			rejected = append(rejected, fmt.Sprintf("%q (not a tag: %v)", t, err))
		} else if !ok[t] {
			rejected = append(rejected, fmt.Sprintf("%q", t))
		}
	}
	if len(rejected) > 0 {
		return nil, &tagRefusal{rejected: rejected, allowed: allowed}
	}
	return tags, nil
}

// refuseTags reports a parent whose tags were refused: a log line, and an
// Event on the parent, where the person who wrote the annotation will look.
// It returns the error the reconcile hands back.
//
// A proxy the parent already has is deliberately left running and untouched.
// It got its tags when they were acceptable -- before there was a list, or
// before the list was shortened -- and taking a service off the tailnet is
// for its owner to decide, not for an upgrade to do behind their back.
func refuseTags(ctx context.Context, c client.Client, rec record.EventRecorder, obj runtime.Object, cfg Config, parent parentRef, refusal error) error {
	// Only for the wording; failing to find out must not hide the refusal.
	existing, err := proxyHostsOf(ctx, c, cfg, parent)
	if err != nil {
		log.FromContext(ctx).Error(err, "could not list the proxies of a parent whose tags were refused")
	}
	reason, remedy := ReasonTagsRefused, "Use allowed tags, or have the operator's owner add the tag to ALLOWED_TAGS or, for this namespace, NAMESPACE_TAGS"
	if errors.Is(refusal, errNamespaceRefused) {
		reason, remedy = ReasonNamespaceRefused, "Have the operator's owner add the namespace to ALLOWED_NAMESPACES"
	}
	if errors.Is(refusal, errNameRefused) {
		reason, remedy = ReasonNameRefused, "Use a name the namespace owns, or have the operator's owner add this one in NAMESPACE_NAMES"
	}
	msg := fmt.Sprintf("Not publishing %s: %v. Nothing was minted, created or changed. %s; this is retried.",
		parent, refusal, remedy)
	if len(existing) > 0 {
		msg += fmt.Sprintf(" The proxy it already has (%s) keeps running with the tags it was given and is not updated or removed meanwhile; remove the parent or its expose annotation to take it off the tailnet.",
			strings.Join(existing, ", "))
	}
	log.FromContext(ctx).Info("refused: the operator does not allow what this parent asks for",
		"parent", parent.String(), "reason", reason, "refusal", refusal.Error(), "existingProxies", existing)
	if rec != nil {
		rec.Event(obj, corev1.EventTypeWarning, reason, msg)
	}
	return fmt.Errorf("%s: %w", parent, refusal)
}

// tagRecord is how a set of tags is written into AnnAppliedTags.
func tagRecord(tags []string) string {
	out := append([]string(nil), tags...)
	sort.Strings(out)
	return strings.Join(out, ",")
}

// onlyWithout reports whether want is have less tag, and nothing else.
func onlyWithout(have, want []string, tag string) bool {
	var rest []string
	for _, t := range have {
		if t != tag {
			rest = append(rest, t)
		}
	}
	return len(rest) < len(have) && tagRecord(rest) == tagRecord(want)
}

// recordAppliedTags stamps the tags a proxy's node has, or will join with,
// on its auth-key Secret, and reports whether that changed anything.
func recordAppliedTags(secret *corev1.Secret, tags []string) bool {
	return annotate(secret, AnnAppliedTags, tagRecord(tags))
}

// annotate sets one annotation and reports whether that changed anything.
// An annotation that is absent is not the same as one that is empty: a node
// can carry no tags at all, and that has to be recordable too.
func annotate(obj metav1.Object, key, value string) bool {
	ann := obj.GetAnnotations()
	if have, ok := ann[key]; ok && have == value {
		return false
	}
	if ann == nil {
		ann = map[string]string{}
	}
	ann[key] = value
	obj.SetAnnotations(ann)
	return true
}

// recordTags stamps both tag records at once: what the node has, and what
// the parent asked for when that was settled. It reports whether either
// changed.
func recordTags(secret *corev1.Secret, applied, requested []string) bool {
	changed := recordAppliedTags(secret, applied)
	return annotate(secret, AnnRequestedTags, tagRecord(requested)) || changed
}

// unappliedTags is want when the records on secret say the node's tags were
// last settled for something else, after syncTags has had its chance: the
// change is held back. Nil when there is nothing outstanding, which includes
// a node found with other tags and left so on purpose.
func unappliedTags(secret *corev1.Secret, want []string) []string {
	if secret == nil || secret.Labels[LabelKeyID] == "" {
		return nil
	}
	applied, recorded := secret.Annotations[AnnAppliedTags]
	if !recorded {
		return nil
	}
	requested, asked := secret.Annotations[AnnRequestedTags]
	if !asked {
		requested = applied
	}
	if requested == tagRecord(want) {
		return nil
	}
	return want
}

// syncTags brings an existing proxy's node to the tags its parent asks for
// now. Tags used to be read only when the key was minted, so editing the
// annotation afterwards did nothing and said nothing.
//
// What triggers a retag is the request changing, not the node differing
// from it. A node whose tags have never been recorded is recorded as found
// and left alone (see AnnRequestedTags).
//
// The node is found by the recorded key id, never by name, for the reason
// teardown does the same. A proxy whose node has not registered is left
// alone: there is nothing to retag, and minting a second key to carry the
// new tags would leave two live credentials for one proxy. It is retagged
// on the reconcile after it joins, or its replacement key carries the new
// tags if it never does (see renewDeadAuthKey).
//
// secret is the proxy's auth-key Secret as this reconcile has it (see
// enrolment.secret); it is updated in place.
func syncTags(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, secret *corev1.Secret, want []string, rec record.EventRecorder, parent runtime.Object) error {
	l := log.FromContext(ctx).WithValues("host", spec.hostname, "proxy", spec.name)

	if secret == nil {
		return nil
	}
	_, recorded := secret.Annotations[AnnAppliedTags]
	requested, asked := secret.Annotations[AnnRequestedTags]
	if !asked {
		requested = secret.Annotations[AnnAppliedTags]
	}
	if recorded && requested == tagRecord(want) {
		// The parent asks for what it asked for when the node's tags were
		// last settled. Nothing to do, and headscale is not asked.
		return nil
	}

	keyID := secret.Labels[LabelKeyID]
	if keyID == "" {
		// Enrolled before key ids were recorded. The only other way to its
		// node is by name, and a name match is not evidence of whose a node
		// is; retagging a person's device would be worse than a stale tag.
		if noteOnce("tags-legacy", spec.name) {
			l.Info("the proxy's tags cannot be brought up to date: its auth-key Secret has no recorded key id, so its node cannot be identified. Set the tags in headscale by hand",
				"want", want)
		}
		return nil
	}
	n, err := hs.FindNodeByKeyID(ctx, keyID)
	if err != nil {
		return fmt.Errorf("looking for the node of key %s to set its tags: %w", keyID, err)
	}
	if n == nil {
		return nil
	}
	had := tagRecord(n.Tags)

	if !recorded {
		// The first look at this node's tags: a proxy enrolled by a build
		// that kept no record, or one whose key id has only just been
		// found. What it carries is written down as found and left alone.
		// It used to be overwritten with the parent's tags here, which
		// undid whatever a person had set on the node by hand, on the first
		// reconcile after an upgrade.
		recordTags(secret, n.Tags, want)
		if err := c.Update(ctx, secret); err != nil {
			return fmt.Errorf("recording the tags found on node %s: %w", n.ID, err)
		}
		if had == tagRecord(want) {
			return nil
		}
		l.Info("the node carries tags its parent does not ask for; recorded them as found and left the node as it is. Its tags are set when the tags asked for change",
			"nodeID", n.ID, "keyID", keyID, "has", n.Tags, "asked", want)
		if rec != nil {
			rec.Eventf(parent, corev1.EventTypeWarning, ReasonTagsDiffer,
				"Tailnet node %s (id %s, proxy %s/%s) carries the tags %s, and this object asks for %s. The node was found that way and is left as it is: the operator sets a node's tags only when the tags asked for change. If the node should carry other tags, change the %s annotation to them, or set them on the node in headscale by hand.",
				spec.hostname, n.ID, cfg.Namespace, spec.name, strings.Join(n.Tags, ", "), strings.Join(want, ", "), AnnTags)
		}
		return nil
	}

	// The parent asks for something else than it did: its annotation was
	// edited, or NODE_TAGS changed under a parent that takes the defaults.
	if had != tagRecord(want) && cfg.DryRun {
		wouldDo(ctx, "set the node's tags to what its parent asks for",
			"proxy", spec.name, "nodeID", n.ID, "keyID", keyID, "tags", want, "has", n.Tags, "why", "the tags the parent asks for have changed")
		return nil
	}
	if had != tagRecord(want) {
		// One node in a window. The tags are what the policy grants by, and a
		// typo in NODE_TAGS asks for every node to be retagged at once; one
		// node retagged wrongly is noticed before the rest follow.
		//
		// Turning SSH off is not held: it only takes access away, and a person
		// who closes a door must not find it open ten minutes later.
		if !onlyWithout(n.Tags, want, cfg.VMSSHTag) &&
			!brakeChange(ctx, cfg, brakeRetags, spec.name, "nodeID", n.ID, "tags", want, "has", n.Tags) {
			return nil
		}
		if err := hs.SetTags(ctx, n.ID, want); err != nil {
			return fmt.Errorf("setting tags %v on node %s: %w", want, n.ID, err)
		}
	}
	// Written after the call that it records. If this update fails the next
	// reconcile finds the node already carrying the tags and only records.
	recordTags(secret, want, want)
	if err := c.Update(ctx, secret); err != nil {
		return fmt.Errorf("recording the tags applied to node %s: %w", n.ID, err)
	}
	if had == tagRecord(want) {
		return nil
	}
	l.Info("set the node's tags to what its parent asks for", "nodeID", n.ID, "keyID", keyID, "tags", want, "previous", n.Tags)
	if rec != nil {
		rec.Eventf(parent, corev1.EventTypeNormal, ReasonTagsApplied,
			"Set the tags of tailnet node %s (id %s, proxy %s/%s) to %s; it had %s.",
			spec.hostname, n.ID, cfg.Namespace, spec.name, strings.Join(want, ", "), strings.Join(n.Tags, ", "))
	}
	return nil
}
