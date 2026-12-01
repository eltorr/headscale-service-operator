// Which namespaces may publish, and under which tags.
//
// Whoever may edit an Ingress, HTTPRoute or Service in a namespace decides
// its annotations, and the operator mints with an admin API key. In a cluster
// shared by several teams that made every team able to put a device on the
// tailnet under any tag in ALLOWED_TAGS. Both settings here are the
// operator's, never an annotation's or a label's: a right read off the
// namespace would belong to whoever may edit the namespace.
package controller

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// ReasonNamespaceRefused is the Event reason on a parent in a namespace that
// may not publish.
const ReasonNamespaceRefused = "NamespaceNotAllowed"

var errNamespaceRefused = errors.New("the namespace may not publish")

// namespaceRefusal is a parent outside ALLOWED_NAMESPACES. It is handled like
// refused tags: nothing new, and a proxy the parent already has is left
// running, so that shortening the list is not a teardown.
type namespaceRefusal struct{ namespace string }

func (r *namespaceRefusal) Error() string {
	return fmt.Sprintf("the namespace %s is not one the operator publishes from", r.namespace)
}

func (r *namespaceRefusal) Unwrap() error { return errNamespaceRefused }

// AllNamespaces is what ALLOWED_NAMESPACES is set to for every namespace to be
// allowed to publish. It has to be written: an operator installed without
// the setting would otherwise let anyone who can annotate an object in any
// namespace put a device on the tailnet.
const AllNamespaces = "*"

// RequireNamespaces says what to do about an ALLOWED_NAMESPACES that was
// never set. It is for main, which stops on it.
func RequireNamespaces(setting string) error {
	if strings.TrimSpace(setting) == "" {
		return fmt.Errorf("ALLOWED_NAMESPACES is not set. Name the namespaces whose Ingresses, HTTPRoutes, Services and VMs may be published, separated by commas, or set it to %q to allow every namespace: whoever may annotate an object in an allowed namespace may put a device on the tailnet", AllNamespaces)
	}
	return nil
}

// namespaceAllowed reports whether a parent in namespace may be published. An
// empty list allows every namespace.
func (c Config) namespaceAllowed(namespace string) bool {
	if len(c.AllowedNamespaces) == 0 {
		return true
	}
	for _, n := range c.AllowedNamespaces {
		if n == namespace {
			return true
		}
	}
	return false
}

// namespaceTags is every tag granted to some namespace, in a fixed order.
func (c Config) namespaceTags() []string {
	var out []string
	for _, tags := range c.NamespaceTags {
		out = append(out, tags...)
	}
	sort.Strings(out)
	return out
}

// NamespaceSettings parses ALLOWED_NAMESPACES ("apps,media") and
// NAMESPACE_TAGS ("media=tag:media,tag:tv;ci=tag:ci"). Like TagSettings it is
// strict, because a mistake in either would otherwise show only as refusals,
// or as a limit that is not there.
func NamespaceSettings(allowedNamespaces, namespaceTags string) (allowed []string, tags map[string][]string, err error) {
	name := func(setting, n string) error {
		if len(validation.IsDNS1123Label(n)) > 0 {
			return fmt.Errorf("%s: %q is not a namespace name", setting, n)
		}
		return nil
	}
	if strings.TrimSpace(allowedNamespaces) == AllNamespaces {
		// Every namespace, asked for by name. An empty list is how that is
		// carried from here on.
		allowedNamespaces = ""
	} else if allowed = splitTags(allowedNamespaces); len(allowed) == 0 && strings.TrimSpace(allowedNamespaces) != "" {
		return nil, nil, fmt.Errorf("ALLOWED_NAMESPACES is %q, which names no namespace; set it to %q to allow every one", allowedNamespaces, AllNamespaces)
	}
	listed := map[string]bool{}
	for _, n := range allowed {
		if err := name("ALLOWED_NAMESPACES", n); err != nil {
			return nil, nil, err
		}
		listed[n] = true
	}
	tags = map[string][]string{}
	for _, entry := range strings.Split(namespaceTags, ";") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		ns, list, ok := strings.Cut(entry, "=")
		ns = strings.TrimSpace(ns)
		if !ok {
			return nil, nil, fmt.Errorf("NAMESPACE_TAGS: %q is not namespace=tag; want entries such as \"media=tag:media,tag:tv\" separated by semicolons", entry)
		}
		if err := name("NAMESPACE_TAGS", ns); err != nil {
			return nil, nil, err
		}
		if _, dup := tags[ns]; dup {
			return nil, nil, fmt.Errorf("NAMESPACE_TAGS names the namespace %s twice", ns)
		}
		if len(allowed) > 0 && !listed[ns] {
			return nil, nil, fmt.Errorf("NAMESPACE_TAGS grants tags to the namespace %s, which ALLOWED_NAMESPACES does not list", ns)
		}
		got := splitTags(list)
		if len(got) == 0 {
			return nil, nil, fmt.Errorf("NAMESPACE_TAGS names no tag for the namespace %s", ns)
		}
		for _, t := range got {
			if err := validateTag(t); err != nil {
				return nil, nil, fmt.Errorf("NAMESPACE_TAGS: namespace %s: %w", ns, err)
			}
		}
		tags[ns] = got
	}
	return allowed, tags, nil
}
