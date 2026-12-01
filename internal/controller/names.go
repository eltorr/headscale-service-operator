package controller

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultDomain is the DNS name every annotation, label and finalizer of the
// operator is filed under: headscale.local/expose, headscale.local/tags and
// so on. It is a name nobody can register, so it belongs to no one and a
// manifest written against it does not depend on anybody's domain.
const DefaultDomain = "headscale.local"

// DomainEnv names the setting that replaces DefaultDomain. It is for a cluster
// that already has objects filed under another name.
//
// It is read once, when the process starts, and it is part of the operator's
// identity: the names decide which objects the operator reads as published,
// which proxies it takes for its own, and which finalizers it answers. Choose
// it before the first object is annotated and leave it alone.
//
// It does not keep two operators apart. Proxies are found by name, in one
// namespace, and nodes on one tailnet, so an operator that met another
// domain's proxies would read them as nobody's. It therefore refuses to start
// in a proxy namespace that holds any (CheckNamespaceDomain), never takes one
// over (proxyOwner), and counts a key recorded under any domain as recorded
// (the reaper).
const DomainEnv = "ANNOTATION_DOMAIN"

// domain is set before any name below it: Go initialises package variables in
// the order they depend on each other, and every name is a call to key.
var domain = domainFrom(os.Getenv(DomainEnv))

func domainFrom(setting string) string {
	if setting == "" {
		return DefaultDomain
	}
	return setting
}

// Domain is the domain in use.
func Domain() string { return domain }

// CheckDomain says what is wrong with the domain in use, for main to refuse to
// start on. A name the API server would reject must stop the operator at its
// first line, and not at its first write.
func CheckDomain() error { return checkDomain(domain) }

func checkDomain(d string) error {
	if errs := validation.IsDNS1123Subdomain(d); len(errs) > 0 {
		return fmt.Errorf("%s=%q is not a DNS name: %v", DomainEnv, d, errs)
	}
	// A DNS subdomain is exactly what the API server takes as the prefix of
	// a label key, an annotation key and a finalizer. The reserved ones are
	// Kubernetes' own.
	for _, reserved := range []string{"kubernetes.io", "k8s.io"} {
		if d == reserved || len(d) > len(reserved) && d[len(d)-len(reserved)-1:] == "."+reserved {
			return fmt.Errorf("%s=%q is reserved for Kubernetes itself", DomainEnv, d)
		}
	}
	return nil
}

// key is one name under the domain in use.
func key(name string) string { return keyUnder(domain, name) }

func keyUnder(d, name string) string { return d + "/" + name }

// nameOf is the part of a name after its domain.
func nameOf(k string) string {
	_, name, _ := strings.Cut(k, "/")
	return name
}

// otherDomainOf says which other domain an object is filed under, going by
// the labels every proxy object carries: its parent and its key id. It is
// empty for an object of this domain and for one that carries neither, which
// is how a proxy enrolled before labels were written looks.
func otherDomainOf(labels map[string]string) string {
	if _, ours := labels[LabelParentName]; ours {
		return ""
	}
	return anyOtherDomain(labels)
}

// anyOtherDomain is otherDomainOf without the benefit of the doubt: an object
// that carries another domain's labels is reported even when it carries this
// domain's as well, which is how a proxy looks after one operator has
// relabelled another's.
func anyOtherDomain(labels map[string]string) string {
	marks := map[string]bool{nameOf(LabelParentName): true, nameOf(LabelParentKind): true, nameOf(LabelKeyID): true}
	var found []string
	for k := range labels {
		if d, name, ok := strings.Cut(k, "/"); ok && d != domain && marks[name] {
			found = append(found, d)
		}
	}
	if len(found) == 0 {
		return ""
	}
	sort.Strings(found)
	return found[0]
}

// labelledElsewhere is whether labels carry key's name under another domain
// and not under this one: the mark of an object another operator keeps.
func labelledElsewhere(labels map[string]string, key string) bool {
	if _, ours := labels[key]; ours {
		return false
	}
	for k := range labels {
		if d, name, ok := strings.Cut(k, "/"); ok && d != domain && name == nameOf(key) {
			return true
		}
	}
	return false
}
