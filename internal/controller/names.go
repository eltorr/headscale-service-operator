package controller

import (
	"fmt"
	"os"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultDomain is the DNS name every annotation, label and finalizer of the
// operator is filed under: headscale.local/expose, headscale.local/tags and
// so on. It is a name nobody can register, so it belongs to no one and a
// manifest written against it does not depend on anybody's domain.
const DefaultDomain = "headscale.local"

// DomainEnv names the setting that replaces DefaultDomain. It is for a cluster
// that already has objects filed under another name, or two operators that
// must not see each other's.
//
// It is read once, when the process starts, and it is part of the operator's
// identity: the names decide which objects the operator reads as published,
// which proxies it takes for its own, and which finalizers it answers. An
// operator started under another domain finds none of what the earlier one
// made. Choose it before the first object is annotated and leave it alone.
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
	// The longest name filed under it has to fit a label key's prefix, which
	// is the same limit; the reserved ones are the API server's own.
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
