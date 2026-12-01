package controller

import (
	"strings"
	"testing"
)

// Every name the operator files anything under hangs off the one domain, so
// that one setting moves all of them and none is left behind under another.
func TestEveryNameIsUnderTheDomain(t *testing.T) {
	names := map[string]string{
		"AnnExpose": AnnExpose, "AnnTags": AnnTags, "AnnHostnames": AnnHostnames,
		"AnnHostname": AnnHostname, "AnnPorts": AnnPorts, "AnnEgressTarget": AnnEgressTarget,
		"AnnStatus": AnnStatus, "AnnAppliedTags": AnnAppliedTags, "AnnRequestedTags": AnnRequestedTags,
		"AnnSSH": AnnSSH, "AnnMode": AnnMode, "AnnJoinUID": AnnJoinUID,
		"AnnRestartForKey": AnnRestartForKey, "AnnNodeID": AnnNodeID, "AnnKeyRenewedAt": AnnKeyRenewedAt,
		"AnnRolledAt": AnnRolledAt, "AnnAskedPorts": AnnAskedPorts, "AnnPortChanges": AnnPortChanges,
		"LabelHost": LabelHost, "LabelKeyID": LabelKeyID, "LabelVM": LabelVM,
		"LabelParentName": LabelParentName, "LabelParentNamespace": LabelParentNamespace, "LabelParentKind": LabelParentKind,
		"finalizer": finalizer, "publishFinalizer": publishFinalizer,
	}
	seen := map[string]string{}
	for name, got := range names {
		if !strings.HasPrefix(got, Domain()+"/") || len(got) == len(Domain())+1 {
			t.Errorf("%s = %q, want a name under %q", name, got, Domain())
		}
		if other, dup := seen[got]; dup {
			t.Errorf("%s and %s are both %q", name, other, got)
		}
		seen[got] = name
	}
}

func TestDomainSetting(t *testing.T) {
	// The default is what manifests in the wild are written against.
	if DefaultDomain != "headscale.local" {
		t.Errorf("the default domain is %q: renaming it unpublishes everything filed under headscale.local", DefaultDomain)
	}
	if got := domainFrom(""); got != DefaultDomain {
		t.Errorf("unset: %q, want the default %q", got, DefaultDomain)
	}
	if got := domainFrom("mesh.example.com"); got != "mesh.example.com" {
		t.Errorf("set: %q", got)
	}
	if got := keyUnder("mesh.example.com", "expose"); got != "mesh.example.com/expose" {
		t.Errorf("key: %q", got)
	}
	if err := checkDomain(DefaultDomain); err != nil {
		t.Errorf("the default is refused: %v", err)
	}
}

// A domain the API server would not take as the prefix of a label key has to
// stop the operator at start, and so does one Kubernetes keeps for itself.
func TestDomainRefused(t *testing.T) {
	for _, bad := range []string{
		"Headscale.Local", "headscale.local/", "headscale local", "-x.io", ".io", "a..b",
		strings.Repeat("a", 254), "kubernetes.io", "k8s.io", "app.kubernetes.io", "node.k8s.io",
	} {
		if err := checkDomain(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, good := range []string{"headscale.local", "mesh.example.com", "x", "notkubernetes.io", "my-k8s.io"} {
		if err := checkDomain(good); err != nil {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
}
