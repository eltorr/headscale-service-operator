package controller

import (
	"os"
	"strings"
	"testing"
)

// config/operator-policy.yaml recognises what the operator makes by its
// labels, names and annotations, written out there. A change of one in the
// code without one there would have the operator's own writes refused, or a
// foreign object taken for one of its own.
func TestOperatorPolicyKnowsWhatTheOperatorMakes(t *testing.T) {
	raw, err := os.ReadFile("../../config/operator-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// YAML folds lines; a name the policy quotes is never split over two.
	text := string(raw)
	// The file says the default domain, whichever the tests are run under.
	shipped := func(k string) string { return keyUnder(DefaultDomain, nameOf(k)) }
	for what, want := range map[string]string{
		"the label of a VM's Service":       "'" + shipped(LabelVM) + "' in l",
		"the label of a proxy's children":   "l[?'" + LabelManaged + "'].orValue('') == '" + managedBy + "'",
		"the parent label":                  "'" + shipped(LabelParentName) + "' in l",
		"the name of a VM's Service":        "+ '" + vmServiceSuffix + "' == object.metadata.name",
		"bindings":                          "request.resource.resource != 'rolebindings' ||",
		"the name of a join Secret":         "endsWith('" + vmServiceSuffix + joinSecretSuffix + "')",
		"the owner of a join Secret":        "+ '" + joinSecretSuffix + "' == object.metadata.name",
		"a VM's selector":                   "'vm.kubevirt.io/name'",
		"the name of a mesh Service":        "+ '-mesh' == object.metadata.name",
		"a request it cannot judge refused": "failurePolicy: Fail",
		"it refuses":                        "validationActions: [Deny]",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s: the policy does not say %s", what, want)
		}
	}
	for _, f := range []string{finalizer, publishFinalizer, AnnStatus} {
		if !strings.Contains(text, "'"+shipped(f)+"'") {
			t.Errorf("the policy does not let the operator write %s", f)
		}
	}
}
