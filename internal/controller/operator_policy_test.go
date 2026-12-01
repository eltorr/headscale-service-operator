package controller

import (
	"os"
	"sort"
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
	for what, want := range map[string]string{
		"the label of a VM's Service":       "'" + LabelVM + "' in l",
		"the label of a proxy's children":   "l[?'" + LabelManaged + "'].orValue('') == '" + managedBy + "'",
		"the parent label":                  "'" + LabelParentName + "' in l",
		"the name of a VM's Service":        "+ '" + vmServiceSuffix + "' == object.metadata.name",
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
	_, after, _ := strings.Cut(text, "name: askedKept")
	list, _, _ := strings.Cut(after, "].all(n,")
	_, list, _ = strings.Cut(list, "[")
	got := strings.Split(strings.ReplaceAll(list, "'", ""), ", ")
	want := []string{}
	for _, k := range []string{AnnExpose, AnnTags, AnnHostname, AnnPorts, AnnSSH, AnnMode, AnnEgressTarget} {
		want = append(want, nameOf(k))
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the policy keeps the operator from asking for %v, people ask with %v", got, want)
	}
}
