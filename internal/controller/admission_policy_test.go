package controller

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// config/admission-policy.yaml lets a publisher write some annotations and
// keeps every other name under the domain for the operator. The list is
// written out there, so a new annotation people write has to be added to it,
// and one the operator writes must never be.
func TestAdmissionPolicyNamesWhatPeopleWrite(t *testing.T) {
	raw, err := os.ReadFile("../../config/admission-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`\[('[a-z-]+'(?:, '[a-z-]+')+)\]\.map\(n, 'headscale\.local/' \+ n\)`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("the policy's list of annotations people write was not found")
	}
	got := strings.Split(strings.ReplaceAll(m[1], "'", ""), ", ")
	var want []string
	for _, k := range []string{AnnExpose, AnnTags, AnnHostname, AnnPorts, AnnSSH, AnnMode, AnnEgressTarget} {
		want = append(want, nameOf(k))
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the policy lets people write %v, the code reads %v from them", got, want)
	}
	for _, kind := range []string{"services", "ingresses", "httproutes", "virtualmachines"} {
		if !strings.Contains(string(raw), `["`+kind+`", "`+kind+`/status"]`) {
			t.Errorf("the policy does not cover %s and its status, through which a built-in kind's annotations can be changed", kind)
		}
	}
	if !strings.Contains(string(raw), "failurePolicy: Fail") {
		t.Error("a request the policy cannot judge is let through")
	}
}
