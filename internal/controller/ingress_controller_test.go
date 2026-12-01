package controller

import (
	"reflect"
	"testing"

	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func ingress(class string, ann map[string]string, hosts ...string) *netv1.Ingress {
	ing := &netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "x", Annotations: ann}}
	if class != "" {
		ing.Spec.IngressClassName = &class
	}
	for _, h := range hosts {
		ing.Spec.Rules = append(ing.Spec.Rules, netv1.IngressRule{Host: h})
	}
	return ing
}

func TestManages(t *testing.T) {
	optIn := &IngressReconciler{Cfg: Config{IngressClass: "cilium"}}
	optOut := &IngressReconciler{Cfg: Config{IngressClass: "cilium", DefaultExpose: true}}

	cases := []struct {
		name string
		r    *IngressReconciler
		ing  *netv1.Ingress
		want bool
	}{
		{"wrong class is never ours", optIn, ingress("nginx", map[string]string{AnnExpose: "true"}), false},
		{"no class at all", optIn, ingress("", map[string]string{AnnExpose: "true"}), false},
		{"opt-in requires the annotation", optIn, ingress("cilium", nil), false},
		{"opt-in with annotation", optIn, ingress("cilium", map[string]string{AnnExpose: "true"}), true},
		// The dangerous direction: with DefaultExpose on, an explicit "false"
		// must still win, or opting out becomes impossible.
		{"default-expose still honours opt-out", optOut, ingress("cilium", map[string]string{AnnExpose: "false"}), false},
		{"default-expose covers unannotated", optOut, ingress("cilium", nil), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.manages(tc.ing); got != tc.want {
				t.Errorf("manages() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHostsOf(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
		want  []string
	}{
		{"first label becomes the node name",
			[]string{"gitlab.example.com"}, []string{"gitlab"}},
		{"multiple rules, as GitLab's chart emits",
			[]string{"gitlab.example.com", "registry.example.com", "kas.example.com"},
			[]string{"gitlab", "registry", "kas"}},
		// Duplicate hosts across rules are normal when paths differ; minting a
		// second node for the same name would collide in MagicDNS.
		{"duplicates collapse",
			[]string{"gitlab.example.com", "gitlab.example.com"}, []string{"gitlab"}},
		{"empty hosts are skipped", []string{""}, nil},
		{"a bare label is left alone", []string{"gitlab"}, []string{"gitlab"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hostsOf(ingress("cilium", nil, tc.hosts...))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("hostsOf() = %v, want %v", got, tc.want)
			}
		})
	}
}

// What a proxy is given comes from requestedTags; teardown no longer reads
// the annotation at all (TestNameMatchRecognisesOnlyTheOperatorsTags).
func TestRequestedTagsFallBackToTheDefaults(t *testing.T) {
	cfg := Config{Tags: []string{"tag:svc"}, AllowedTags: []string{"tag:web", "tag:public"}}

	if got, err := requestedTags(cfg, "apps", nil); err != nil || !reflect.DeepEqual(got, []string{"tag:svc"}) {
		t.Errorf("default tags = %v, %v", got, err)
	}
	got, err := requestedTags(cfg, "apps", map[string]string{AnnTags: "tag:web, tag:public"})
	if err != nil || !reflect.DeepEqual(got, []string{"tag:web", "tag:public"}) {
		t.Errorf("annotation override = %v, %v", got, err)
	}
	// An empty annotation must fall back rather than produce an untagged node:
	// untagged nodes inherit the user's ACL rights instead of a service's.
	if got, err := requestedTags(cfg, "apps", map[string]string{AnnTags: "  "}); err != nil || !reflect.DeepEqual(got, []string{"tag:svc"}) {
		t.Errorf("empty annotation should fall back, got %v, %v", got, err)
	}
}
