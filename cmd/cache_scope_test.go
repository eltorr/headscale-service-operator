package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/eltorr/headscale-service-operator/internal/controller"
)

// grants is the RBAC in the shipped manifest: the ClusterRole's rules, and
// each Role's by the namespace it is in.
type grants struct {
	cluster    []rbacv1.PolicyRule
	namespaced map[string][]rbacv1.PolicyRule
}

func shippedGrants(t *testing.T) (g grants, proxyNamespace string) {
	t.Helper()
	f, err := os.Open("../config/deploy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g.namespaced = map[string][]rbacv1.PolicyRule{}
	dec := yaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		var doc struct {
			Kind     string              `json:"kind"`
			Metadata metav1.ObjectMeta   `json:"metadata"`
			Rules    []rbacv1.PolicyRule `json:"rules"`
			Spec     struct {
				Template corev1.PodTemplateSpec `json:"template"`
			} `json:"spec"`
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch doc.Kind {
		case "ClusterRole":
			g.cluster = append(g.cluster, doc.Rules...)
		case "Role":
			g.namespaced[doc.Metadata.Namespace] = append(g.namespaced[doc.Metadata.Namespace], doc.Rules...)
		case "Deployment":
			for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
				if e.Name == "PROXY_NAMESPACE" {
					proxyNamespace = e.Value
				}
			}
		}
	}
	if len(g.cluster) == 0 || len(g.namespaced) == 0 || proxyNamespace == "" {
		t.Fatalf("the manifest yielded no ClusterRole rules, no Role rules or no PROXY_NAMESPACE; the test would check nothing")
	}
	return g, proxyNamespace
}

// allows reports whether verb on resource is granted in namespace, where ""
// asks for a grant that holds in every namespace.
func (g grants) allows(verb, group, resource, namespace string) bool {
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want || v == "*" {
				return true
			}
		}
		return false
	}
	for _, rule := range append(append([]rbacv1.PolicyRule{}, g.cluster...), g.namespaced[namespace]...) {
		// A rule narrowed to named objects cannot back a list or a watch.
		if len(rule.ResourceNames) == 0 && has(rule.APIGroups, group) && has(rule.Resources, resource) && has(rule.Verbs, verb) {
			return true
		}
	}
	return false
}

// informerProblems is every kind whose informer, as opts scopes it, would
// list or watch somewhere g does not let it.
func informerProblems(g grants, opts cache.Options, kinds []client.Object) []string {
	var out []string
	for _, obj := range kinds {
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			out = append(out, err.Error())
			continue
		}
		plural, _ := meta.UnsafeGuessKindToResource(gvk)
		// Where this kind's informer looks: the namespaces named for it, or
		// everywhere when the cache was told nothing about it.
		namespaces := []string{""}
		for scoped, by := range opts.ByObject {
			if reflect.TypeOf(scoped) == reflect.TypeOf(obj) && len(by.Namespaces) > 0 {
				namespaces = namespaces[:0]
				for ns := range by.Namespaces {
					namespaces = append(namespaces, ns)
				}
			}
		}
		for _, ns := range namespaces {
			where := "in every namespace"
			if ns != "" {
				where = "in " + ns
			}
			for _, verb := range []string{"list", "watch"} {
				if !g.allows(verb, plural.Group, plural.Resource, ns) {
					out = append(out, fmt.Sprintf("the informer for %s looks %s and is not granted %s there", plural.Resource, where, verb))
				}
			}
		}
	}
	return out
}

// Every kind the operator reads through the manager's cache must be granted
// where its informer looks. One that is granted only in the proxy namespace
// while its informer is cluster-wide is refused its first list and never
// syncs, and each read of it then blocks for good, silently: the reaper
// spent its life in its first pass that way, on PersistentVolumeClaims.
//
// The kinds come from the controller package, whose RBAC-enforcing test
// client refuses a read of any kind not among them, so this list cannot
// fall behind the code.
func TestInformersStayInsideTheirGrants(t *testing.T) {
	g, ns := shippedGrants(t)
	kinds := append(controller.ProxyNamespaceKinds(), controller.ClusterWideKinds()...)

	for _, problem := range informerProblems(g, cacheOptions(ns), kinds) {
		t.Errorf("%s (config/deploy.yaml against cmd/main.go's cache)", problem)
	}

	// HTTPRoutes are read as unstructured objects, straight from the API
	// server, but the HTTPRoute controller watches them through an informer,
	// in every namespace.
	for _, verb := range []string{"get", "list", "watch"} {
		if !g.allows(verb, "gateway.networking.k8s.io", "httproutes", "") {
			t.Errorf("httproutes are not granted %s in every namespace, where the HTTPRoute controller reads them", verb)
		}
	}

	// The check has to be able to fail. This is the cache as it was shipped:
	// every proxy kind scoped but PersistentVolumeClaims, which the Role
	// grants in the proxy namespace only.
	asShipped := cacheOptions(ns)
	for obj := range asShipped.ByObject {
		if _, ok := obj.(*corev1.PersistentVolumeClaim); ok {
			delete(asShipped.ByObject, obj)
		}
	}
	problems := informerProblems(g, asShipped, kinds)
	if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), "persistentvolumeclaims looks in every namespace") {
		t.Errorf("an unscoped informer for a kind granted only in the proxy namespace went unnoticed: %q", problems)
	}

	// And a kind scoped to a namespace the Role is not in is no better.
	if len(informerProblems(g, cacheOptions("elsewhere"), kinds)) == 0 {
		t.Errorf("informers scoped to a namespace with no Role went unnoticed")
	}
}
