package controller

import (
	"context"
	"reflect"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func makeHTTPRoute(ns, name, gwNS, gwName string, ann map[string]string, hosts ...string) *unstructured.Unstructured {
	hr := newHTTPRoute()
	hr.SetNamespace(ns)
	hr.SetName(name)
	if ann != nil {
		hr.SetAnnotations(ann)
	}
	parentRef := map[string]any{"name": gwName}
	if gwNS != "" {
		parentRef["namespace"] = gwNS
	}
	spec := map[string]any{
		"parentRefs": []any{parentRef},
	}
	if len(hosts) > 0 {
		hlist := make([]any, 0, len(hosts))
		for _, h := range hosts {
			hlist = append(hlist, h)
		}
		spec["hostnames"] = hlist
	}
	hr.Object["spec"] = spec
	return hr
}

func TestHTTPRouteManages(t *testing.T) {
	optIn := &HTTPRouteReconciler{Cfg: Config{GatewayName: "gateway/lab"}}
	optInAny := &HTTPRouteReconciler{Cfg: Config{}}
	optOut := &HTTPRouteReconciler{Cfg: Config{GatewayName: "gateway/lab", DefaultExpose: true}}

	cases := []struct {
		name string
		r    *HTTPRouteReconciler
		hr   *unstructured.Unstructured
		want bool
	}{
		{"wrong gateway rejected", optIn, makeHTTPRoute("apps", "a", "gateway", "other", map[string]string{AnnExpose: "true"}, "a.example.com"), false},
		{"wrong gateway namespace rejected", optIn, makeHTTPRoute("apps", "a", "other-ns", "lab", map[string]string{AnnExpose: "true"}, "a.example.com"), false},
		{"matching gateway with opt-in", optIn, makeHTTPRoute("apps", "a", "gateway", "lab", map[string]string{AnnExpose: "true"}, "a.example.com"), true},
		{"opt-in requires annotation", optIn, makeHTTPRoute("apps", "a", "gateway", "lab", nil, "a.example.com"), false},
		{"empty GatewayName accepts any gateway", optInAny, makeHTTPRoute("apps", "a", "other", "gw", map[string]string{AnnExpose: "true"}, "a.example.com"), true},
		{"default-expose honours explicit opt-out", optOut, makeHTTPRoute("apps", "a", "gateway", "lab", map[string]string{AnnExpose: "false"}, "a.example.com"), false},
		{"default-expose covers unannotated", optOut, makeHTTPRoute("apps", "a", "gateway", "lab", nil, "a.example.com"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.manages(tc.hr); got != tc.want {
				t.Errorf("manages() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHTTPRouteHostsOf(t *testing.T) {
	hr := makeHTTPRoute("apps", "ui", "gateway", "lab", nil,
		"ui.example.com", "ui.example.com", "*.example.com", "api.example.com", "")
	want := []string{"ui", "api"}
	if got := httpRouteHostsOf(hr); !reflect.DeepEqual(got, want) {
		t.Errorf("httpRouteHostsOf() = %v, want %v", got, want)
	}
}

// Migrating a tailnet-exposed app from Ingress to HTTPRoute creates the
// HTTPRoute beside the Ingress and then deletes the Ingress. The handoff must
// relabel existing proxy children to the HTTPRoute, preserve the state secret
// and Deployment without changing pod template labels, and NOT delete the
// proxy or headscale node when the old Ingress is removed.
func TestIngressToHTTPRouteHandoffPreservesProxy(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cfg := Config{
		IngressClass:   "cilium",
		GatewayName:    "gateway/lab",
		Namespace:      "headscale-system",
		TargetService:  "kube-system/cilium-ingress",
		TargetPort:     443,
		LoginServer:    "https://headscale.example.com",
		User:           "owner@example.com",
		Tags:           []string{"tag:svc"},
		ProxyImage:     "tailscale/tailscale:v1",
		ResyncInterval: time.Minute,
	}

	class := "cilium"
	ing := &netv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "app-ui",
			Namespace:   "apps",
			Annotations: map[string]string{AnnExpose: "true"},
			Finalizers:  []string{finalizer},
		},
		Spec: netv1.IngressSpec{
			IngressClassName: &class,
			Rules:            []netv1.IngressRule{{Host: "app-ui.example.com"}},
		},
	}
	ingSpec := ingressProxySpec(ing, "app-ui")
	stateSecret := buildStateSecret(cfg, ingSpec)
	stateSecret.Data = map[string][]byte{"state": []byte("keep-me")}
	dep := buildIngressDeployment(cfg, ingSpec, ingSpec.name+"-authkey")
	// Simulate a live Deployment created by the prior operator version, which
	// also stamped parent-* labels onto the pod template. Neither upgrading the
	// operator nor handing off to HTTPRoute may mutate pod template labels.
	dep.Spec.Template.Labels[LabelParentKind] = "Ingress"
	dep.Spec.Template.Labels[LabelParentName] = ing.Name
	dep.Spec.Template.Labels[LabelParentNamespace] = ing.Namespace
	origPodLabels := map[string]string{}
	for k, v := range dep.Spec.Template.Labels {
		origPodLabels[k] = v
	}

	hr := makeHTTPRoute("apps", "app-ui", "gateway", "lab", map[string]string{AnnExpose: "true"}, "app-ui.example.com")

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		ing,
		hr,
		buildAuthKeySecret(cfg, ingSpec, "existing-key"),
		buildProxyServiceAccount(cfg, ingSpec),
		buildProxyRole(cfg, ingSpec),
		buildProxyRoleBinding(cfg, ingSpec),
		stateSecret,
		buildServeConfig(cfg, ingSpec),
		dep,
	).Build()

	// 1. HTTPRoute reconciles and adopts the existing proxy in place.
	hrr := &HTTPRouteReconciler{Client: c, Cfg: cfg}
	if _, err := hrr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app-ui"}}); err != nil {
		t.Fatalf("HTTPRoute reconcile: %v", err)
	}

	var gotDep appsv1.Deployment
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "app-ui-mesh"}, &gotDep); err != nil {
		t.Fatalf("get deployment after adopt: %v", err)
	}
	if gotDep.Labels[LabelParentKind] != "HTTPRoute" {
		t.Errorf("deployment parent-kind = %q, want HTTPRoute", gotDep.Labels[LabelParentKind])
	}
	if !reflect.DeepEqual(gotDep.Spec.Template.Labels, origPodLabels) {
		t.Errorf("pod template labels changed on handoff (%v -> %v), which would restart the proxy pod", origPodLabels, gotDep.Spec.Template.Labels)
	}

	var gotState corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "app-ui-mesh-state"}, &gotState); err != nil {
		t.Fatalf("get state secret: %v", err)
	}
	if string(gotState.Data["state"]) != "keep-me" {
		t.Errorf("state secret data wiped on handoff: %q", gotState.Data["state"])
	}
	if gotState.Labels[LabelParentKind] != "HTTPRoute" {
		t.Errorf("state secret parent-kind = %q, want HTTPRoute", gotState.Labels[LabelParentKind])
	}

	// 2. Old Ingress is deleted; with HS=nil, any attempt to delete the
	// headscale node would panic, proving the handoff skipped node deletion.
	if err := c.Delete(ctx, ing); err != nil {
		t.Fatalf("delete ingress: %v", err)
	}
	ir := &IngressReconciler{Client: c, Cfg: cfg}
	if _, err := ir.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "apps", Name: "app-ui"}}); err != nil {
		t.Fatalf("Ingress delete reconcile: %v", err)
	}

	// Proxy Deployment and state Secret must still exist.
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "app-ui-mesh"}, &gotDep); err != nil {
		t.Fatalf("deployment deleted during handoff: %v", err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: cfg.Namespace, Name: "app-ui-mesh-state"}, &gotState); err != nil {
		t.Fatalf("state secret deleted during handoff: %v", err)
	}
}
