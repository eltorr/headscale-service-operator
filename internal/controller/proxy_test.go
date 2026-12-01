package controller

import (
	"testing"

	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Every object the operator creates in the proxy namespace must carry the
// parent labels and must NOT carry an owner reference: its parent lives in a
// different namespace, and Kubernetes garbage-collects dependents whose owner
// cannot be resolved in their own namespace (OwnerRefInvalidNamespace). An
// ownerRef here means the proxy is deleted moments after it is created.
func TestProxyObjectsUseLabelParentageNotOwnerRefs(t *testing.T) {
	cfg := Config{Namespace: "headscale-system", TargetService: "kube-system/cilium-ingress", TargetPort: 443}
	ing := &netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "gitlab", Namespace: "gitlab-system"}}
	spec := ingressProxySpec(ing, "gitlab")

	objs := []interface {
		GetOwnerReferences() []metav1.OwnerReference
		GetLabels() map[string]string
		GetNamespace() string
	}{
		buildAuthKeySecret(cfg, spec, "key"),
		buildServeConfig(cfg, spec),
		buildIngressDeployment(cfg, spec, "gitlab-mesh-authkey"),
	}

	for _, o := range objs {
		if len(o.GetOwnerReferences()) != 0 {
			t.Errorf("%T: has %d ownerReferences; cross-namespace ownerRefs get the object GC-deleted", o, len(o.GetOwnerReferences()))
		}
		l := o.GetLabels()
		if l[LabelParentKind] != "Ingress" || l[LabelParentName] != "gitlab" || l[LabelParentNamespace] != "gitlab-system" {
			t.Errorf("%T: parent labels missing or wrong: %v", o, l)
		}
		if o.GetNamespace() != cfg.Namespace {
			t.Errorf("%T: created in %q, want proxy namespace %q", o, o.GetNamespace(), cfg.Namespace)
		}
	}
}

// The Deployment's pod selector must not include the parent labels: a selector
// is immutable, and renaming a parent must not orphan the pods.
func TestDeploymentSelectorIsAppOnly(t *testing.T) {
	cfg := Config{Namespace: "headscale-system", TargetService: "kube-system/cilium-ingress", TargetPort: 443}
	ing := &netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "gitlab", Namespace: "gitlab-system"}}
	dep := buildIngressDeployment(cfg, ingressProxySpec(ing, "gitlab"), "gitlab-mesh-authkey")

	if got := dep.Spec.Selector.MatchLabels; len(got) != 1 || got["app"] != "gitlab-mesh" {
		t.Errorf("selector = %v, want app=gitlab-mesh only", got)
	}
	// Pod labels must still satisfy the selector.
	if dep.Spec.Template.Labels["app"] != "gitlab-mesh" {
		t.Errorf("pod labels %v do not satisfy selector", dep.Spec.Template.Labels)
	}
}

// Node state must live in the per-proxy Secret, not on a volume. A lost
// volume re-registers the proxy under a new name (gitlab-1) and strands an
// orphan node nothing will clean up; Secret-backed state survives pod loss
// and is deleted with everything else through the parent labels.
func TestIngressDeploymentUsesSecretBackedState(t *testing.T) {
	cfg := Config{Namespace: "headscale-system", TargetService: "kube-system/cilium-ingress", TargetPort: 443, LoginServer: "https://headscale.example.com"}
	ing := &netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "gitlab", Namespace: "gitlab-system"}}
	spec := ingressProxySpec(ing, "gitlab")
	dep := buildIngressDeployment(cfg, spec, "gitlab-mesh-authkey")

	env := map[string]string{}
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if got := env["TS_KUBE_SECRET"]; got != "gitlab-mesh-state" {
		t.Errorf("TS_KUBE_SECRET = %q, want gitlab-mesh-state", got)
	}
	for _, v := range dep.Spec.Template.Spec.Volumes {
		if v.PersistentVolumeClaim != nil {
			t.Errorf("deployment still mounts PVC %q; state belongs in the secret", v.PersistentVolumeClaim.ClaimName)
		}
	}
	// Without the per-proxy ServiceAccount, containerboot cannot write the
	// state secret and falls back to ephemeral identity.
	if got := dep.Spec.Template.Spec.ServiceAccountName; got != "gitlab-mesh" {
		t.Errorf("serviceAccountName = %q, want gitlab-mesh", got)
	}
}

// The per-proxy Role must name exactly its own state secret: state is a node
// credential, and a proxy that can read its neighbours' secrets can
// impersonate them on the mesh.
func TestProxyRoleScopedToOwnStateSecret(t *testing.T) {
	cfg := Config{Namespace: "headscale-system"}
	ing := &netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "gitlab", Namespace: "gitlab-system"}}
	spec := ingressProxySpec(ing, "gitlab")

	role := buildProxyRole(cfg, spec)
	if len(role.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(role.Rules))
	}
	rule := role.Rules[0]
	if len(rule.ResourceNames) != 1 || rule.ResourceNames[0] != "gitlab-mesh-state" {
		t.Errorf("resourceNames = %v, want [gitlab-mesh-state]", rule.ResourceNames)
	}
	for _, verb := range rule.Verbs {
		if verb == "create" || verb == "list" || verb == "delete" {
			// resourceNames cannot restrict create/list, so granting either
			// widens access to every secret in the namespace.
			t.Errorf("verb %q must not be granted on secrets", verb)
		}
	}

	rb := buildProxyRoleBinding(cfg, spec)
	if rb.RoleRef.Name != role.Name {
		t.Errorf("rolebinding references %q, want %q", rb.RoleRef.Name, role.Name)
	}
	if len(rb.Subjects) != 1 || rb.Subjects[0].Name != "gitlab-mesh" {
		t.Errorf("subjects = %v, want the proxy's own serviceaccount", rb.Subjects)
	}
}
