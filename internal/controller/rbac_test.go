package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The fake client lets any call through, so a code path that needs a verb
// the manifest never grants passes every test and then fails Forbidden in a
// real cluster. These tests close that gap: they read the RBAC the operator
// actually ships (config/deploy.yaml) and refuse, as the API server would,
// every client call that RBAC does not allow.

const deployManifest = "../../config/deploy.yaml"

// agentManifest is the Role for a namespace whose VMs may be agents.
const agentManifest = "../../config/vm-agent-role.yaml"

// shippedRBAC is the operator's grants as written in the manifest: the
// ClusterRole's rules apply everywhere, each Role's only in its namespace.
type shippedRBAC struct {
	cluster    []rbacv1.PolicyRule
	namespaced map[string][]rbacv1.PolicyRule
	// optional is what is granted besides, in a namespace set up for it.
	optional map[string][]rbacv1.PolicyRule
}

func loadShippedRBAC(t *testing.T) *shippedRBAC {
	t.Helper()
	f, err := os.Open(deployManifest)
	if err != nil {
		t.Fatalf("open manifest: %v", err)
	}
	defer f.Close()

	out := &shippedRBAC{namespaced: map[string][]rbacv1.PolicyRule{}}
	dec := yaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		// Role and ClusterRole share this shape; other kinds decode to no rules.
		var doc struct {
			Kind     string              `json:"kind"`
			Metadata metav1.ObjectMeta   `json:"metadata"`
			Rules    []rbacv1.PolicyRule `json:"rules"`
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode manifest: %v", err)
		}
		switch doc.Kind {
		case "ClusterRole":
			out.cluster = append(out.cluster, doc.Rules...)
		case "Role":
			out.namespaced[doc.Metadata.Namespace] = append(out.namespaced[doc.Metadata.Namespace], doc.Rules...)
		}
	}
	if len(out.cluster) == 0 || len(out.namespaced) == 0 {
		t.Fatalf("manifest yielded no RBAC rules; the test would allow nothing or check nothing")
	}
	return out
}

// withAgents grants what agentManifest does as well.
func (r *shippedRBAC) withAgents(t *testing.T) *shippedRBAC {
	t.Helper()
	b, err := os.ReadFile(agentManifest)
	if err != nil {
		t.Fatal(err)
	}
	r.optional = map[string][]rbacv1.PolicyRule{}
	for _, part := range strings.Split(string(b), "\n---\n") {
		var role rbacv1.Role
		if err := yaml.Unmarshal([]byte(part), &role); err != nil {
			t.Fatal(err)
		}
		if role.Kind == "Role" {
			r.optional[role.Namespace] = append(r.optional[role.Namespace], role.Rules...)
		}
	}
	return r
}

// proxyNamespace is the namespace the manifest's Role lives in, which is
// where the operator is deployed to keep its proxies.
func (r *shippedRBAC) proxyNamespace(t *testing.T) string {
	t.Helper()
	if len(r.namespaced) != 1 {
		t.Fatalf("expected exactly one Role namespace in the manifest, got %d", len(r.namespaced))
	}
	for ns := range r.namespaced {
		return ns
	}
	return ""
}

func (r *shippedRBAC) allows(verb string, gr schema.GroupResource, namespace string) bool {
	match := func(have []string, want string) bool {
		for _, h := range have {
			if h == want || h == "*" {
				return true
			}
		}
		return false
	}
	for _, rule := range append(append([]rbacv1.PolicyRule{}, r.cluster...), append(append([]rbacv1.PolicyRule{}, r.namespaced[namespace]...), r.optional[namespace]...)...) {
		// A rule restricted by resourceNames does not cover list or
		// deletecollection; the manifest has none, and treating one as a
		// plain grant would let this test pass wrongly.
		if len(rule.ResourceNames) > 0 {
			continue
		}
		if match(rule.APIGroups, gr.Group) && match(rule.Resources, gr.Resource) && match(rule.Verbs, verb) {
			return true
		}
	}
	return false
}

// enforcing returns two views of one fake cluster: operator, where each call
// is checked against the shipped RBAC first, and admin, unrestricted, for the
// things a person does in a test (deleting the parent). denied collects what
// the operator was refused, for readable failures.
func (r *shippedRBAC) enforcing(t *testing.T, scheme *runtime.Scheme, objs ...client.Object) (operator, admin client.WithWatch, deniedCalls *[]string) {
	t.Helper()
	var denied []string

	check := func(verb string, obj runtime.Object, namespace string) error {
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			return err
		}
		gvk.Kind = strings.TrimSuffix(gvk.Kind, "List")
		plural, _ := meta.UnsafeGuessKindToResource(gvk)
		gr := plural.GroupResource()
		if r.allows(verb, gr, namespace) {
			return nil
		}
		denied = append(denied, verb+" "+gr.String()+" in "+namespace)
		return apierrors.NewForbidden(gr, "", errors.New("not granted by "+deployManifest))
	}

	// A typed read is answered from an informer, so what the API server is
	// asked for is a list and a watch of the whole kind, wherever that kind's
	// informer looks (cache_scope.go), and not the one object. An informer
	// refused that never syncs and the read never returns; here it is
	// refused, which a test can see. Unstructured reads go to the API server
	// as they are and are checked as such by the caller.
	proxyNS := r.proxyNamespace(t)
	scopes := map[schema.GroupKind]string{}
	for _, obj := range ProxyNamespaceKinds() {
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			t.Fatal(err)
		}
		scopes[gvk.GroupKind()] = proxyNS
	}
	for _, obj := range ClusterWideKinds() {
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			t.Fatal(err)
		}
		scopes[gvk.GroupKind()] = ""
	}
	cached := func(obj runtime.Object, namespace string) error {
		if _, direct := obj.(runtime.Unstructured); direct {
			return nil
		}
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			return err
		}
		gvk.Kind = strings.TrimSuffix(gvk.Kind, "List")
		plural, _ := meta.UnsafeGuessKindToResource(gvk)
		gr := plural.GroupResource()
		refuse := func(why string) error {
			denied = append(denied, why)
			return apierrors.NewForbidden(gr, "", errors.New(why))
		}
		informerNS, declared := scopes[gvk.GroupKind()]
		if !declared {
			return refuse("read of " + gr.String() + " through the cache, which cache_scope.go declares no informer scope for")
		}
		if informerNS != "" && namespace != "" && namespace != informerNS {
			return refuse("read of " + gr.String() + " in " + namespace + ", outside the namespace its informer watches")
		}
		for _, verb := range []string{"list", "watch"} {
			if !r.allows(verb, gr, informerNS) {
				where := "cluster-wide"
				if informerNS != "" {
					where = "in " + informerNS
				}
				return refuse("informer for " + gr.String() + " needs " + verb + " " + where + ", which " + deployManifest + " does not grant")
			}
		}
		return nil
	}

	admin = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	uids := 0
	operator = interceptor.NewClient(admin, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := cached(obj, key.Namespace); err != nil {
				return err
			}
			if err := check("get", obj, key.Namespace); err != nil {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			if err := cached(list, lo.Namespace); err != nil {
				return err
			}
			if err := check("list", list, lo.Namespace); err != nil {
				return err
			}
			return c.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := check("create", obj, obj.GetNamespace()); err != nil {
				return err
			}
			if _, secret := obj.(*corev1.Secret); secret && obj.GetUID() == "" && r.optional != nil {
				uids++
				obj.SetUID(types.UID(fmt.Sprintf("made-%d", uids)))
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := check("update", obj, obj.GetNamespace()); err != nil {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if err := check("patch", obj, obj.GetNamespace()); err != nil {
				return err
			}
			// The fake takes a patch that names another UID; the API server
			// calls the field immutable.
			if b, err := patch.Data(obj); err == nil && patch.Type() == types.MergePatchType {
				var p struct {
					Metadata struct {
						UID types.UID `json:"uid"`
					} `json:"metadata"`
				}
				if json.Unmarshal(b, &p) == nil && p.Metadata.UID != "" {
					have := obj.DeepCopyObject().(client.Object)
					if err := admin.Get(ctx, client.ObjectKeyFromObject(obj), have); err != nil {
						return err
					}
					if have.GetUID() != p.Metadata.UID {
						return apierrors.NewInvalid(schema.GroupKind{Kind: "Secret"}, obj.GetName(), nil)
					}
				}
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := check("delete", obj, obj.GetNamespace()); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			do := &client.DeleteAllOfOptions{}
			do.ApplyOptions(opts)
			if err := check("deletecollection", obj, do.Namespace); err != nil {
				return err
			}
			return c.DeleteAllOf(ctx, obj, opts...)
		},
	})
	return operator, admin, &denied
}

// The enforcement is only worth anything if it really reads the manifest.
func TestShippedRBACIsReadFromManifest(t *testing.T) {
	rbac := loadShippedRBAC(t)
	ns := rbac.proxyNamespace(t)

	secrets := schema.GroupResource{Resource: "secrets"}
	if !rbac.allows("deletecollection", secrets, ns) {
		t.Errorf("secrets deletecollection should be granted in %s", ns)
	}
	// The grant that keeps a compromised operator out of every other
	// namespace's secrets.
	if rbac.allows("get", secrets, "apps") {
		t.Errorf("secrets must not be readable outside the proxy namespace")
	}
	if rbac.allows("delete", schema.GroupResource{Resource: "nodes"}, "") {
		t.Errorf("an ungranted resource was allowed")
	}
}

// Every kind cleanupBySelector removes, present at once, under the shipped
// RBAC. One kind the operator may not delete in the way the code tries stops
// the loop part-way: the kinds before it are gone, the rest stay, and the
// parent's finalizer retries forever.
func TestCleanupCompletesUnderShippedRBAC(t *testing.T) {
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)

	svc := egressParent()
	spec := egressProxySpec(svc)
	pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Name: spec.name + "-state", Namespace: cfg.Namespace, Labels: spec.labels(),
	}}
	// Belongs to a different parent; cleanup must leave it alone.
	other := egressParent()
	other.Name = "whisper"
	otherService := buildEgressProxyService(cfg, egressProxySpec(other), 9000)

	children := []client.Object{
		buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "omni.example.com", 11434),
		buildServeConfig(cfg, spec),
		buildAuthKeySecret(cfg, spec, "key"),
		buildStateSecret(cfg, spec),
		buildEgressProxyService(cfg, spec, 11434),
		buildProxyServiceAccount(cfg, spec),
		buildProxyRole(cfg, spec),
		buildProxyRoleBinding(cfg, spec),
		pvc,
	}
	c, _, denied := rbac.enforcing(t, testScheme(t), append(children, otherService)...)
	ctx := context.Background()

	if err := cleanupChildren(ctx, c, cfg, "Service", svc.Namespace, svc.Name); err != nil {
		t.Errorf("cleanupChildren: %v", err)
	}
	if len(*denied) > 0 {
		t.Errorf("cleanup used verbs %s does not grant: %v", deployManifest, *denied)
	}
	for _, obj := range children {
		got := obj.DeepCopyObject().(client.Object)
		err := c.Get(ctx, client.ObjectKeyFromObject(obj), got)
		if !apierrors.IsNotFound(err) {
			t.Errorf("%T %s left behind (get: %v)", obj, obj.GetName(), err)
		}
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(otherService), &corev1.Service{}); err != nil {
		t.Errorf("cleanup removed another parent's Service: %v", err)
	}
}

// The same, through each finalizer: a parent being deleted must come out of
// Terminating using only what the manifest grants.
func TestFinalizersReleaseUnderShippedRBAC(t *testing.T) {
	rbac := loadShippedRBAC(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	ctx := context.Background()

	t.Run("egress Service", func(t *testing.T) {
		svc := egressParent()
		c, admin, denied := rbac.enforcing(t, testScheme(t), svc)
		hs := &fakeHeadscale{devices: []headscale.Node{{ID: "9001", GivenName: "omni", IPAddresses: []string{"100.64.9.1"}}}}
		r := &EgressReconciler{Client: c, HS: hs, Cfg: cfg}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(svc)}

		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("reconcile: %v (denied: %v)", err, *denied)
		}
		var dep appsv1.Deployment
		if err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: "egress-apps-ollama"}, &dep); err != nil {
			t.Fatalf("proxy was not created: %v", err)
		}
		hs.nodes = []headscale.Node{node("2", "egress-apps-ollama", "egress-apps-ollama", hs.keys[0].ID, "tag:svc")}

		if err := admin.Delete(ctx, svc); err != nil {
			t.Fatalf("delete service: %v", err)
		}
		res, err := r.Reconcile(ctx, req)
		if err != nil {
			t.Fatalf("delete reconcile: %v", err)
		}
		if len(*denied) > 0 {
			t.Errorf("finalizer used verbs %s does not grant: %v", deployManifest, *denied)
		}
		if res.RequeueAfter != 0 {
			t.Errorf("finalizer requeued instead of finishing")
		}
		if err := c.Get(ctx, req.NamespacedName, &corev1.Service{}); !apierrors.IsNotFound(err) {
			t.Errorf("Service still held by its finalizer (get: %v)", err)
		}
		if err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: "egress-apps-ollama"}, &corev1.Service{}); !apierrors.IsNotFound(err) {
			t.Errorf("proxy Service left behind (get: %v)", err)
		}
		if err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: "egress-apps-ollama"}, &corev1.ServiceAccount{}); !apierrors.IsNotFound(err) {
			t.Errorf("proxy ServiceAccount left behind (get: %v)", err)
		}
	})

	// An Ingress proxy has no Service at all, but a Forbidden on the
	// collection delete does not depend on anything matching.
	t.Run("Ingress", func(t *testing.T) {
		ing := exposedIngress("nas", nil, "nas.example.com")
		c, admin, denied := rbac.enforcing(t, testScheme(t), ing)
		hs := &fakeHeadscale{}
		r := &IngressReconciler{Client: c, HS: hs, Cfg: cfg}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ing)}

		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("reconcile: %v (denied: %v)", err, *denied)
		}
		if err := admin.Delete(ctx, ing); err != nil {
			t.Fatalf("delete ingress: %v", err)
		}
		res, err := r.Reconcile(ctx, req)
		if err != nil {
			t.Fatalf("delete reconcile: %v", err)
		}
		if len(*denied) > 0 {
			t.Errorf("finalizer used verbs %s does not grant: %v", deployManifest, *denied)
		}
		if res.RequeueAfter != 0 {
			t.Errorf("finalizer requeued instead of finishing")
		}
		if !ingressGone(t, c, ing) {
			t.Errorf("Ingress still held by its finalizer")
		}
	})

	t.Run("HTTPRoute", func(t *testing.T) {
		hr := makeHTTPRoute("apps", "nas", "gateway", "lab", map[string]string{AnnExpose: "true"}, "nas.example.com")
		hr.SetFinalizers([]string{finalizer})
		c, admin, denied := rbac.enforcing(t, testScheme(t), hr)
		hs := &fakeHeadscale{}
		r := &HTTPRouteReconciler{Client: c, HS: hs, Cfg: cfg}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(hr)}

		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("reconcile: %v (denied: %v)", err, *denied)
		}
		if err := admin.Delete(ctx, hr); err != nil {
			t.Fatalf("delete httproute: %v", err)
		}
		res, err := r.Reconcile(ctx, req)
		if err != nil {
			t.Fatalf("delete reconcile: %v", err)
		}
		if len(*denied) > 0 {
			t.Errorf("finalizer used verbs %s does not grant: %v", deployManifest, *denied)
		}
		if res.RequeueAfter != 0 {
			t.Errorf("finalizer requeued instead of finishing")
		}
		if err := c.Get(ctx, req.NamespacedName, newHTTPRoute()); !apierrors.IsNotFound(err) {
			t.Errorf("HTTPRoute still held by its finalizer (get: %v)", err)
		}
	})
}

// The manifest used to grant update on ingresses/finalizers and
// httproutes/finalizers. That subresource is checked for one thing: setting
// blockOwnerDeletion on an owner reference that points at the kind. Adding
// the operator's own finalizer to an Ingress is an update of the Ingress.
// So the grants are needed exactly when the operator writes such an owner
// reference, and this is the test that it writes none: everything it
// creates for every kind of parent is looked at.
func TestOperatorSetsNoOwnerReferenceThatNeedsAFinalizersGrant(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	route := exposedRoute("wiki", nil, "wiki.example.com")
	egress := egressIn("apps", "ollama")
	published := publishedService("minio", nil, tcpPort("https", 443))
	w := newWorld(t, ing, route, egress, published)
	w.mustReconcile(ing)
	w.mustReconcile(route)
	w.mustReconcile(egress)
	w.mustPublish(published)
	w.noDenials()

	seen := 0
	for _, k := range proxyKinds {
		list := k.list()
		// Every namespace: the egress controller also writes a Service next
		// to the one it was asked about.
		if err := w.admin.List(w.ctx, list); err != nil {
			t.Fatal(err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			obj := item.(client.Object)
			seen++
			for _, ref := range obj.GetOwnerReferences() {
				if ref.Kind != "Service" {
					t.Errorf("%s %s/%s has an owner reference to a %s; the manifest grants nothing on %s finalizers",
						k.kind, obj.GetNamespace(), obj.GetName(), ref.Kind, ref.Kind)
				}
				if ref.BlockOwnerDeletion != nil && *ref.BlockOwnerDeletion {
					t.Errorf("%s %s/%s sets blockOwnerDeletion on its owner reference to %s %s, which needs update on that kind's finalizers subresource",
						k.kind, obj.GetNamespace(), obj.GetName(), ref.Kind, ref.Name)
				}
			}
		}
	}
	// Four proxies and the objects around them; a test that looked at
	// nothing would pass too.
	if seen < 4*ingressProxyObjects {
		t.Errorf("looked at %d objects, fewer than four proxies are made of", seen)
	}
}
