package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

const otherDomain = "other.example"

// refile moves an object's labels and annotations from the domain in use to
// another one, which is how the same object looks when an operator with
// another ANNOTATION_DOMAIN made it.
func refile[T client.Object](obj T, d string) T {
	move := func(in map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range in {
			if strings.HasPrefix(k, Domain()+"/") {
				k = d + "/" + nameOf(k)
			}
			out[k] = v
		}
		return out
	}
	obj.SetLabels(move(obj.GetLabels()))
	obj.SetAnnotations(move(obj.GetAnnotations()))
	return obj
}

func TestOtherDomainOf(t *testing.T) {
	cfg := cleanupCfg()
	spec := httpRouteProxySpec(exposedRoute("nas", nil, "nas.example.com"), "nas")
	ours := authKeySecret(cfg, spec, "5")
	if got := otherDomainOf(ours.Labels); got != "" {
		t.Errorf("an object of this domain is taken for %q's", got)
	}
	if got := otherDomainOf(refile(authKeySecret(cfg, spec, "5"), otherDomain).Labels); got != otherDomain {
		t.Errorf("an object of %s is read as %q", otherDomain, got)
	}
	for name, labels := range map[string]map[string]string{
		"no labels, as a proxy enrolled before labels were written": nil,
		"only the managed-by label":                                 {LabelManaged: managedBy},
		"somebody else's labels":                                    {"app.kubernetes.io/name": "x", "example.com/host": "nas", "team": "a"},
	} {
		if got := otherDomainOf(labels); got != "" {
			t.Errorf("%s: read as filed under %q", name, got)
		}
	}
}

// One proxy namespace serves one operator and one domain. An operator that
// finds another domain's proxies there must not start: it would read them as
// nobody's.
func TestStartRefusedBesideAnotherDomainsProxies(t *testing.T) {
	cfg := cleanupCfg()
	ctx := context.Background()
	ours := authKeySecret(cfg, httpRouteProxySpec(exposedRoute("nas", nil, "nas.example.com"), "nas"), "5")
	legacy := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "old-mesh-authkey", Namespace: cfg.Namespace}}
	theirs := refile(authKeySecret(cfg, httpRouteProxySpec(exposedRoute("printer", nil, "printer.example.com"), "printer"), "8"), otherDomain)
	elsewhere := theirs.DeepCopy()
	elsewhere.Namespace = "another-namespace"

	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ours, legacy, elsewhere).Build()
	if err := CheckNamespaceDomain(ctx, c, cfg.Namespace); err != nil {
		t.Fatalf("its own proxies, an unlabelled one and another namespace's are no reason to refuse: %v", err)
	}

	c = fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ours, legacy, theirs).Build()
	err := CheckNamespaceDomain(ctx, c, cfg.Namespace)
	if err == nil {
		t.Fatal("started beside a proxy filed under another domain")
	}
	for _, want := range []string{otherDomain, theirs.Name, Domain(), DomainEnv} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}

	// The same question asked with the permissions the shipped manifest
	// grants: the check must be able to read everything it judges.
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	theirs = refile(authKeySecret(cfg, httpRouteProxySpec(exposedRoute("printer", nil, "printer.example.com"), "printer"), "8"), otherDomain)
	w := newWorld(t, theirs)
	if err := CheckNamespaceDomain(ctx, w.c, w.cfg.Namespace); err == nil || !strings.Contains(err.Error(), otherDomain) {
		t.Errorf("under the shipped RBAC: want a refusal naming %s, got %v (denied: %v)", otherDomain, err, *w.denied)
	}
	if len(*w.denied) != 0 {
		t.Errorf("the check was denied %v", *w.denied)
	}
}

// A proxy of the same name made under another domain is somebody's. Read by
// this domain's labels alone it would look unowned, and the newcomer would
// relabel its key Secret and later delete its node.
func TestProxyOfAnotherDomainIsNotTakenOver(t *testing.T) {
	first := exposedRoute("gitlab", nil, "gitlab.example.com")
	second := exposedRoute("gitlab-staging", nil, "gitlab.staging.example.com")
	cfg := cleanupCfg()
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	theirs := refile(authKeySecret(cfg, httpRouteProxySpec(first, "gitlab"), "5"), otherDomain)
	before := theirs.DeepCopy()

	w := newWorld(t, second, theirs)
	w.hs.nodes = []headscale.Node{keyed("1", "gitlab", "5", false, "tag:svc")}

	if _, err := w.reconcile(second); err == nil || !strings.Contains(err.Error(), otherDomain) {
		t.Fatalf("want a refusal naming %s, got %v", otherDomain, err)
	}
	after := w.secret(theirs.Name)
	if !reflect.DeepEqual(after.Labels, before.Labels) || !reflect.DeepEqual(after.Data, before.Data) {
		t.Errorf("the other domain's key Secret was rewritten:\n before %v\n after  %v", before.Labels, after.Labels)
	}
	if len(w.hs.keys) != 0 || len(w.hs.deleted) != 0 || len(w.hs.tagged) != 0 || len(w.hs.expired) != 0 {
		t.Errorf("headscale was touched: minted %d, deleted %v, tagged %v, expired %v", len(w.hs.keys), w.hs.deleted, w.hs.tagged, w.hs.expired)
	}
}

// With REAP_UNRECORDED on, a node whose key is recorded under another domain
// is recorded: it has a proxy, and is not a stray to delete.
func TestReaperLeavesANodeRecordedUnderAnotherDomain(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	cfg := cleanupCfg()
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	spec := httpRouteProxySpec(route, "nas")
	theirs := refile(authKeySecret(cfg, httpRouteProxySpec(exposedRoute("printer", nil, "printer.example.com"), "printer"), "8"), otherDomain)

	w := newWorld(t, route, authKeySecret(cfg, spec, "5"), buildStateSecret(cfg, spec), theirs)
	w.hs.nodes = []headscale.Node{
		keyed("2", "nas", "5", false, "tag:svc"),
		keyed("22", "printer", "8", false, "tag:svc"),
		keyed("23", "stray", "9", false, "tag:svc"),
	}

	w.reap(&Reaper{ReapUnrecorded: true})

	if !reflect.DeepEqual(w.hs.deleted, []string{"23"}) {
		t.Errorf("deleted %v, want only the stray 23: node 22's key is recorded, under %s", w.hs.deleted, otherDomain)
	}
}

// A proxy's pod may write its own state Secret. A label put there must not
// be able to keep the operator from starting; a label on the auth-key Secret,
// which no proxy can write, still does, even beside this domain's own.
func TestStartIsNotRefusedOnWhatAProxyCanWrite(t *testing.T) {
	cfg := cleanupCfg()
	ctx := context.Background()
	spec := httpRouteProxySpec(exposedRoute("nas", nil, "nas.example.com"), "nas")
	authKey := authKeySecret(cfg, spec, "5")
	state := buildStateSecret(cfg, spec)
	state.Labels = map[string]string{LabelManaged: managedBy, otherDomain + "/parent-name": "x", otherDomain + "/parent-kind": "Ingress"}

	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(authKey, state).Build()
	if err := CheckNamespaceDomain(ctx, c, cfg.Namespace); err != nil {
		t.Errorf("a label on a proxy's own state Secret stopped the operator: %v", err)
	}

	both := authKeySecret(cfg, spec, "5")
	both.Labels[otherDomain+"/parent-name"] = "gitlab"
	c = fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(both).Build()
	if err := CheckNamespaceDomain(ctx, c, cfg.Namespace); err == nil || !strings.Contains(err.Error(), otherDomain) {
		t.Errorf("an auth-key Secret carrying two domains' labels passed: %v", err)
	}
}

// What is left of another domain's proxy, without the two objects its owner
// is read from, is still not this operator's: its state Secret is a node.
func TestLeftoversOfAnotherDomainAreNotRelabelled(t *testing.T) {
	first := exposedRoute("gitlab", nil, "gitlab.example.com")
	second := exposedRoute("gitlab-staging", nil, "gitlab.staging.example.com")
	cfg := cleanupCfg()
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	state := refile(buildStateSecret(cfg, httpRouteProxySpec(first, "gitlab")), otherDomain)
	state.Data = map[string][]byte{"_machinekey": []byte("theirs")}
	before := state.DeepCopy()

	w := newWorld(t, second, state)
	if _, err := w.reconcile(second); err == nil || !strings.Contains(err.Error(), otherDomain) {
		t.Fatalf("want a refusal naming %s, got %v", otherDomain, err)
	}
	after := w.secret(state.Name)
	if !reflect.DeepEqual(after.Labels, before.Labels) || !reflect.DeepEqual(after.Data, before.Data) {
		t.Errorf("the other domain's state Secret was changed: labels %v", after.Labels)
	}
}

// Another domain's proxy with no recorded key has a node that is known only
// by its name, like this domain's own from before key ids were recorded.
func TestReaperLeavesTheNodeOfAnotherDomainsUnrecordedProxy(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	cfg := cleanupCfg()
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	spec := httpRouteProxySpec(route, "nas")
	theirs := refile(authKeySecret(cfg, httpRouteProxySpec(exposedRoute("printer", nil, "printer.example.com"), "printer"), ""), otherDomain)

	w := newWorld(t, route, authKeySecret(cfg, spec, "5"), buildStateSecret(cfg, spec), theirs)
	w.hs.nodes = []headscale.Node{
		keyed("2", "nas", "5", false, "tag:svc"),
		keyed("22", "printer", "8", false, "tag:svc"),
		keyed("23", "stray", "9", false, "tag:svc"),
	}
	w.reap(&Reaper{ReapUnrecorded: true})
	if !reflect.DeepEqual(w.hs.deleted, []string{"23"}) {
		t.Errorf("deleted %v, want only the stray 23: node 22 is named for a proxy of %s", w.hs.deleted, otherDomain)
	}
}

// A VM's Service is controlled by the VM, whichever operator made it. One an
// operator under another annotation domain keeps is not this operator's to
// delete because, read under this domain, the VM does not ask to be exposed.
func TestAVMServiceKeptUnderAnotherDomainIsLeftAlone(t *testing.T) {
	svc, err := vmService(vmWorld(t).cfg, exposedVM("dev", nil))
	if err != nil {
		t.Fatal(err)
	}
	theirs := refile(svc, otherDomain)
	vm := refile(exposedVM("dev", nil), otherDomain)

	w := vmWorld(t, vm, theirs)
	w.vm(vm)

	got := w.vmService("dev")
	if got == nil || !got.DeletionTimestamp.IsZero() {
		t.Fatalf("the Service kept under %s was deleted", otherDomain)
	}
	if !reflect.DeepEqual(got.Labels, theirs.Labels) || !reflect.DeepEqual(got.Annotations, theirs.Annotations) {
		t.Errorf("the Service kept under %s was rewritten: labels %v", otherDomain, got.Labels)
	}

	// Exposed under this domain as well, it is still theirs: refused, not
	// taken over.
	both := vm.DeepCopy()
	ann := both.GetAnnotations()
	ann[AnnExpose] = "true"
	both.SetAnnotations(ann)
	if err := w.admin.Update(w.ctx, both); err != nil {
		t.Fatal(err)
	}
	w.vm(both)
	if got := w.vmService("dev"); got == nil || !reflect.DeepEqual(got.Labels, theirs.Labels) {
		t.Errorf("the Service kept under %s was taken over", otherDomain)
	}
}

// Whatever is left of another domain's proxy stops a new one before a key is
// minted for it, and none of it is written over.
func TestNothingIsMintedBesideAnotherDomainsLeftovers(t *testing.T) {
	cfg := cleanupCfg()
	cfg.Namespace = loadShippedRBAC(t).proxyNamespace(t)
	spec := httpRouteProxySpec(exposedRoute("gitlab", nil, "gitlab.example.com"), "gitlab")
	serve := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: spec.name + "-serve", Namespace: cfg.Namespace, Labels: spec.labels()}, Data: map[string]string{"serve.json": "theirs"}}
	for name, obj := range map[string]client.Object{
		"ServiceAccount": refile(buildProxyServiceAccount(cfg, spec), otherDomain),
		"Role":           refile(buildProxyRole(cfg, spec), otherDomain),
		"RoleBinding":    refile(buildProxyRoleBinding(cfg, spec), otherDomain),
		"state Secret":   refile(buildStateSecret(cfg, spec), otherDomain),
		"serve config":   refile(serve, otherDomain),
	} {
		t.Run(name, func(t *testing.T) {
			second := exposedRoute("gitlab-staging", nil, "gitlab.staging.example.com")
			before := obj.DeepCopyObject().(client.Object)
			w := newWorld(t, second, obj)
			for i := 0; i < 3; i++ {
				if _, err := w.reconcile(second); err == nil || !strings.Contains(err.Error(), otherDomain) {
					t.Fatalf("want a refusal naming %s, got %v", otherDomain, err)
				}
			}
			if len(w.hs.keys) != 0 {
				t.Errorf("minted %d keys", len(w.hs.keys))
			}
			after := before.DeepCopyObject().(client.Object)
			if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(before), after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after.GetLabels(), before.GetLabels()) {
				t.Errorf("relabelled to %v", after.GetLabels())
			}
			if cm, ok := after.(*corev1.ConfigMap); ok && cm.Data["serve.json"] != "theirs" {
				t.Errorf("serve config rewritten")
			}
		})
	}
}

// The check runs again on winning the lead, and its error is what stops the
// manager; with nothing wrong it holds on until told to stop.
func TestDomainGuardChecksOnLeading(t *testing.T) {
	cfg := cleanupCfg()
	theirs := refile(authKeySecret(cfg, httpRouteProxySpec(exposedRoute("nas", nil, "nas.example.com"), "nas"), "5"), otherDomain)
	bad := &DomainGuard{Reader: fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(theirs).Build(), Namespace: cfg.Namespace}
	if !bad.NeedLeaderElection() {
		t.Error("the check would run in a standby")
	}
	if err := bad.Start(context.Background()); err == nil || !strings.Contains(err.Error(), otherDomain) {
		t.Errorf("led beside another domain's proxies: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	good := &DomainGuard{Reader: fake.NewClientBuilder().WithScheme(testScheme(t)).Build(), Namespace: cfg.Namespace}
	if err := good.Start(ctx); err != nil {
		t.Errorf("an empty namespace: %v", err)
	}
}
