package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Spelled out because people write it into manifests.
var modeAnnotation = Domain() + "/mode"

// agentWorld is vmWorld where VMs in the namespace vms are agents.
func agentWorld(t *testing.T, objs ...client.Object) *world {
	t.Helper()
	rbac := loadShippedRBAC(t).withAgents(t)
	cfg := cleanupCfg()
	cfg.Namespace = rbac.proxyNamespace(t)
	c, admin, denied := rbac.enforcing(t, testScheme(t), objs...)
	w := &world{t: t, ctx: t.Context(), cfg: cfg, c: c, admin: admin, denied: denied, hs: &fakeHeadscale{}, events: record.NewFakeRecorder(64)}
	w.cfg.PublishServices, w.cfg.PublishVMs = true, true
	w.cfg.VMTags = []string{"tag:vm"}
	w.cfg.NamespaceTags = map[string][]string{"vms": {"tag:vm", "tag:lab"}}
	w.cfg.VMAgentNamespaces, w.cfg.VMSSHTag = []string{"vms"}, "tag:ssh"
	w.cfg.LoginServer, w.cfg.ResyncInterval = "https://hs.example.com", lookLater
	return w
}

func (w *world) join(name string) *corev1.Secret {
	w.t.Helper()
	var s corev1.Secret
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "vms", Name: name + "-tailnet-join"}, &s); err != nil {
		w.t.Fatal(err)
	}
	return &s
}

// agent publishes vm the whole way and returns its Service.
func (w *world) agent(vm *unstructured.Unstructured) *corev1.Service {
	w.t.Helper()
	w.vm(vm)
	svc := w.vmService(vm.GetName())
	if svc == nil {
		w.t.Fatalf("no Service for %s (%s)", vm.GetName(), w.event())
	}
	svc.UID = types.UID("svc-" + vm.GetName())
	if err := w.admin.Update(w.ctx, svc); err != nil {
		w.t.Fatal(err)
	}
	w.mustPublish(svc)
	return w.vmService(vm.GetName())
}

func (w *world) agentJoins(vm *unstructured.Unstructured, tags ...string) {
	w.t.Helper()
	w.hs.keys[len(w.hs.keys)-1].Used = true
	w.joined("7", vm.GetName())
	w.hs.nodes[len(w.hs.nodes)-1].Tags = tags
	w.agent(vm)
}

func TestAnAgentVMIsADeviceWithoutAProxy(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	svc := w.agent(vm)

	if svc.Spec.ClusterIP != corev1.ClusterIPNone || len(svc.Spec.Ports) != 0 || len(svc.Spec.Selector) != 0 {
		t.Errorf("the Service leads somewhere: %+v", svc.Spec)
	}
	if w.exists(&appsv1.Deployment{}, "dev-mesh") || w.exists(&corev1.ConfigMap{}, "dev-mesh-serve") {
		t.Error("a proxy was made")
	}
	if got := w.hs.keys[0].ACLTags; !reflect.DeepEqual(got, []string{"tag:vm", "tag:ssh"}) {
		t.Errorf("the key's tags are %v, want tag:vm and tag:ssh", got)
	}
	j := w.join("dev")
	if string(j.Data["authkey"]) == "" || string(j.Data["authkey"]) != w.hs.keys[0].Key {
		t.Error("the VM was not handed its key")
	}
	if string(j.Data["hostname"]) != "dev" || string(j.Data["login-server"]) != "https://hs.example.com" || string(j.Data["join.sh"]) != joinScript {
		t.Errorf("the VM was handed hostname %q, login-server %q", j.Data["hostname"], j.Data["login-server"])
	}
	if o := metav1.GetControllerOf(j); o == nil || o.Kind != "Service" || o.UID != svc.UID {
		t.Errorf("the join Secret would not go with the Service: %v", j.OwnerReferences)
	}
	if st := w.status(svc)[0]; st.State != StatePending || len(st.Ports) != 0 {
		t.Errorf("status %+v, want Pending and no ports", st)
	}

	w.agentJoins(vm, "tag:ssh", "tag:vm")
	if k := w.join("dev").Data["authkey"]; len(k) != 0 {
		t.Error("the key is still handed out though the VM has joined")
	}
	st := w.status(w.vmService("dev"))[0]
	if st.State != StateJoined || st.NodeID != "7" || !reflect.DeepEqual(st.Tags, []string{"tag:ssh", "tag:vm"}) {
		t.Errorf("status %+v, want joined as node 7", st)
	}
	if len(w.hs.keys) != 1 {
		t.Errorf("%d keys were minted", len(w.hs.keys))
	}
	w.noDenials()
}

// Not knowing whether the VM joined must not take the key from one that has
// yet to, or give it back to one that has.
func TestAnUnreachableHeadscaleLeavesTheJoinSecretAlone(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")
	w.hs.listErr = errors.New("headscale is away")
	svc := w.vmService("dev")
	_, _ = w.publish(svc)
	if k := w.join("dev").Data["authkey"]; len(k) != 0 {
		t.Error("the spent key was handed out again")
	}
}

func TestTheSSHAnnotationPutsTheTagOnAndOff(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	w.cfg.Clock = func() time.Time { return now }
	w.hs.clock = w.cfg.Clock
	w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")

	// The window is full: something else was retagged a moment ago.
	w.cfg.Brake = NewTeardownBrake(1)
	if !w.cfg.Brake.allow(w.ctx, brakeRetags, "another-mesh", now).ok {
		t.Fatal("the brake should have room for one")
	}
	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "false"})
	w.agent(vm)
	if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:vm"}) {
		t.Fatalf("tag changes %v, want tag:ssh taken off at once", w.hs.tagged)
	}
	w.hs.nodes[0].Tags = []string{"tag:vm"}

	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "true"})
	w.agent(vm)
	if len(w.hs.tagged) != 1 {
		t.Fatalf("tag changes %v; giving access is paced like any retag", w.hs.tagged)
	}
	if st := w.status(w.vmService("dev"))[0]; !strings.Contains(st.Reason, "tag:ssh") {
		t.Errorf("reason %q does not say the tag is waiting", st.Reason)
	}
	now = now.Add(teardownWindow + time.Second)
	w.agent(vm)
	if len(w.hs.tagged) != 2 || !strings.Contains(w.hs.tagged[1], "tag:ssh") {
		t.Errorf("tag changes %v, want tag:ssh back once the window has passed", w.hs.tagged)
	}
	w.noDenials()
}

func TestTurningSSHOffIsHeldByDryRunAndDoesNotCarryOtherChanges(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")
	w.cfg.Brake = NewTeardownBrake(0)
	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "false", AnnTags: "tag:lab"})
	w.agent(vm)
	if len(w.hs.tagged) != 0 {
		t.Errorf("tag changes %v: another tag went past the brake with it", w.hs.tagged)
	}
	for _, tc := range []struct {
		have, want []string
		tag        string
		ok         bool
	}{
		{[]string{"tag:vm", "tag:ssh"}, []string{"tag:vm"}, "tag:ssh", true},
		{[]string{"tag:vm"}, []string{"tag:vm"}, "tag:ssh", false},
		{[]string{"tag:vm"}, []string{"tag:vm", "tag:ssh"}, "tag:ssh", false},
		{[]string{"tag:vm", "tag:ssh"}, []string{"tag:lab"}, "tag:ssh", false},
		{[]string{"tag:vm", "tag:x"}, []string{"tag:vm"}, "", false},
	} {
		if got := onlyWithout(tc.have, tc.want, tc.tag); got != tc.ok {
			t.Errorf("onlyWithout(%v, %v, %q) = %t", tc.have, tc.want, tc.tag, got)
		}
	}
}

func TestDryRunHoldsTheSSHTag(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	svc := w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")
	w.cfg.DryRun = true
	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "false"})
	w.edit(svc, func(s *corev1.Service) { s.Annotations[sshAnnotation] = "false" })
	w.mustPublish(svc)
	if len(w.hs.tagged) != 0 {
		t.Errorf("tag changes %v in a dry run", w.hs.tagged)
	}
}

func TestWhichModeAVMGets(t *testing.T) {
	for _, tc := range []struct {
		name, ns, mode, want, says string
	}{
		{"the default where agents are allowed", "vms", "", ModeAgent, ""},
		{"asked for", "vms", "agent", ModeAgent, ""},
		{"the proxy asked for", "vms", "proxy", ModeProxy, ""},
		{"the default elsewhere", "apps", "", ModeProxy, ""},
		{"agent elsewhere", "apps", "agent", "", "VM_AGENT_NAMESPACES"},
		{"neither", "vms", "both", "", "both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := agentWorld(t)
			got, err := vmMode(w.cfg, tc.ns, map[string]string{modeAnnotation: tc.mode})
			if got != tc.want || (err != nil) != (tc.says != "") || (err != nil && !strings.Contains(err.Error(), tc.says)) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

func TestAnAgentRequestThatCannotBeMetGetsNothing(t *testing.T) {
	for name, ann := range map[string]map[string]string{
		"ports":        {portsAnnotation: "443"},
		"the SSH tag":  {AnnTags: "tag:vm,tag:ssh"},
		"a node tag":   {AnnTags: "tag:svc"},
		"a wide tag":   {AnnTags: "tag:vm,tag:web"},
		"another tag":  {AnnTags: "tag:infra"},
		"ssh: perhaps": {sshAnnotation: "perhaps"},
		"a mode":       {modeAnnotation: "both"},
	} {
		t.Run(name, func(t *testing.T) {
			vm := exposedVM("dev", ann)
			w := agentWorld(t, vm)
			w.cfg.AllowedTags = []string{"tag:web"}
			w.vm(vm)
			if w.vmService("dev") != nil {
				t.Error("a Service was made")
			}
			if e := w.event(); !strings.Contains(e, ReasonNotPublished) {
				t.Errorf("event %q", e)
			}
		})
	}
}

// A key is written into the Service's namespace, so the annotation alone must
// not be enough to have one written.
func TestTheModeOnAServiceThatIsNotAVMsIsRefused(t *testing.T) {
	owned := func(api, kind string) []metav1.OwnerReference {
		yes := true
		return []metav1.OwnerReference{{APIVersion: api, Kind: kind, Name: "dev", UID: "u", Controller: &yes}}
	}
	for name, tc := range map[string]struct {
		ns     string
		owners []metav1.OwnerReference
	}{
		"nobody's":                   {"vms", nil},
		"a Deployment's":             {"vms", owned("apps/v1", "Deployment")},
		"another VirtualMachine's":   {"vms", owned("example.com/v1", "VirtualMachine")},
		"a running VM's":             {"vms", owned("kubevirt.io/v1", "VirtualMachineInstance")},
		"a VM's, but not an agent's": {"apps", owned("kubevirt.io/v1", "VirtualMachine")},
	} {
		t.Run(name, func(t *testing.T) {
			svc := cobalt(map[string]string{modeAnnotation: "agent"})
			svc.Namespace, svc.OwnerReferences = tc.ns, tc.owners
			w := agentWorld(t, svc)
			w.mustPublish(svc)
			if len(w.hs.keys) != 0 {
				t.Error("a key was minted")
			}
			if st := w.status(svc)[0]; st.State != StateRefused {
				t.Errorf("status %+v, want refused", st)
			}
			w.noDenials()
		})
	}
}

// A mode of "proxy", written on the Service itself, is not an agent's.
func TestAServiceThatSaysProxyIsAProxy(t *testing.T) {
	yes := true
	svc := cobalt(map[string]string{modeAnnotation: "proxy"})
	svc.Namespace = "vms"
	svc.OwnerReferences = []metav1.OwnerReference{{APIVersion: "kubevirt.io/v1", Kind: "VirtualMachine", Name: "dev", UID: "u", Controller: &yes}}
	w := agentWorld(t, svc)
	w.mustPublish(svc)
	if !w.exists(&appsv1.Deployment{}, "cobalt-mesh") || w.exists(&corev1.Secret{}, "cobalt-join") {
		t.Error("it was not published through a proxy")
	}
}

// A device somebody else tagged for SSH is not the operator's for that.
func TestTheSSHTagDoesNotMakeADeviceTheOperators(t *testing.T) {
	w := agentWorld(t)
	for _, tag := range w.cfg.allowedTags() {
		if tag == w.cfg.VMSSHTag {
			t.Errorf("%s is among the tags a device is known as the operator's by", tag)
		}
	}
}

// Whoever may write Services there needs no right over VMs to write this one.
func TestAForgedVMServiceIsMintedNothing(t *testing.T) {
	yes := true
	for name, tc := range map[string]struct {
		vm     map[string]string // the VM's annotations, besides expose
		expose string
		forge  func(*corev1.Service)
		cfg    func(*Config)
	}{
		"another name":                    {forge: func(s *corev1.Service) { s.Name = "evil" }},
		"a VM that is not exposed":        {expose: "false"},
		"a VM that asks for a proxy":      {vm: map[string]string{modeAnnotation: "proxy"}},
		"a proxy's VM, and no ssh on it":  {vm: map[string]string{modeAnnotation: "proxy"}, forge: func(s *corev1.Service) { delete(s.Annotations, sshAnnotation) }},
		"its running VM, by its UID":      {forge: func(s *corev1.Service) { s.OwnerReferences[0].Kind = "VirtualMachineInstance" }},
		"another UID":                     {forge: func(s *corev1.Service) { s.OwnerReferences[0].UID = "someone" }},
		"SSH the VM has off":              {vm: map[string]string{sshAnnotation: "false"}},
		"a tag the VM does not ask for":   {forge: func(s *corev1.Service) { s.Annotations[AnnTags] = "tag:lab" }},
		"no tag":                          {forge: func(s *corev1.Service) { delete(s.Annotations, AnnTags) }},
		"a name the VM does not ask for":  {forge: func(s *corev1.Service) { s.Annotations[hostnameAnnotation] = "gitlab" }},
		"a VM that asks for a wider tag":  {vm: map[string]string{AnnTags: "tag:svc"}, forge: func(s *corev1.Service) { s.Annotations[AnnTags] = "tag:svc" }},
		"VMs are not published at all":    {cfg: func(c *Config) { c.PublishVMs = false }},
		"agents are not allowed here now": {cfg: func(c *Config) { c.VMAgentNamespaces = []string{"lab"} }},
	} {
		t.Run(name, func(t *testing.T) {
			vm := exposedVM("dev", tc.vm)
			if tc.expose != "" {
				vm.SetAnnotations(map[string]string{AnnExpose: tc.expose})
			}
			svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "vms", Name: "dev-tailnet",
				Annotations:     map[string]string{AnnExpose: "true", modeAnnotation: "agent", sshAnnotation: "true", AnnTags: "tag:vm", hostnameAnnotation: "dev"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "kubevirt.io/v1", Kind: "VirtualMachine", Name: "dev", UID: "uid-dev", Controller: &yes}},
			}}
			if tc.forge != nil {
				tc.forge(svc)
			}
			w := agentWorld(t, vm, svc)
			if tc.cfg != nil {
				tc.cfg(&w.cfg)
			}
			w.mustPublish(svc)
			if len(w.hs.keys) != 0 {
				t.Errorf("a key was minted with the tags %v", w.hs.keys[0].ACLTags)
			}
			if st := w.status(svc); len(st) != 1 || st[0].State != StateRefused {
				t.Errorf("status %+v, want refused", st)
			}
			w.noDenials()
		})
	}
	t.Run("the real one, as a control", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		w := agentWorld(t, vm)
		w.agent(vm)
		if len(w.hs.keys) != 1 {
			t.Error("no key was minted")
		}
	})
	t.Run("its VM is gone", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		w := agentWorld(t, vm)
		w.vm(vm)
		if err := w.admin.Delete(w.ctx, vm); err != nil {
			t.Fatal(err)
		}
		w.mustPublish(w.vmService("dev"))
		if len(w.hs.keys) != 0 {
			t.Error("a key was minted")
		}
	})
	t.Run("its VM is being deleted", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		vm.SetFinalizers([]string{"kubevirt.io/held"})
		w := agentWorld(t, vm)
		w.vm(vm)
		if err := w.admin.Delete(w.ctx, vm); err != nil {
			t.Fatal(err)
		}
		w.mustPublish(w.vmService("dev"))
		if len(w.hs.keys) != 0 {
			t.Error("a key was minted")
		}
	})
	t.Run("its VM cannot be read", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		w := agentWorld(t, vm)
		w.vm(vm)
		svc := w.vmService("dev")
		w.c = interceptor.NewClient(w.c, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*unstructured.Unstructured); ok {
				return errors.New("away")
			}
			return c.Get(ctx, key, obj, opts...)
		}})
		if _, err := w.publish(svc); err == nil || len(w.hs.keys) != 0 || len(w.status(svc)) != 0 {
			t.Errorf("error %v, %d keys, status %v; want it tried again and nothing said", err, len(w.hs.keys), w.status(svc))
		}
	})
}

// A VM whose tags are no longer its namespace's keeps what it has.
func TestAnAgentIsNotTaughtNewTagsByAService(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	svc := w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")
	w.edit(svc, func(s *corev1.Service) { s.Annotations[AnnTags] = "tag:lab" })
	w.mustPublish(svc)
	if len(w.hs.tagged) != 0 {
		t.Errorf("tag changes %v", w.hs.tagged)
	}
	w.vm(vm) // and the Service is put back
	if got := w.vmService("dev").Annotations[AnnTags]; got != "tag:vm" {
		t.Errorf("the Service still asks for %s", got)
	}
}

func TestAnAgentIsNeverGivenNodeTags(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	w.cfg.VMTags = nil
	w.vm(vm)
	if w.vmService("dev") != nil {
		t.Error("a VM that asks for no tag, with no VM_TAGS, was published")
	}
}

// Whatever is in it: server-side apply only conflicts over the same fields.
func TestSomebodyElsesJoinSecretIsLeftAsItIs(t *testing.T) {
	for _, key := range []string{"authkey", "password"} {
		t.Run(key, func(t *testing.T) {
			theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "vms", Name: "dev-tailnet-join", UID: "theirs"}, Data: map[string][]byte{key: []byte("mine")}}
			vm := exposedVM("dev", nil)
			w := agentWorld(t, vm, theirs)
			w.vm(vm)
			svc := w.vmService("dev")
			for range 2 {
				if _, err := w.publish(svc); err == nil || !strings.Contains(err.Error(), "already there") {
					t.Errorf("error %v, want it to say the Secret is already there", err)
				}
			}
			got := w.join("dev")
			if len(got.Data) != 1 || string(got.Data[key]) != "mine" || len(got.OwnerReferences) != 0 || len(got.Labels) != 0 {
				t.Errorf("their Secret was written to: %v %v %v", got.Data, got.OwnerReferences, got.Labels)
			}
		})
	}
}

func TestAJoinSecretSwappedForAnotherIsLeftAsItIs(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	svc := w.agent(vm)
	if err := w.admin.Delete(w.ctx, w.join("dev")); err != nil {
		t.Fatal(err)
	}
	theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "vms", Name: "dev-tailnet-join", UID: "theirs"}, Data: map[string][]byte{"password": []byte("mine")}}
	if err := w.admin.Create(w.ctx, theirs); err != nil {
		t.Fatal(err)
	}
	if _, err := w.publish(svc); err == nil || !strings.Contains(err.Error(), "not the one the operator made") {
		t.Errorf("error %v", err)
	}
	if got := w.join("dev"); len(got.Data) != 1 || len(got.OwnerReferences) != 0 {
		t.Errorf("their Secret was written to: %v", got.Data)
	}
}

func TestAJoinSecretThatWasRemovedIsMadeAgain(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	svc := w.agent(vm)
	if err := w.admin.Delete(w.ctx, w.join("dev")); err != nil {
		t.Fatal(err)
	}
	w.mustPublish(svc)
	if string(w.join("dev").Data["authkey"]) != w.hs.keys[0].Key {
		t.Error("it was not made again with the key")
	}
	w.mustPublish(svc) // and is known as the operator's
	w.edit(svc, func(*corev1.Service) {})
	s := w.join("dev")
	s.Data["authkey"] = []byte("tampered")
	if err := w.admin.Update(w.ctx, s); err != nil {
		t.Fatal(err)
	}
	w.mustPublish(svc)
	if string(w.join("dev").Data["authkey"]) != w.hs.keys[0].Key {
		t.Error("an edit to it was not put back")
	}
	w.noDenials()
}

func TestChangingTheModeTakesTheDeviceOffFirst(t *testing.T) {
	vm := exposedVM("dev", map[string]string{modeAnnotation: "proxy"})
	w := agentWorld(t, vm)
	w.vm(vm)
	w.mustPublish(w.vmService("dev"))
	w.hs.keys[0].Used = true
	w.joined("7", "dev")
	w.mustPublish(w.vmService("dev"))

	w.annotateVM(vm, map[string]string{AnnExpose: "true"})
	w.cfg.DryRun = true
	w.vm(vm)
	if svc := w.vmService("dev"); svc == nil || !svc.DeletionTimestamp.IsZero() || len(svc.Spec.Ports) == 0 {
		t.Fatalf("a dry run changed the device's mode: %+v", svc)
	}
	w.cfg.DryRun = false
	w.vm(vm)
	svc := w.vmService("dev")
	if svc == nil || svc.DeletionTimestamp.IsZero() {
		t.Fatal("the proxy's Service was not being removed")
	}
	w.mustPublish(svc)
	if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) || w.vmService("dev") != nil || !w.proxyGone("dev-mesh") {
		t.Fatalf("deleted %v; the proxy device is not gone", w.hs.deleted)
	}
	w.vm(vm)
	if svc := w.vmService("dev"); svc == nil || svc.Annotations[modeAnnotation] != "agent" {
		t.Errorf("the agent's Service was not made: %+v", svc)
	}
	w.noDenials()
}

// However it came about, a device never becomes the other kind in place.
func TestADeviceIsNotTurnedIntoTheOtherKindInPlace(t *testing.T) {
	t.Run("an agent into a proxy", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		w := agentWorld(t, vm)
		svc := w.agent(vm)
		w.edit(svc, func(s *corev1.Service) {
			delete(s.Annotations, modeAnnotation)
			s.Spec.Ports = []corev1.ServicePort{tcpPort("ssh", 22)}
		})
		if _, err := w.publish(svc); err == nil || !strings.Contains(err.Error(), "other mode") {
			t.Errorf("error %v", err)
		}
		if w.exists(&appsv1.Deployment{}, "dev-mesh") {
			t.Error("a proxy was made on the agent's key")
		}
	})
	t.Run("a proxy into an agent", func(t *testing.T) {
		vm := exposedVM("dev", map[string]string{modeAnnotation: "proxy"})
		w := agentWorld(t, vm)
		w.vm(vm)
		svc := w.vmService("dev")
		w.mustPublish(svc)
		for _, gone := range []bool{false, true} {
			if gone { // the record is lost, the pod is not
				if err := w.admin.Delete(w.ctx, w.secret("dev-mesh-authkey")); err != nil {
					t.Fatal(err)
				}
			}
			w.annotateVM(vm, map[string]string{AnnExpose: "true"})
			w.edit(svc, func(s *corev1.Service) { s.Annotations[modeAnnotation], s.Annotations[sshAnnotation] = "agent", "true" })
			if _, err := w.publish(svc); err == nil {
				t.Errorf("secret gone %t: the proxy's key was handed to the VM", gone)
			}
		}
	})
}

func TestAnAgentVMThatIsDeletedComesOffTheTailnet(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	w.agent(vm)
	w.agentJoins(vm, "tag:ssh", "tag:vm")
	svc := w.vmService("dev")
	if err := w.admin.Delete(w.ctx, svc); err != nil {
		t.Fatal(err)
	}
	w.mustPublish(svc)
	if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) || w.exists(&corev1.Secret{}, "dev-mesh-authkey") || w.vmService("dev") != nil {
		t.Errorf("deleted %v; something of the device is left", w.hs.deleted)
	}
	w.noDenials()
}

// A key nobody used lapses, and the VM is handed another.
func TestALapsedKeyIsReplacedInTheJoinSecret(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := agentWorld(t, vm)
	now := time.Now()
	w.cfg.Clock = func() time.Time { return now }
	w.hs.clock = w.cfg.Clock
	w.agent(vm)
	w.hs.nodes = append(w.hs.nodes, node("3", "other", "other", "99", "tag:svc")) // a listing that shows keys is believed
	first := string(w.join("dev").Data["authkey"])
	now = now.Add(authKeyTTL + time.Minute)
	w.agent(vm)
	if got := string(w.join("dev").Data["authkey"]); got == first || got == "" || got != w.hs.keys[len(w.hs.keys)-1].Key {
		t.Errorf("after the key lapsed the VM is handed the same one or none")
	}
}

func TestVMAgentSettings(t *testing.T) {
	for _, tc := range []struct {
		ns, tag string
		others  [][]string
		says    string
	}{
		{"", "", nil, ""},
		{"vms, lab", "tag:ssh", [][]string{{"tag:svc"}, {"tag:vm"}}, ""},
		{"vms", "", nil, "VM_SSH_TAG"},
		{"vms", "ssh", nil, "VM_SSH_TAG"},
		{"", "tag:ssh", nil, "VM_AGENT_NAMESPACES"},
		{" , ", "tag:ssh", nil, "names no namespace"},
		{"Vms", "tag:ssh", nil, "not a namespace name"},
		{"vms", "tag:ssh", [][]string{{"tag:svc"}, {"tag:vm", "tag:ssh"}}, "may be asked for"},
	} {
		ns, tag, err := VMAgentSettings(tc.ns, tc.tag, tc.others...)
		if (err != nil) != (tc.says != "") || (err != nil && !strings.Contains(err.Error(), tc.says)) {
			t.Errorf("%q, %q: %v, want an error about %q", tc.ns, tc.tag, err, tc.says)
		}
		if err != nil && (ns != nil || tag != "") {
			t.Errorf("%q, %q: refused, and still %v %q", tc.ns, tc.tag, ns, tag)
		}
	}
}

// The script is run for real, with a tailscale that writes down how it was
// called and a sleep that does not wait. okAfter is how many times tailscaled
// says it is not on the tailnet before it says it is; -1 is never.
func TestTheJoinScript(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		okAfter   int
		fails     bool
		says      string
		asks      int
	}{
		{"not joined", "k", -1, false, "up --login-server=https://hs.example.com --hostname=dev --auth-key=file:", 5},
		{"already joined", "k", 0, false, "", 1},
		{"joined, key taken out", "", 0, false, "", 1},
		// At boot tailscaled takes a moment to find that it is on the tailnet.
		{"joined, slow to say so, no key", "", 3, false, "", 4},
		{"joined, slow to say so, the spent key still on the disk", "k", 3, false, "", 4},
		{"not joined and no key", "", -1, true, "", 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, bin, tmp := t.TempDir(), t.TempDir(), t.TempDir()
			out, count := filepath.Join(tmp, "calls"), filepath.Join(tmp, "asks")
			okAfter := tc.okAfter
			if okAfter < 0 {
				okAfter = 1000
			}
			files := map[string]string{
				filepath.Join(bin, "tailscale"): fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = status ]; then n=$(cat %s 2>/dev/null || echo 0); n=$((n+1)); echo $n > %s; [ $n -gt %d ] && exit 0; exit 1; fi\necho \"$@\" >> %s\n", count, count, okAfter, out),
				filepath.Join(bin, "sleep"):     "#!/bin/sh\nexit 0\n",
				filepath.Join(dir, "join.sh"):   joinScript, filepath.Join(dir, "authkey"): tc.key,
				filepath.Join(dir, "hostname"): "dev", filepath.Join(dir, "login-server"): "https://hs.example.com",
			}
			for f, v := range files {
				if err := os.WriteFile(f, []byte(v), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", filepath.Join(dir, "join.sh"))
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
			if err := cmd.Run(); (err != nil) != tc.fails {
				t.Errorf("error %v", err)
			}
			got, _ := os.ReadFile(out)
			if (tc.says == "") != (len(got) == 0) || !strings.Contains(string(got), tc.says) {
				t.Errorf("tailscale was called with %q", got)
			}
			if tc.says != "" && !strings.Contains(string(got), "--ssh") {
				t.Errorf("without --ssh: %q", got)
			}
			asks, _ := os.ReadFile(count)
			if n := strings.TrimSpace(string(asks)); n != fmt.Sprint(tc.asks) {
				t.Errorf("asked tailscaled %s times, want %d", n, tc.asks)
			}
		})
	}
}
