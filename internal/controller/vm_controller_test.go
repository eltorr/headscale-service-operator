package controller

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A VM is published through a Service, so these tests cover the Service: what
// is in it, whose it is, and when it is made, changed and removed. Everything
// runs under the shipped RBAC, which lets the operator read VMs and nothing
// else; a write to one would be denied here.

// Spelled out because people write it into manifests.
var sshAnnotation = Domain() + "/ssh"

func exposedVM(name string, ann map[string]string) *unstructured.Unstructured {
	a := map[string]string{AnnExpose: "true"}
	for k, v := range ann {
		a[k] = v
	}
	vm := newVM()
	vm.SetName(name)
	vm.SetNamespace("vms")
	vm.SetUID(types.UID("uid-" + name))
	vm.SetAnnotations(a)
	return vm
}

// vmWorld is a cluster where VMs are published under tag:vm, which only the
// vms namespace may use.
func vmWorld(t *testing.T, objs ...client.Object) *world {
	w := newWorld(t, objs...)
	w.cfg.PublishServices, w.cfg.PublishVMs = true, true
	w.cfg.VMTags = []string{"tag:vm"}
	w.cfg.NamespaceTags = map[string][]string{"vms": {"tag:vm", "tag:lab"}}
	return w
}

func (w *world) vm(vm *unstructured.Unstructured) ctrl.Result {
	w.t.Helper()
	r := &VMReconciler{Client: w.c, Cfg: w.cfg, Recorder: w.events}
	res, err := r.Reconcile(w.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(vm)})
	if err != nil {
		w.t.Fatalf("reconcile VM %s: %v (denied: %v)", vm.GetName(), err, *w.denied)
	}
	if len(*w.denied) > 0 {
		w.t.Fatalf("the operator tried what it may not: %v", *w.denied)
	}
	return res
}

func (w *world) vmService(name string) *corev1.Service {
	w.t.Helper()
	var svc corev1.Service
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "vms", Name: name + "-tailnet"}, &svc)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return &svc
}

func (w *world) annotateVM(vm *unstructured.Unstructured, ann map[string]string) {
	w.t.Helper()
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(vm), vm); err != nil {
		w.t.Fatal(err)
	}
	vm.SetAnnotations(ann)
	if err := w.admin.Update(w.ctx, vm); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) event() string {
	select {
	case e := <-w.events.Events:
		return e
	default:
		return ""
	}
}

func TestAnExposedVMIsPublishedWithSSH(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.vm(vm)

	svc := w.vmService("dev")
	if svc == nil {
		t.Fatal("no Service was made for the VM")
	}
	if want := map[string]string{"vm.kubevirt.io/name": "dev", "kubevirt.io": "virt-launcher"}; !reflect.DeepEqual(svc.Spec.Selector, want) {
		t.Errorf("selector %v, want %v", svc.Spec.Selector, want)
	}
	if got := portNumbers(svc.Spec.Ports); !reflect.DeepEqual(got, []int32{22}) {
		t.Errorf("ports %v, want only 22", got)
	}
	if !metav1.IsControlledBy(svc, vm) {
		t.Errorf("the Service is not owned by its VM: %v", svc.OwnerReferences)
	}
	if b := svc.OwnerReferences[0].BlockOwnerDeletion; b != nil && *b {
		t.Errorf("blockOwnerDeletion is set, which needs a right over virtualmachines/finalizers the operator does not hold")
	}

	// And the rest of the way: a device called dev, tagged tag:vm, that
	// forwards 22 to this VM's Service and nothing else.
	w.mustPublish(svc)
	if got, want := w.forwards("dev-mesh"), map[string]string{"22": "dev-tailnet.vms.svc.cluster.local:22"}; !reflect.DeepEqual(got, want) {
		t.Errorf("the device forwards %v, want %v", got, want)
	}
	st := w.status(w.vmService("dev"))
	if len(st) != 1 || st[0].Hostname != "dev" || !reflect.DeepEqual(st[0].Tags, []string{"tag:vm"}) {
		t.Errorf("status %+v, want one device called dev with tag:vm", st)
	}
	if len(w.live(vm).GetFinalizers()) != 0 || w.live(vm).GetAnnotations()[statusAnnotation] != "" {
		t.Errorf("the VM was written to")
	}
}

func TestVMPorts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ann   map[string]string
		want  []int32
		error string
	}{
		{"nothing said", nil, []int32{22}, ""},
		{"ssh true", map[string]string{sshAnnotation: "true"}, []int32{22}, ""},
		{"ports added to ssh, sorted, once", map[string]string{portsAnnotation: "8443, 80,80"}, []int32{22, 80, 8443}, ""},
		{"ssh named too", map[string]string{portsAnnotation: "22"}, []int32{22}, ""},
		{"ssh off", map[string]string{sshAnnotation: "false", portsAnnotation: "443"}, []int32{443}, ""},
		{"ssh off, nothing left", map[string]string{sshAnnotation: "false"}, nil, "nothing to publish"},
		{"ssh off and 22 asked for", map[string]string{sshAnnotation: "false", portsAnnotation: "22,443"}, nil, "port 22"},
		{"ssh no", map[string]string{sshAnnotation: "no"}, nil, `"no"`},
		{"ssh False", map[string]string{sshAnnotation: "False"}, nil, `"False"`},
		{"a name", map[string]string{portsAnnotation: "https"}, nil, "not a port number"},
		{"zero", map[string]string{portsAnnotation: "0"}, nil, "not a port number"},
		{"too big", map[string]string{portsAnnotation: "65536"}, nil, "not a port number"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := vmPorts(tc.ann)
			if tc.error != "" {
				if err == nil || !strings.Contains(err.Error(), tc.error) {
					t.Fatalf("error %v, want one about %q", err, tc.error)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(portNumbers(got), tc.want) {
				t.Errorf("ports %v (%v), want %v", portNumbers(got), err, tc.want)
			}
		})
	}
}

func TestTurningSSHOffTakesItOffTheService(t *testing.T) {
	vm := exposedVM("dev", map[string]string{portsAnnotation: "443"})
	w := vmWorld(t, vm)
	w.vm(vm)
	w.mustPublish(w.vmService("dev"))
	before := w.vmService("dev")

	w.annotateVM(vm, map[string]string{AnnExpose: "true", portsAnnotation: "443", sshAnnotation: "false"})
	w.vm(vm)
	after := w.vmService("dev")
	if got := portNumbers(after.Spec.Ports); !reflect.DeepEqual(got, []int32{443}) {
		t.Errorf("ports %v, want only 443", got)
	}
	// What others keep on the Service stays.
	if !reflect.DeepEqual(after.Finalizers, before.Finalizers) || len(after.Finalizers) == 0 {
		t.Errorf("finalizers %v, had %v", after.Finalizers, before.Finalizers)
	}
	if after.Annotations[statusAnnotation] != before.Annotations[statusAnnotation] || after.Annotations[statusAnnotation] == "" {
		t.Errorf("the status annotation changed")
	}
}

func TestOnePortExchangedForAnother(t *testing.T) {
	vm := exposedVM("dev", map[string]string{sshAnnotation: "false", portsAnnotation: "443"})
	w := vmWorld(t, vm)
	w.vm(vm)
	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "false", portsAnnotation: "8443"})
	w.vm(vm)
	p := w.vmService("dev").Spec.Ports
	if len(p) != 1 || p[0].Port != 8443 || p[0].TargetPort.IntValue() != 8443 {
		t.Errorf("ports %+v, want 8443 to 8443", p)
	}
}

func TestAVMRequestThatCannotBeMetGetsNothing(t *testing.T) {
	for _, tc := range []struct {
		name, vm string
		ann      map[string]string
		change   func(*Config)
		says     string
	}{
		{"a tag its namespace may not have", "dev", map[string]string{AnnTags: "tag:infra"}, nil, "tag:infra"},
		{"one tag of several", "dev", map[string]string{AnnTags: "tag:vm,tag:infra"}, nil, "tag:infra"},
		{"the default tag, not granted here", "dev", nil, func(c *Config) { c.NamespaceTags = nil }, "tag:vm"},
		{"a namespace that may not publish", "dev", nil, func(c *Config) { c.AllowedNamespaces = []string{"apps"} }, "namespace"},
		{"a hostname that is no label", "dev", map[string]string{hostnameAnnotation: "a.b"}, nil, "a.b"},
		{"an ssh annotation that is neither", "dev", map[string]string{sshAnnotation: "off"}, nil, "off"},
		{"a VM name too long for a Service", strings.Repeat("a", 60), map[string]string{hostnameAnnotation: "dev"}, nil, "Service name"},
		{"a VM name a Service cannot have", "1dev", nil, nil, "Service name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := exposedVM(tc.vm, tc.ann)
			w := vmWorld(t, vm)
			if tc.change != nil {
				tc.change(&w.cfg)
			}
			w.vm(vm)
			if svc := w.vmService(tc.vm); svc != nil {
				t.Errorf("a Service was made: %v", svc.Annotations)
			}
			if e := w.event(); !strings.Contains(e, ReasonNotPublished) || !strings.Contains(e, tc.says) {
				t.Errorf("event %q, want %s about %q", e, ReasonNotPublished, tc.says)
			}
		})
	}
}

func TestARefusedChangeLeavesThePublishedVMAsItIs(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.vm(vm)
	before := w.vmService("dev")
	w.annotateVM(vm, map[string]string{AnnExpose: "true", AnnTags: "tag:infra", portsAnnotation: "443"})
	w.vm(vm)
	if after := w.vmService("dev"); !reflect.DeepEqual(after, before) {
		t.Errorf("a refused request changed the Service")
	}
	if e := w.event(); !strings.Contains(e, "keeps running as it is") {
		t.Errorf("event %q does not say the old device is still there", e)
	}
}

func TestVMTags(t *testing.T) {
	for _, tc := range []struct{ name, ask, want string }{
		{"default", "", "tag:vm"},
		{"its own", "tag:lab", "tag:lab"},
		{"two", "tag:vm, tag:lab", "tag:vm,tag:lab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := exposedVM("dev", map[string]string{AnnTags: tc.ask})
			w := vmWorld(t, vm)
			w.vm(vm)
			if got := w.vmService("dev").Annotations[AnnTags]; got != tc.want {
				t.Errorf("tags %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("changed later, and back to the default", func(t *testing.T) {
		vm := exposedVM("dev", map[string]string{AnnTags: "tag:lab"})
		w := vmWorld(t, vm)
		w.vm(vm)
		w.annotateVM(vm, map[string]string{AnnExpose: "true"})
		w.vm(vm)
		if got := w.vmService("dev").Annotations[AnnTags]; got != "tag:vm" {
			t.Errorf("tags %q, want tag:vm", got)
		}
	})
	t.Run("changed back with no VM_TAGS", func(t *testing.T) {
		vm := exposedVM("dev", map[string]string{AnnTags: "tag:lab"})
		w := vmWorld(t, vm)
		w.cfg.VMTags = nil
		w.vm(vm)
		w.annotateVM(vm, map[string]string{AnnExpose: "true"})
		w.vm(vm)
		if got, ok := w.vmService("dev").Annotations[AnnTags]; ok {
			t.Errorf("the tags %q it no longer asks for are still on the Service", got)
		}
	})
	t.Run("no VM_TAGS", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		w := vmWorld(t, vm)
		w.cfg.VMTags = nil
		w.vm(vm)
		if got, ok := w.vmService("dev").Annotations[AnnTags]; ok {
			t.Errorf("tags %q, want none so that NODE_TAGS applies", got)
		}
	})
}

// A Service of the name may be somebody's own.
func TestAServiceThatIsNotTheVMsIsNeverTouched(t *testing.T) {
	other := exposedVM("dev", nil)
	other.SetUID("uid-of-an-earlier-vm")
	yes := true
	for name, svc := range map[string]*corev1.Service{
		"no owner":                 {},
		"label but no owner":       {ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelVM: "dev"}}},
		"an earlier VM's":          {ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{APIVersion: "kubevirt.io/v1", Kind: "VirtualMachine", Name: "dev", UID: other.GetUID(), Controller: &yes}}}},
		"owned, not by controller": {ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{APIVersion: "kubevirt.io/v1", Kind: "VirtualMachine", Name: "dev", UID: "uid-dev"}}}},
	} {
		for _, exposed := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				vm := exposedVM("dev", nil)
				if !exposed {
					vm.SetAnnotations(nil)
				}
				s := svc.DeepCopy()
				s.Name, s.Namespace = "dev-tailnet", "vms"
				s.Spec = corev1.ServiceSpec{Selector: map[string]string{"app": "mine"}, Ports: []corev1.ServicePort{tcpPort("x", 1)}}
				w := vmWorld(t, vm, s)
				before := w.vmService("dev")
				w.vm(vm)
				if after := w.vmService("dev"); !reflect.DeepEqual(after, before) {
					t.Errorf("a Service that is not the VM's was changed or removed")
				}
				if e := w.event(); exposed != strings.Contains(e, "is not this VM's") {
					t.Errorf("event %q", e)
				}
			})
		}
	}
}

func TestAServiceEditedByHandIsPutBack(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.vm(vm)
	want := w.vmService("dev")
	w.edit(w.vmService("dev"), func(s *corev1.Service) {
		s.Spec.Selector = map[string]string{"app": "elsewhere"}
		s.Spec.Ports = append(s.Spec.Ports, tcpPort("more", 5432))
		s.Spec.Type = corev1.ServiceTypeNodePort
		s.Annotations[AnnTags] = "tag:lab"
		s.Annotations[AnnHostname] = "other"
		s.Annotations[AnnPorts] = "5432"
		delete(s.Annotations, AnnExpose)
		s.Labels = nil
	})
	w.vm(vm)
	got := w.vmService("dev")
	if !reflect.DeepEqual(got.Spec, want.Spec) || !reflect.DeepEqual(got.Annotations, want.Annotations) || !reflect.DeepEqual(got.Labels, want.Labels) {
		t.Errorf("not put back:\n got %+v %v\nwant %+v %v", got.Spec, got.Annotations, want.Spec, want.Annotations)
	}
}

func TestNoLongerExposedRemovesTheService(t *testing.T) {
	for name, ann := range map[string]map[string]string{"annotation gone": nil, "false": {AnnExpose: "false"}} {
		t.Run(name, func(t *testing.T) {
			vm := exposedVM("dev", nil)
			w := vmWorld(t, vm)
			w.vm(vm)
			w.annotateVM(vm, ann)
			w.vm(vm)
			if w.vmService("dev") != nil {
				t.Errorf("the Service is still there")
			}
		})
	}
}

// Publishing goes through the Service's finalizer and the brake, and neither
// may be got round by way of the VM.
func TestTheServiceBeingRemovedIsWaitedFor(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.vm(vm)
	w.mustPublish(w.vmService("dev")) // takes the finalizer
	w.annotateVM(vm, nil)
	w.vm(vm)
	going := w.vmService("dev")
	if going == nil || going.DeletionTimestamp.IsZero() {
		t.Fatal("the Service should be waiting on its finalizer")
	}
	w.annotateVM(vm, map[string]string{AnnExpose: "true", portsAnnotation: "443"})
	if res := w.vm(vm); res.RequeueAfter == 0 {
		t.Errorf("nothing says when to look again")
	}
	if after := w.vmService("dev"); !reflect.DeepEqual(after, going) {
		t.Errorf("a Service being deleted was written to")
	}
}

func TestDryRunMakesAndNeverChangesAVMsService(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.cfg.DryRun = true
	w.vm(vm)
	before := w.vmService("dev")
	if before == nil {
		t.Fatal("what only adds is still done in a dry run")
	}
	w.annotateVM(vm, map[string]string{AnnExpose: "true", sshAnnotation: "false", portsAnnotation: "443", AnnTags: "tag:lab"})
	w.vm(vm)
	w.annotateVM(vm, nil)
	w.vm(vm)
	if after := w.vmService("dev"); !reflect.DeepEqual(after, before) {
		t.Errorf("a dry run changed the Service")
	}
}

func TestNothingIsWrittenWhenNothingChanged(t *testing.T) {
	vm := exposedVM("dev", nil)
	w := vmWorld(t, vm)
	w.vm(vm)
	w.mustPublish(w.vmService("dev"))
	before := w.vmService("dev").ResourceVersion
	w.vm(vm)
	if after := w.vmService("dev").ResourceVersion; after != before {
		t.Errorf("the Service was written again for nothing")
	}
}

func TestVMsAreLeftAloneUnlessAskedFor(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"PUBLISH_VMS off":      func(c *Config) { c.PublishVMs = false },
		"PUBLISH_SERVICES off": func(c *Config) { c.PublishServices = false },
	} {
		t.Run(name, func(t *testing.T) {
			vm := exposedVM("dev", nil)
			w := vmWorld(t, vm)
			change(&w.cfg)
			w.vm(vm)
			if w.vmService("dev") != nil {
				t.Errorf("a Service was made")
			}
		})
	}
	t.Run("not annotated, whatever DEFAULT_EXPOSE says", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		vm.SetAnnotations(nil)
		w := vmWorld(t, vm)
		w.cfg.DefaultExpose = true
		w.vm(vm)
		if w.vmService("dev") != nil {
			t.Errorf("a Service was made")
		}
	})
	t.Run("being deleted", func(t *testing.T) {
		vm := exposedVM("dev", nil)
		vm.SetFinalizers([]string{"kubevirt.io/virtualMachineControllerFinalize"})
		w := vmWorld(t, vm)
		if err := w.admin.Delete(w.ctx, vm); err != nil {
			t.Fatal(err)
		}
		w.vm(vm)
		if w.vmService("dev") != nil {
			t.Errorf("a Service was made for a VM that is going")
		}
	})
}

// The operator may read VMs. Anything more is the right to run what it likes
// on the node one is scheduled to.
func TestShippedRBACOnlyReadsVMs(t *testing.T) {
	rbac := loadShippedRBAC(t)
	for _, rule := range rbac.cluster {
		for _, g := range rule.APIGroups {
			if g != "kubevirt.io" {
				continue
			}
			if !reflect.DeepEqual(rule.Resources, []string{"virtualmachines"}) || !reflect.DeepEqual(rule.Verbs, []string{"get", "list", "watch"}) {
				t.Errorf("kubevirt.io grant is %v %v", rule.Resources, rule.Verbs)
			}
		}
	}
}

func TestVMTagSetting(t *testing.T) {
	if got, err := VMTagSetting(" tag:vm , tag:lab"); err != nil || !reflect.DeepEqual(got, []string{"tag:vm", "tag:lab"}) {
		t.Errorf("%v, %v", got, err)
	}
	if got, err := VMTagSetting(""); err != nil || len(got) != 0 {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := VMTagSetting("vm"); err == nil {
		t.Errorf("a tag without its prefix was accepted")
	}
}
