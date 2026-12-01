// Publishing a KubeVirt virtual machine.
//
// An annotated VirtualMachine gets a tailnet device the way a Service does,
// through a Service: this controller keeps one Service per published VM, and
// service_controller.go publishes that. Everything that enrolls, retags,
// paces, refuses or tears down is the code Services already use, and a VM
// adds nothing to it. KubeVirt runs each VM in a pod on the pod network, and
// labels that pod with the VM's name, so a Service can select it and goes on
// selecting it across a restart or a live migration.
//
// Nothing is put in the guest. It holds no key and no node identity, runs no
// client, and needs no particular operating system; somebody who breaks into
// it has not got the device. The price is direction: the device leads to the
// VM, and what the VM itself sends carries no tailnet identity.
//
// The operator only reads VirtualMachines. Being able to patch one is being
// able to run anything on the node it is scheduled to, which is a right not
// worth holding for the sake of a finalizer and a status annotation. So the
// Service has an owner reference to its VM, and Kubernetes removes it when
// the VM goes; the Service's own finalizer then takes the device off the
// tailnet. What was published is reported on the Service, and refusals are
// Events on the VM.
package controller

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

var (
	// AnnSSH says whether a published VM's device listens on port 22. It is
	// on unless it says "false".
	AnnSSH = key("ssh")

	// LabelVM marks the Service kept for a VM with the VM's name.
	LabelVM = key("virtual-machine")
)

const (
	// vmServiceSuffix ends the name of the Service kept for a VM.
	vmServiceSuffix = "-tailnet"

	sshPort = 22
)

var vmGVK = schema.GroupVersionKind{Group: "kubevirt.io", Version: "v1", Kind: "VirtualMachine"}

func newVM() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(vmGVK)
	return u
}

// VMReconciler keeps a Service for each published VirtualMachine.
type VMReconciler struct {
	client.Client
	Cfg      Config
	Recorder record.EventRecorder
}

func (r *VMReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.Cfg.PublishVMs || !r.Cfg.PublishServices {
		return ctrl.Result{}, nil
	}
	vm := newVM()
	if err := r.Get(ctx, req.NamespacedName, vm); err != nil {
		// Gone: its Service goes with it, by the owner reference.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !vm.GetDeletionTimestamp().IsZero() {
		return ctrl.Result{}, nil
	}

	var have corev1.Service
	err := r.Get(ctx, client.ObjectKey{Namespace: vm.GetNamespace(), Name: vm.GetName() + vmServiceSuffix}, &have)
	if client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}
	exists := err == nil
	// Whose the Service is, is the owner reference and not the name or the
	// label: either could be on a Service somebody else made. But the owner
	// reference names the VM and no operator, so a Service that an operator
	// under another annotation domain keeps for the same VM is controlled by
	// the VM too. Its label says whose it is, and it is not this one's to
	// change or remove.
	mine := exists && metav1.IsControlledBy(&have, vm) && !labelledElsewhere(have.Labels, LabelVM)

	if vm.GetAnnotations()[AnnExpose] != "true" {
		if mine && have.DeletionTimestamp.IsZero() {
			return ctrl.Result{}, r.unpublish(ctx, vm, &have)
		}
		return ctrl.Result{}, nil
	}

	want, err := vmService(r.Cfg, vm)
	if err != nil {
		r.refuse(ctx, vm, mine, err)
		return ctrl.Result{}, nil
	}
	switch {
	case !exists:
		if err := r.Create(ctx, want); err != nil {
			return ctrl.Result{}, fmt.Errorf("creating the Service that publishes VirtualMachine %s/%s: %w", vm.GetNamespace(), vm.GetName(), err)
		}
		return ctrl.Result{}, nil
	case !have.DeletionTimestamp.IsZero():
		// An earlier VM of this name, or an earlier publishing of this one,
		// is still coming off the tailnet. The Service going wakes this.
		return ctrl.Result{RequeueAfter: heldRetry(r.Cfg)}, nil
	case !mine:
		r.refuse(ctx, vm, false, fmt.Errorf("a Service called %s is already there and is not this VM's", have.Name))
		return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, nil
	}
	if have.Annotations[AnnMode] != want.Annotations[AnnMode] {
		// Another kind of device: this one comes off the tailnet, and the
		// Service going makes the other.
		return ctrl.Result{RequeueAfter: heldRetry(r.Cfg)}, r.unpublish(ctx, vm, &have)
	}
	return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, r.update(ctx, &have, want)
}

// update brings the Service back to what the VM asks for. Only what this
// controller decides is written: the Service's finalizer, its status and its
// cluster address are other people's.
func (r *VMReconciler) update(ctx context.Context, have, want *corev1.Service) error {
	next := have.DeepCopy()
	if next.Labels == nil {
		next.Labels = map[string]string{}
	}
	for k, v := range want.Labels {
		next.Labels[k] = v
	}
	if next.Annotations == nil {
		next.Annotations = map[string]string{}
	}
	for _, k := range vmAnnotations {
		if v, ok := want.Annotations[k]; ok {
			next.Annotations[k] = v
		} else {
			delete(next.Annotations, k)
		}
	}
	// A ports annotation on the Service would narrow what the VM asked for,
	// and an egress one would make the Service something else as well.
	delete(next.Annotations, AnnPorts)
	next.Spec.Selector = want.Spec.Selector
	next.Spec.Type = want.Spec.Type
	if !samePorts(have.Spec.Ports, want.Spec.Ports) {
		next.Spec.Ports = want.Spec.Ports
	}
	if equality.Semantic.DeepEqual(have, next) {
		return nil
	}
	if r.Cfg.DryRun {
		wouldDo(ctx, "change the Service that publishes a VirtualMachine", "service", have.Namespace+"/"+have.Name,
			"ports", portNumbers(want.Spec.Ports), "tags", want.Annotations[AnnTags])
		return nil
	}
	if err := r.Update(ctx, next); err != nil {
		return fmt.Errorf("updating the Service %s/%s that publishes a VirtualMachine: %w", have.Namespace, have.Name, err)
	}
	return nil
}

// unpublish removes the Service of a VM no longer published. The Service's
// finalizer takes the device off the tailnet, held by DRY_RUN and the brake
// as any Service's is; but a Service being deleted cannot be kept after all,
// so in a dry run it is not deleted to begin with.
func (r *VMReconciler) unpublish(ctx context.Context, vm *unstructured.Unstructured, svc *corev1.Service) error {
	if r.Cfg.DryRun {
		wouldDo(ctx, "remove the Service that publishes a VirtualMachine: it is no longer exposed",
			"virtualMachine", vm.GetNamespace()+"/"+vm.GetName(), "service", svc.Name)
		return nil
	}
	uid := svc.UID
	err := r.Delete(ctx, svc, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

func (r *VMReconciler) refuse(ctx context.Context, vm *unstructured.Unstructured, published bool, why error) {
	msg := fmt.Sprintf("Not publishing VirtualMachine %s/%s on the tailnet: %v. Nothing was created or changed.", vm.GetNamespace(), vm.GetName(), why)
	if published {
		msg += fmt.Sprintf(" The device it already has keeps running as it is, with the ports and tags it had; remove the %s annotation to take it off the tailnet.", AnnExpose)
	}
	log.FromContext(ctx).Info("refused: the VirtualMachine cannot be published as its annotations ask",
		"virtualMachine", vm.GetNamespace()+"/"+vm.GetName(), "reason", why.Error(), "published", published)
	if r.Recorder != nil {
		r.Recorder.Event(vm, corev1.EventTypeWarning, ReasonNotPublished, msg)
	}
}

// vmAnnotations is what the Service kept for a VM says of it.
var vmAnnotations = []string{AnnExpose, AnnHostname, AnnTags, AnnMode, AnnSSH}

// vmService is the Service that publishes vm, or why there can be none.
// What service_controller.go would refuse later is refused here as well, so
// that a VM whose request cannot be met never gets a Service at all.
func vmService(cfg Config, vm *unstructured.Unstructured) (*corev1.Service, error) {
	name := vm.GetName() + vmServiceSuffix
	if problems := validation.IsDNS1035Label(name); len(problems) > 0 {
		return nil, fmt.Errorf("the Service it needs would be called %q, which is not a Service name (%s)", name, strings.Join(problems, "; "))
	}
	asked := vm.GetAnnotations()
	mode, err := vmMode(cfg, vm.GetNamespace(), asked)
	if err != nil {
		return nil, err
	}
	spec, err := vmServiceSpec(vm, mode)
	if err != nil {
		return nil, err
	}

	ann := map[string]string{AnnExpose: "true", AnnHostname: vm.GetName()}
	if v := strings.TrimSpace(asked[AnnHostname]); v != "" {
		ann[AnnHostname] = v
	}
	tags := splitTags(asked[AnnTags])
	if len(tags) == 0 {
		tags = cfg.VMTags
	}
	if len(tags) > 0 {
		ann[AnnTags] = strings.Join(tags, ",")
	}

	if mode == ModeAgent {
		ssh, err := vmSSH(asked)
		if err != nil {
			return nil, err
		}
		ann[AnnMode], ann[AnnSSH] = ModeAgent, strconv.FormatBool(ssh)
		if _, err := agentTags(cfg, vm.GetNamespace(), ann); err != nil {
			return nil, err
		}
	}

	controller := true
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: vm.GetNamespace(),
			Annotations: ann,
			Labels:      map[string]string{LabelVM: vm.GetName()},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: vmGVK.GroupVersion().String(), Kind: vmGVK.Kind,
				Name: vm.GetName(), UID: vm.GetUID(), Controller: &controller,
			}},
		},
		Spec: spec,
	}
	if _, err := requestAllowed(cfg, svc.Namespace, ann, []string{hostnameAsked(svc)}); err != nil {
		return nil, err
	}
	if _, err := publishedHostname(svc); err != nil {
		return nil, err
	}
	return svc, nil
}

// vmServiceSpec is the Service of a VM in either mode. An agent VM's leads
// nowhere: it is there to be the device's parent.
func vmServiceSpec(vm *unstructured.Unstructured, mode string) (corev1.ServiceSpec, error) {
	asked := vm.GetAnnotations()
	if mode == ModeAgent {
		if strings.TrimSpace(asked[AnnPorts]) != "" {
			// Not ignored: it would read as a limit that is not there.
			return corev1.ServiceSpec{}, fmt.Errorf("the %s annotation means nothing for a VM that is on the tailnet itself, where the ACL decides which ports may be reached; remove it, or set %s to %q", AnnPorts, AnnMode, ModeProxy)
		}
		return corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, ClusterIP: corev1.ClusterIPNone}, nil
	}
	ports, err := vmPorts(asked)
	return corev1.ServiceSpec{
		Type: corev1.ServiceTypeClusterIP,
		// The second label is what makes it a VM's pod and not any pod
		// given the first.
		Selector: map[string]string{"vm.kubevirt.io/name": vm.GetName(), "kubevirt.io": "virt-launcher"},
		Ports:    ports,
	}, err
}

// vmPorts is the ports a VM's device listens on: 22 unless the ssh annotation
// is "false", and those the ports annotation lists. A VM declares no ports of
// its own to pick from, so they are numbers, and nothing is open that was not
// asked for except SSH.
func vmPorts(ann map[string]string) ([]corev1.ServicePort, error) {
	ssh, err := vmSSH(ann)
	if err != nil {
		return nil, err
	}
	open := map[int32]bool{}
	if ssh {
		open[sshPort] = true
	}
	for _, item := range splitTags(ann[AnnPorts]) {
		n, ok := ParsePort(item)
		if !ok {
			return nil, fmt.Errorf("the %s annotation names %q, which is not a port number", AnnPorts, item)
		}
		if n == sshPort && !ssh {
			return nil, fmt.Errorf("the %s annotation names port 22 and the %s annotation says \"false\"", AnnPorts, AnnSSH)
		}
		open[n] = true
	}
	if len(open) == 0 {
		return nil, fmt.Errorf("SSH is off and the %s annotation lists no port, so there is nothing to publish", AnnPorts)
	}
	var out []corev1.ServicePort
	for n := range open {
		name := "port-" + strconv.Itoa(int(n))
		if n == sshPort {
			name = "ssh"
		}
		out = append(out, corev1.ServicePort{Name: name, Port: n, TargetPort: intstr.FromInt32(n), Protocol: corev1.ProtocolTCP})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

// samePorts compares ports by what this controller decides, leaving out what
// the API server fills in.
func samePorts(a, b []corev1.ServicePort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Port != b[i].Port || a[i].TargetPort != b[i].TargetPort || a[i].Protocol != b[i].Protocol {
			return false
		}
	}
	return true
}

func portNumbers(ports []corev1.ServicePort) []int32 {
	var out []int32
	for _, p := range ports {
		out = append(out, p.Port)
	}
	return out
}

// SetupWithManager registers the controller. The Service it keeps wakes it,
// so one edited or deleted by hand is put back.
func (r *VMReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(newVM(), builder.WithPredicates(ignoreOwnStatus())).
		Owns(&corev1.Service{}).
		Named("headscale-virtualmachine").
		Complete(r)
}
