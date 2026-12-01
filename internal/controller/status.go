// Saying on the parent what was put on the tailnet for it.
//
// A person who annotates a Service or a route wants to know what came of it:
// under which name, at which address, with which tags, and whether it has
// joined yet. Until now that meant reading the proxy namespace and then
// headscale. Tailscale's operator leaves the same question to its own
// objects. Here the answer is written back onto the parent, in one
// annotation, where `kubectl get -o yaml` on the thing they edited shows it.
//
// The annotation is the operator's and only the operator's: it is rewritten
// whenever it differs from what a reconcile found, and only then. A write
// that changed nothing new would wake the reconcile that made it, so the
// controllers also ignore an update that touches nothing but this annotation
// (ignoreOwnStatus).
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// AnnStatus is where the operator reports, on a parent, the tailnet devices
// it has for it: a JSON list with one entry per device, ordered by hostname.
// A Service has one device; an Ingress or HTTPRoute has one per hostname.
var AnnStatus = key("status")

// The states a device can be reported in.
const (
	// StatePending: a key is minted and the proxy exists, and no node has
	// joined with the key yet.
	StatePending = "Pending"
	// StateJoined: the node that joined with the proxy's key is on the tailnet.
	StateJoined = "Joined"
	// StateRefused: nothing was done for this request; Reason says why.
	StateRefused = "Refused"
	// StateShared: another parent publishing the same hostname owns the
	// device, and this one rides along; Reason names the owner.
	StateShared = "Shared"
	// StateUnknown: the proxy exists but its node cannot be told: it was
	// enrolled before key ids were recorded, or headscale could not be asked.
	StateUnknown = "Unknown"
)

const (
	// ReasonDevicePending and ReasonDeviceJoined are the Event reasons on a
	// parent whose device entered that state.
	ReasonDevicePending = "DevicePending"
	ReasonDeviceJoined  = "DeviceJoined"
	// ReasonDeviceRenamed is the Warning on a parent whose device headscale
	// gave another name than the one asked for.
	ReasonDeviceRenamed = "DeviceRenamed"
	// ReasonPortsSkipped is the Event reason on a Service some of whose
	// ports are not published because they are not TCP.
	ReasonPortsSkipped = "PortsSkipped"
)

// deviceStatus is one tailnet device as reported on its parent.
type deviceStatus struct {
	// Hostname is the device's name on the tailnet, as asked for. NodeID is
	// what identifies it.
	Hostname string `json:"hostname"`
	// Name is the name headscale gave the node, when that is not Hostname:
	// another device on the tailnet held the name when this one joined.
	// MagicDNS answers for Name, and not for Hostname.
	Name   string `json:"name,omitempty"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	NodeID string `json:"nodeId,omitempty"`
	// Addresses are the node's tailnet addresses, once it has joined.
	Addresses []string `json:"addresses,omitempty"`
	// Tags are the tags the node has as far as the operator knows: the ones
	// its key was minted with, or the ones last set on it.
	Tags []string `json:"tags,omitempty"`
	// Ports are the TCP ports the device listens on, for a published
	// Service. An Ingress or HTTPRoute device always listens on 443.
	Ports []int32 `json:"ports,omitempty"`
	// SkippedPorts are Service ports left out because they are not TCP.
	SkippedPorts []string `json:"skippedPorts,omitempty"`
}

// reportedStatus reads back what the annotation on obj says. An annotation
// somebody mangled reads as nothing reported, and is overwritten.
func reportedStatus(obj client.Object) []deviceStatus {
	v := obj.GetAnnotations()[AnnStatus]
	if v == "" {
		return nil
	}
	var out []deviceStatus
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return nil
	}
	return out
}

// reportedNodeID is the node id the status annotation on parent gives for
// the device called hostname, or "" when parent has no such report.
func reportedNodeID(parent any, hostname string) string {
	obj, ok := parent.(client.Object)
	if !ok || obj == nil {
		return ""
	}
	for _, d := range reportedStatus(obj) {
		if d.Hostname == hostname {
			return d.NodeID
		}
	}
	return ""
}

// refusedStatus is the entry for a device that was asked for and not made.
func refusedStatus(hostname, reason string) deviceStatus {
	return deviceStatus{Hostname: hostname, State: StateRefused, Reason: reason}
}

// refusedAll is every host of a parent refused for one reason, which is what
// a parent asking for tags it may not have comes to.
func refusedAll(hosts []string, reason string) []deviceStatus {
	var out []deviceStatus
	for _, h := range hosts {
		out = append(out, refusedStatus(h, reason))
	}
	return out
}

// conflictStatus is the entry for a device refused because its proxy name
// belongs to another parent.
func conflictStatus(spec proxySpec, owner *claim) deviceStatus {
	return refusedStatus(spec.hostname, fmt.Sprintf("the proxy %s it would use belongs to %s", spec.name, owner.parent))
}

// heldStatus is the entry for a device not yet made because the proxy name
// is still recorded for a parent that no longer wants it, and releasing
// that proxy is being held back.
func heldStatus(spec proxySpec, owner *claim) deviceStatus {
	return refusedStatus(spec.hostname, fmt.Sprintf(
		"the proxy %s it would use is still recorded for %s, which no longer wants it; releasing that is being held back (DRY_RUN is on, or the MAX_TEARDOWNS limit was reached), so nothing was enrolled yet",
		spec.name, owner.parent))
}

// sharedStatus is the entry for a hostname another parent already publishes
// through a device of its own.
func sharedStatus(spec proxySpec, owner *claim) deviceStatus {
	return deviceStatus{
		Hostname: spec.hostname,
		State:    StateShared,
		Reason:   fmt.Sprintf("published by %s, which owns the device; its status has the details", owner.parent),
	}
}

// forgetStatus removes the status annotation from a parent that is not
// published and holds no finalizer. It does nothing to one being deleted.
func forgetStatus(ctx context.Context, c client.Client, parent client.Object) error {
	if !parent.GetDeletionTimestamp().IsZero() {
		return nil
	}
	return writeStatus(ctx, c, nil, parent, nil)
}

// deviceStatusOf reports on a proxy this parent owns, just after it was
// brought up to date. enrolled carries what that found out about its node,
// so that reporting costs no call to headscale of its own.
//
// The auth-key Secret is the one enrolled carries, as the reconcile left it,
// and not a fresh read: a key id recorded a moment ago is in it, and is not
// yet in the cache a read would be answered from.
func deviceStatusOf(spec proxySpec, enrolled enrolment, parent client.Object) deviceStatus {
	d := deviceStatus{Hostname: spec.hostname}
	var asked []int32
	for _, f := range spec.forwards {
		asked = append(asked, f.listen)
	}
	if len(asked) > 0 {
		// A port is claimed once the proxy will have read it, and no longer
		// once it is being taken off.
		d.Ports = without(enrolled.serving, enrolled.opening)
	}

	secret := enrolled.secret
	if secret == nil {
		secret = &corev1.Secret{}
	}
	d.Tags = splitTags(secret.Annotations[AnnAppliedTags])

	switch {
	case secret.Labels[LabelKeyID] == "":
		d.State = StateUnknown
		d.Reason = "the proxy was enrolled before key ids were recorded and its node could not be identified"
	case !enrolled.nodeKnown:
		// Headscale could not be asked this time. What was last reported is
		// more use than a state that flaps with headscale's availability.
		for _, was := range reportedStatus(parent) {
			if was.Hostname == d.Hostname && (was.State == StateJoined || was.State == StatePending) {
				d.State, d.NodeID, d.Addresses, d.Name = was.State, was.NodeID, was.Addresses, was.Name
				if d.Name != "" {
					d.Reason = renamedReason(d.Name, d.Hostname)
				}
			}
		}
		if d.State == "" {
			d.State = StateUnknown
			d.Reason = "headscale could not be asked about the proxy's node"
		}
	case enrolled.node != nil:
		d.State = StateJoined
		d.NodeID = enrolled.node.ID
		d.Addresses = enrolled.node.IPAddresses
		var notes []string
		if given := enrolled.node.GivenName; given != "" && given != spec.hostname {
			d.Name = given
			notes = append(notes, renamedReason(given, spec.hostname))
		}
		if len(enrolled.tagsWaiting) > 0 {
			notes = append(notes, "the tags asked for ("+strings.Join(enrolled.tagsWaiting, ", ")+") are not on the device yet: changing tags is held back by DRY_RUN, or by the limit of one retagged device in ten minutes")
		}
		d.Reason = strings.Join(notes, "; ")
	default:
		d.State = StatePending
	}
	if len(asked) == 0 {
		return d
	}
	var notes []string
	if d.Reason != "" {
		notes = append(notes, d.Reason)
	}
	if !equality.Semantic.DeepEqual(asked, enrolled.serving) {
		notes = append(notes, fmt.Sprintf("the ports asked for (%s) are not what the device serves yet: changing them is held back by DRY_RUN or PROXY_ROLL", joinPorts(asked)))
	}
	if len(enrolled.opening) > 0 {
		notes = append(notes, "opening "+joinPorts(enrolled.opening)+", which takes the proxy up to two minutes")
	}
	if len(enrolled.closing) > 0 {
		notes = append(notes, "closing "+joinPorts(enrolled.closing)+", which the proxy may go on accepting for up to two minutes")
	}
	d.Reason = strings.Join(notes, "; ")
	return d
}

// renamedReason says what a device under another name than it asked for
// means to whoever looks for it, and what puts it right.
func renamedReason(given, hostname string) string {
	return fmt.Sprintf("headscale named the device %q, not %q: another device on the tailnet had that name when this one joined, so MagicDNS answers for %q. Remove or rename the other device, then rename this node to %q in headscale",
		given, hostname, given, hostname)
}

func joinPorts(ports []int32) string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, fmt.Sprint(p))
	}
	return strings.Join(out, ", ")
}

// writeStatus makes the status annotation on parent say devices, and emits
// an Event for each device that entered Pending or Joined. It writes only
// when the annotation would change, so an unchanged parent costs nothing and
// wakes nothing. No devices removes the annotation.
//
// A refusal raises no Event here: whatever refused the device has already
// put a Warning on the parent saying why and what to do.
func writeStatus(ctx context.Context, c client.Client, rec record.EventRecorder, parent client.Object, devices []deviceStatus) error {
	sort.SliceStable(devices, func(i, j int) bool { return devices[i].Hostname < devices[j].Hostname })
	want := ""
	if len(devices) > 0 {
		b, err := json.Marshal(devices)
		if err != nil {
			return err
		}
		want = string(b)
	}
	if parent.GetAnnotations()[AnnStatus] == want {
		return nil
	}

	before := map[string]deviceStatus{}
	for _, d := range reportedStatus(parent) {
		before[d.Hostname] = d
	}

	// A patch of this one annotation, not an update of the object: it cannot
	// lose to, or overwrite, an edit somebody made since the parent was read.
	base := parent.DeepCopyObject().(client.Object)
	ann := map[string]string{}
	for k, v := range parent.GetAnnotations() {
		ann[k] = v
	}
	if want == "" {
		delete(ann, AnnStatus)
	} else {
		ann[AnnStatus] = want
	}
	parent.SetAnnotations(ann)
	if err := c.Patch(ctx, parent, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("recording what was published in the %s annotation: %w", AnnStatus, err)
	}

	if rec == nil {
		return nil
	}
	for _, d := range devices {
		was := before[d.Hostname]
		if was.State != d.State {
			tags := strings.Join(d.Tags, ", ")
			switch d.State {
			case StatePending:
				rec.Eventf(parent, corev1.EventTypeNormal, ReasonDevicePending,
					"Tailnet device %q is enrolled with tags %s and has not joined yet.", d.Hostname, tags)
			case StateJoined:
				rec.Eventf(parent, corev1.EventTypeNormal, ReasonDeviceJoined,
					"Tailnet device %q joined as node %s at %s, with tags %s.", d.Hostname, d.NodeID, strings.Join(d.Addresses, ", "), tags)
			}
		}
		if d.Name != "" && was.Name != d.Name {
			rec.Eventf(parent, corev1.EventTypeWarning, ReasonDeviceRenamed,
				"Tailnet device %q is on the tailnet as %q: the name was taken when it joined. MagicDNS answers for %q until the node is renamed in headscale.",
				d.Hostname, d.Name, d.Name)
		}
		if len(d.SkippedPorts) > 0 && !reflect.DeepEqual(was.SkippedPorts, d.SkippedPorts) {
			rec.Eventf(parent, corev1.EventTypeWarning, ReasonPortsSkipped,
				"Not publishing %s on tailnet device %q: the proxy forwards TCP only. Its TCP ports are published.",
				strings.Join(d.SkippedPorts, ", "), d.Hostname)
		}
	}
	return nil
}

// reportStatus is writeStatus for the places where failing to report must
// not change what the reconcile returns: a refusal already has its own error
// to hand back, and the status is written again on the retry.
func reportStatus(ctx context.Context, c client.Client, rec record.EventRecorder, parent client.Object, devices []deviceStatus) {
	if err := writeStatus(ctx, c, rec, parent, devices); err != nil {
		log.FromContext(ctx).Error(err, "could not record status on the parent; will try again on the next reconcile")
	}
}

// dropStatus takes the status annotation off parent in memory, for the
// update that releases its finalizer: a parent that is no longer published
// should not go on saying what was.
func dropStatus(parent client.Object) {
	ann := parent.GetAnnotations()
	if _, ok := ann[AnnStatus]; !ok {
		return
	}
	delete(ann, AnnStatus)
	parent.SetAnnotations(ann)
}

// ignoreOwnStatus drops the update event the operator causes by writing its
// status annotation. Reconciling it would find nothing to do, but it would
// do so after every state change of every device, and a status that was
// ever unstable would feed itself. Anything else changing in the same update
// lets the event through.
func ignoreOwnStatus() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			return !onlyStatusChanged(e.ObjectOld, e.ObjectNew)
		},
	}
}

// onlyStatusChanged reports whether two versions of an object differ in the
// status annotation and in nothing else that a person or another controller
// could have written.
func onlyStatusChanged(old, updated client.Object) bool {
	if old == nil || updated == nil || old.GetAnnotations()[AnnStatus] == updated.GetAnnotations()[AnnStatus] {
		return false
	}
	strip := func(obj client.Object) client.Object {
		out := obj.DeepCopyObject().(client.Object)
		ann := out.GetAnnotations()
		delete(ann, AnnStatus)
		if len(ann) == 0 {
			ann = nil
		}
		out.SetAnnotations(ann)
		// Both change with every write, whatever was written.
		out.SetResourceVersion("")
		out.SetManagedFields(nil)
		return out
	}
	return equality.Semantic.DeepEqual(strip(old), strip(updated))
}
