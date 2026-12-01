// A VM that is on the tailnet itself.
//
// A published VM is reached through a proxy (vm_controller.go), or runs the
// Tailscale client itself: agent mode. Only the second can answer Tailscale
// SSH, which ends in the tailscaled of the machine one logs in to, and only
// the second gives what the VM sends an identity an ACL can name.
//
// The operator does for such a VM what it does for a proxy, short of running
// one: it mints a single-use key, knows the node by that key, sets its tags,
// reports it and takes it off the tailnet. The Service kept for the VM is
// still the parent, with no ports and no selector: the finalizer, the claim
// on the name and the status are the ones every published Service has.
//
// The key is handed over in a Secret next to the VM, which the VM mounts as a
// disk with a script that joins once. It is taken out again when the node is
// there. The operator may create and patch Secrets in that namespace and not
// read them; giveJoinSecret says how it keeps to its own.
//
// SSH is a tag. The guest always runs the Tailscale SSH server; who gets in
// is the policy's ssh rule, which names VM_SSH_TAG, and the ssh annotation
// puts that tag on the node or takes it off. Nothing reaches into the guest,
// and whoever is root there cannot turn it back on.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

var (
	// AnnMode says how a published VM is on the tailnet.
	AnnMode = key("mode")
)

const (
	ModeAgent = "agent"
	ModeProxy = "proxy"

	// joinSecretSuffix ends the name of the Secret a VM joins with.
	joinSecretSuffix = "-join"
)

var (
	// AnnJoinUID records, on the auth-key Secret, which Secret it was handed
	// over in.
	AnnJoinUID = key("join-secret-uid")
)

// joinScript is run as root in the guest, at every boot, from the disk the
// Secret is mounted as. It holds no secret and does nothing on a VM that has
// joined, so it is the same for every VM.
//
// It waits for tailscaled to say where it stands before it decides: at boot
// the daemon needs a few seconds to find that it is on the tailnet, and a
// script that asked once reported a joined VM as having no key, on every
// boot after the first. A key is used only once the daemon has had ten
// seconds to say it needs none; with no key it is given a minute.
const joinScript = `#!/bin/sh
set -eu
d=$(cd "$(dirname "$0")" && pwd)
i=0
while :; do
  if tailscale status >/dev/null 2>&1; then exit 0; fi
  i=$((i+1))
  if [ -s "$d/authkey" ] && [ "$i" -ge 5 ]; then break; fi
  if [ "$i" -ge 30 ]; then
    echo "not on the tailnet, and the operator has handed over no key" >&2
    exit 1
  fi
  sleep 2
done
exec tailscale up --login-server="$(cat "$d/login-server")" --hostname="$(cat "$d/hostname")" --auth-key="file:$d/authkey" --ssh
`

// VMAgentSettings parses VM_AGENT_NAMESPACES and VM_SSH_TAG. others are the
// tags parents may ask for themselves.
func VMAgentSettings(namespaces, sshTag string, others ...[]string) (ns []string, tag string, err error) {
	ns = splitTags(namespaces)
	if len(ns) == 0 && strings.TrimSpace(namespaces) != "" {
		return nil, "", fmt.Errorf("VM_AGENT_NAMESPACES is %q, which names no namespace; leave it unset for no agent VMs", namespaces)
	}
	for _, n := range ns {
		if len(validation.IsDNS1123Label(n)) > 0 {
			return nil, "", fmt.Errorf("VM_AGENT_NAMESPACES: %q is not a namespace name", n)
		}
	}
	tag = strings.TrimSpace(sshTag)
	if len(ns) == 0 {
		if tag != "" {
			return nil, "", errors.New("VM_SSH_TAG is set and VM_AGENT_NAMESPACES is not; the tag is for VMs in agent mode only")
		}
		return nil, "", nil
	}
	if err := validateTag(tag); err != nil {
		return nil, "", fmt.Errorf("VM_SSH_TAG, which VM_AGENT_NAMESPACES needs: %w; want a tag such as \"tag:ssh\"", err)
	}
	for _, list := range others {
		for _, t := range list {
			if t == tag {
				return nil, "", fmt.Errorf("VM_SSH_TAG %s is also a tag that may be asked for or is given by default; a VM with SSH off could then carry it all the same", tag)
			}
		}
	}
	return ns, tag, nil
}

// agentsIn reports whether VMs in namespace may be agents, and are by default.
func (c Config) agentsIn(namespace string) bool {
	for _, n := range c.VMAgentNamespaces {
		if n == namespace {
			return true
		}
	}
	return false
}

// vmMode is how a VM asks to be on the tailnet.
func vmMode(cfg Config, namespace string, ann map[string]string) (string, error) {
	switch v := strings.TrimSpace(ann[AnnMode]); v {
	case "":
		if cfg.agentsIn(namespace) {
			return ModeAgent, nil
		}
		return ModeProxy, nil
	case ModeProxy:
		return v, nil
	case ModeAgent:
		if !cfg.agentsIn(namespace) {
			return "", fmt.Errorf("the %s annotation asks for %q, and VMs in the namespace %s may not be agents; have the operator's owner add it to VM_AGENT_NAMESPACES", AnnMode, v, namespace)
		}
		return v, nil
	default:
		return "", fmt.Errorf("the %s annotation is %q; want %q or %q", AnnMode, v, ModeAgent, ModeProxy)
	}
}

// vmSSH reads the ssh annotation: on unless it says "false".
func vmSSH(ann map[string]string) (bool, error) {
	switch v := strings.TrimSpace(ann[AnnSSH]); v {
	case "", "true":
		return true, nil
	case "false":
		return false, nil
	default:
		// Not guessed at: somebody writing "no" must not be left with SSH on.
		return false, fmt.Errorf("the %s annotation is %q; want \"true\" or \"false\"", AnnSSH, v)
	}
}

// agentService reports whether svc is the Service of an agent VM, and with
// which tags its node should be.
//
// The VM decides, and is read. What the Service says of itself is not
// evidence: whoever may write Services in its namespace can give one the
// annotations, and an owner reference naming any VM there, with no right over
// VMs at all. Taken at its word, such a Service was minted a key with any tag
// the namespace may ask for and the SSH tag, in a Secret beside it. So it must
// be the Service this VM is published through, and be what the VM asks for.
func agentService(ctx context.Context, c client.Client, cfg Config, svc *corev1.Service) (agent bool, tags []string, err error) {
	if svc.Annotations[AnnMode] != ModeAgent {
		return false, nil, nil
	}
	if !cfg.PublishVMs {
		return false, nil, fmt.Errorf("the %s annotation is %q, and VMs are not published", AnnMode, ModeAgent)
	}
	notAVMs := fmt.Errorf("the %s annotation is %q, which is only for the Service the operator keeps for a VirtualMachine", AnnMode, ModeAgent)
	owner := metav1.GetControllerOf(svc)
	if owner == nil || schema.FromAPIVersionAndKind(owner.APIVersion, owner.Kind) != vmGVK {
		return false, nil, notAVMs
	}
	vm := newVM()
	switch err := c.Get(ctx, client.ObjectKey{Namespace: svc.Namespace, Name: owner.Name}, vm); {
	case apierrors.IsNotFound(err):
		return false, nil, notAVMs
	case err != nil:
		return false, nil, &vmUnread{err}
	}
	if vm.GetUID() != owner.UID || vm.GetAnnotations()[AnnExpose] != "true" || !vm.GetDeletionTimestamp().IsZero() {
		return false, nil, notAVMs
	}
	want, err := vmService(cfg, vm)
	if err != nil {
		return false, nil, err
	}
	if svc.Name != want.Name {
		return false, nil, notAVMs
	}
	// The mode among them: the VM may ask for a proxy, or no longer be one
	// that may be an agent.
	for _, k := range vmAnnotations {
		if svc.Annotations[k] != want.Annotations[k] {
			return false, nil, fmt.Errorf("the %s annotation on the Service is not what its VirtualMachine asks for; change it on the VirtualMachine", k)
		}
	}
	tags, err = agentTags(cfg, svc.Namespace, want.Annotations)
	return err == nil, tags, err
}

// vmUnread is a VM that could not be read: nothing is wrong with the request.
type vmUnread struct{ err error }

func (e *vmUnread) Error() string {
	return fmt.Sprintf("reading the Service's VirtualMachine: %v", e.err)
}
func (e *vmUnread) Unwrap() error { return e.err }

// agentTags is the tags an agent VM's node should have: those asked for, and
// the SSH tag unless SSH is off.
//
// It may ask only for its namespace's own (NAMESPACE_TAGS). A proxy may also
// have NODE_TAGS and ALLOWED_TAGS, and a proxy's key never leaves the
// operator's namespace; here the guest itself becomes the device, and a guest
// that is tag:svc is a service to every rule that trusts services.
func agentTags(cfg Config, namespace string, ann map[string]string) ([]string, error) {
	tags := splitTags(ann[AnnTags])
	if len(tags) == 0 {
		return nil, fmt.Errorf("it asks for no tag and VM_TAGS gives none; a VM that is on the tailnet itself is never given NODE_TAGS")
	}
	ok := map[string]bool{}
	for _, t := range cfg.NamespaceTags[namespace] {
		ok[t] = true
	}
	var rejected []string
	for _, t := range tags {
		if !ok[t] {
			rejected = append(rejected, fmt.Sprintf("%q", t))
		}
	}
	if len(rejected) > 0 {
		return nil, fmt.Errorf("a VM that is on the tailnet itself may have only the tags NAMESPACE_TAGS gives its namespace, and %s is not among them (%s)",
			strings.Join(rejected, ", "), strings.Join(cfg.NamespaceTags[namespace], ", "))
	}
	ssh, err := vmSSH(ann)
	if err != nil || !ssh {
		return tags, err
	}
	return append(append([]string(nil), tags...), cfg.VMSSHTag), nil
}

// otherMode says why the device of spec cannot be what its parent now asks
// for: it is still the other kind. A proxy and an agent of one name would
// each hold the other's key.
func otherMode(ctx context.Context, c client.Client, cfg Config, spec proxySpec, agent bool) error {
	var secret corev1.Secret
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: spec.authKeySecretName()}, &secret)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	if err == nil && (secret.Annotations[AnnMode] == ModeAgent) != agent {
		return fmt.Errorf("the device %s is still in the other mode; take it off the tailnet first", spec.hostname)
	}
	if !agent {
		return nil
	}
	err = c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: spec.name}, &appsv1.Deployment{})
	if err == nil {
		return fmt.Errorf("the device %s still has a proxy; take it off the tailnet first", spec.hostname)
	}
	return client.IgnoreNotFound(err)
}

// ensureAgent is ensureIngressProxy for a VM that is its own device.
func ensureAgent(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, tags []string, rec record.EventRecorder, svc *corev1.Service) (enrolment, error) {
	enrolled, err := ensureAuthKey(ctx, c, hs, cfg, spec, tags, svc)
	if err != nil {
		return enrolled, err
	}
	// Not known whether it joined: what the VM has been handed stays.
	if enrolled.nodeKnown {
		if err := giveJoinSecret(ctx, c, joinSecret(cfg, spec, svc, enrolled), enrolled.secret); err != nil {
			return enrolled, err
		}
	}
	if err := syncTags(ctx, c, hs, cfg, spec, enrolled.secret, tags, rec, svc); err != nil {
		return enrolled, err
	}
	if enrolled.node != nil {
		enrolled.tagsWaiting = unappliedTags(enrolled.secret, tags)
	}
	return enrolled, nil
}

// giveJoinSecret makes join what the Secret next to the VM says, if that Secret is
// the operator's. It may create and patch Secrets there and not read them, so
// whose it is has to be known some other way: creating one fails on any that
// is already there, and the UID of the one created is written on record, the
// auth-key Secret. A patch that names a UID is refused for any other object,
// also one of the same name made since.
//
// A server-side apply looked like the same thing and is not. It conflicts over
// fields, so a Secret with other keys would have been written into, and adopted
// by an owner reference that deletes it with the VM.
func giveJoinSecret(ctx context.Context, c client.Client, join, record *corev1.Secret) error {
	where := join.Namespace + "/" + join.Name
	if uid := record.Annotations[AnnJoinUID]; uid != "" {
		patch, err := json.Marshal(map[string]any{
			"metadata": map[string]any{"uid": uid},
			"data":     join.Data,
		})
		if err != nil {
			return err
		}
		target := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: join.Namespace, Name: join.Name}}
		err = c.Patch(ctx, target, client.RawPatch(types.MergePatchType, patch))
		switch {
		case err == nil:
			return nil
		case apierrors.IsInvalid(err) || apierrors.IsConflict(err):
			return fmt.Errorf("the Secret %s is not the one the operator made; it was left as it is: %w", where, err)
		case !apierrors.IsNotFound(err):
			return fmt.Errorf("handing the VM what it joins with: %w", err)
		}
		// Somebody removed it; it is made again.
	}
	made := join.DeepCopy()
	if err := c.Create(ctx, made); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("a Secret %s is already there and the operator has no record of making it; it was left as it is. If nobody needs it, delete it: %w", where, err)
		}
		return fmt.Errorf("handing the VM what it joins with: %w", err)
	}
	annotate(record, AnnJoinUID, string(made.UID))
	if err := c.Update(ctx, record); err != nil {
		return fmt.Errorf("recording the Secret %s the VM joins with: %w", where, err)
	}
	return nil
}

// joinSecret is what a VM joins with. It goes with the Service, and the key in
// it goes as soon as the node is there: it is spent, and nothing in the guest
// needs it again.
func joinSecret(cfg Config, spec proxySpec, svc *corev1.Service, enrolled enrolment) *corev1.Secret {
	key := ""
	if enrolled.node == nil {
		key = keyMinted(enrolled.secret)
	}
	controller := true
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: svc.Name + joinSecretSuffix, Namespace: svc.Namespace,
			Labels: map[string]string{LabelVM: svc.Labels[LabelVM]},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1", Kind: "Service", Name: svc.Name, UID: svc.UID, Controller: &controller,
			}},
		},
		Data: map[string][]byte{
			"authkey":      []byte(key),
			"hostname":     []byte(spec.hostname),
			"login-server": []byte(cfg.LoginServer),
			"join.sh":      []byte(joinScript),
		},
	}
}

// keyMinted is the key in an auth-key Secret as this reconcile has it. What
// was just written is in StringData, which the answer to a write does not
// clear, while Data may still be what it replaced.
func keyMinted(secret *corev1.Secret) string {
	if secret == nil {
		return ""
	}
	if v := secret.StringData[authKeyData]; v != "" {
		return v
	}
	return string(secret.Data[authKeyData])
}
