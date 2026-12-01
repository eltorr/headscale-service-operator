// Shared machinery for proxy child objects.
//
// Proxies live in the operator's namespace while the objects that want them
// live in application namespaces. Kubernetes forbids owner references across
// namespaces: the garbage collector cannot resolve the owner, emits
// OwnerRefInvalidNamespace, and deletes the dependent -- a proxy would be
// created and then vanish. So parentage is recorded in labels and cleanup is
// explicit, driven by the parent's finalizer. Tailscale's operator does the
// same, for the same reason. Owner references remain in use only *within* a
// single namespace, where they are valid.
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// authKeyTTL is how long a freshly minted pre-auth key can still register a
// node. A day covers an image pull or a node that is slow to schedule.
const authKeyTTL = 24 * time.Hour

var (
	// Parent labels record which object a proxy-namespace child belongs to,
	// standing in for the cross-namespace owner reference Kubernetes forbids.
	LabelParentName      = key("parent-name")
	LabelParentNamespace = key("parent-namespace")
	LabelParentKind      = key("parent-kind")
)

// proxySpec identifies one proxy: the name stem its objects share in the
// proxy namespace, the hostname it registers on the mesh, and the parent
// object whose lifecycle it follows.
type proxySpec struct {
	name     string
	hostname string
	// hostnames are the full names the parent publishes through this proxy
	// (gitlab.example.com for the mesh hostname "gitlab"). Empty for egress.
	hostnames       []string
	parentKind      string
	parentName      string
	parentNamespace string
	// forwards is what the proxy serves on the tailnet, for a proxy that
	// serves by tailscale's serve configuration. Nil means the one forward
	// every Ingress and HTTPRoute proxy has: 443 to TARGET_SERVICE.
	forwards []tcpForward
	// askedPorts is what the parent asks to have served, in its own words
	// (askedPorts); "" for a proxy whose parent does not choose its ports.
	askedPorts string
	// agent is set for a VM that is its own device (vm_agent.go); it has no
	// proxy.
	agent bool
}

// tcpForward is one TCP port a proxy listens on on the tailnet, and the
// in-cluster "host:port" it passes each connection to, untouched.
type tcpForward struct {
	listen int32
	target string
}

// recordedKey is the key id on a proxy's auth-key Secret as this reconcile
// has it, "" when there is none.
func (e enrolment) recordedKey() string {
	if e.secret == nil {
		return ""
	}
	return e.secret.Labels[LabelKeyID]
}

// enrolment is what ensureAuthKey learned about a proxy on the way.
type enrolment struct {
	// restart is what the pod template's restart annotation must be: empty
	// for a proxy still on the key it enrolled with.
	restart string
	// node is the proxy's node on the tailnet, nil when none has joined, and
	// nodeKnown whether headscale answered that; see keyCheck.
	node      *headscale.Node
	nodeKnown bool
	// secret is the proxy's auth-key Secret as this reconcile last wrote or
	// read it. Whatever needs it next is handed this object, never a fresh
	// read: reads come from a cache that trails the operator's own writes,
	// so a read just after a write returns the Secret from before it. The
	// status report then missed a key id recorded a moment earlier, and the
	// tag sync updated the stale copy and was refused with a Conflict.
	secret *corev1.Secret
	// rollWaiting is set when the proxy's pod template is out of date and
	// it is waiting its turn to be rolled; it is looked at again soon.
	rollWaiting bool
	// tagsWaiting is the tags the parent asks for while its node, which has
	// joined, still carries others because the change is being held back.
	tagsWaiting []string
	// serving is the ports the proxy's serve configuration has, as this
	// reconcile left it. It trails the spec's forwards while a change to it
	// is held back.
	serving []int32
	// opening is which of those the proxy's pod may not have read yet, and
	// closing is which it may still listen on though they are gone.
	opening, closing []int32
}

// lookAgainSoon reports whether the proxy is on its way to something that no
// event will announce: its turn to be rolled, its node joining, its pod
// reading a change of ports, or its tags being set once the brake allows. Waiting for the resync instead left a
// device that had joined in seconds reported as Pending for ten minutes, and
// a retag that had only to wait out the brake waiting that long again.
//
// A tag change held by DRY_RUN lasts until a person ends it.
func (e enrolment) lookAgainSoon(cfg Config) bool {
	joining := e.nodeKnown && e.node == nil && e.recordedKey() != ""
	settling := len(e.opening)+len(e.closing) > 0
	return e.rollWaiting || joining || settling || (len(e.tagsWaiting) > 0 && !cfg.DryRun)
}

// parentLabels is the selector for every child belonging to one parent.
func parentLabels(kind, namespace, name string) map[string]string {
	return map[string]string{
		LabelParentKind:      kind,
		LabelParentNamespace: namespace,
		LabelParentName:      name,
	}
}

// labels is the full label set stamped on this proxy's children.
func (s proxySpec) labels() map[string]string {
	return childLabels(s.parent(), s.hostname)
}

// podLabels adds the app selector label the Deployment matches pods on.
// Parent labels stay on Deployment metadata (not the pod template) so handing
// ownership from an Ingress to an HTTPRoute updates labels in place without
// rolling the proxy pod. It also means a pod or ReplicaSet says nothing
// about whose a proxy is; that is read from the Deployment and its siblings.
func (s proxySpec) podLabels() map[string]string {
	return map[string]string{
		"app":        s.name,
		LabelHost:    s.hostname,
		LabelManaged: managedBy,
	}
}

// stateSecretName is where a proxy's tailscale node identity lives.
func (s proxySpec) stateSecretName() string { return s.name + "-state" }

// buildStateSecret is the pre-created, initially empty Secret that
// containerboot's kube state store writes into. Pre-creating it lets the
// per-proxy Role skip the create verb entirely: resourceNames cannot
// restrict create (the name does not exist yet at admission time), so a
// proxy allowed to create secrets could create any secret in the namespace.
func buildStateSecret(cfg Config, spec proxySpec) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.stateSecretName(),
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
	}
}

// buildProxyServiceAccount gives each proxy pod its own identity, so its
// Role can be scoped to exactly its own state secret and nothing else. Node
// state is a credential; one proxy must not be able to read another's.
func buildProxyServiceAccount(cfg Config, spec proxySpec) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
	}
}

// buildProxyRole grants read/write on this proxy's state secret only.
func buildProxyRole(cfg Config, spec proxySpec) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: []string{spec.stateSecretName()},
			Verbs:         []string{"get", "update", "patch"},
		}},
	}
}

func buildProxyRoleBinding(cfg Config, spec proxySpec) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     spec.name,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      "ServiceAccount",
			Name:      spec.name,
			Namespace: cfg.Namespace,
		}},
	}
}

// ensureProxyIdentity creates the ServiceAccount, Role, RoleBinding and empty
// state Secret a proxy needs before its Deployment can start, and keeps their
// parent labels current when a proxy hands off between Ingress and HTTPRoute.
func ensureProxyIdentity(ctx context.Context, c client.Client, cfg Config, spec proxySpec) error {
	for _, obj := range []client.Object{
		buildProxyServiceAccount(cfg, spec),
		buildProxyRole(cfg, spec),
		buildProxyRoleBinding(cfg, spec),
		// Create-only for data: containerboot's state lives inside; relabeling
		// metadata preserves the node identity while updating parentage.
		buildStateSecret(cfg, spec),
	} {
		if err := createOrRelabel(ctx, c, obj, spec.labels()); err != nil {
			return err
		}
	}
	return nil
}

func createOrRelabel(ctx context.Context, c client.Client, obj client.Object, wantLabels map[string]string) error {
	err := c.Create(ctx, obj)
	if err == nil {
		return nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return err
	}
	existing := obj.DeepCopyObject().(client.Object)
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), existing); err != nil {
		return err
	}
	// What is left of another domain's proxy keeps its labels, and with a
	// state Secret its node: relabelling it would hand that node to this
	// parent.
	if err := refuseForeign(existing); err != nil {
		return err
	}
	return relabelObject(ctx, c, existing, wantLabels)
}

func relabelObject(ctx context.Context, c client.Client, obj client.Object, wantLabels map[string]string) error {
	if !setLabels(obj, wantLabels) {
		return nil
	}
	return c.Update(ctx, obj)
}

// setLabels merges wantLabels into obj and reports whether anything changed.
func setLabels(obj client.Object, wantLabels map[string]string) bool {
	cur := obj.GetLabels()
	changed := false
	if cur == nil {
		cur = map[string]string{}
	}
	for k, v := range wantLabels {
		if cur[k] != v {
			cur[k] = v
			changed = true
		}
	}
	if changed {
		obj.SetLabels(cur)
	}
	return changed
}

// ensureAuthKey makes sure a proxy has the credential it joins with, minting
// one when there is none. It is the step that makes spec's parent the owner
// of the proxy, so callers settle that it may be, first.
//
// An existing Secret's key is not rotated: replacing it would not
// re-register an already-joined node, so churn would achieve nothing but
// invalidate the record of how the node joined. The one exception is a key
// shown to be dead (see renewDeadAuthKey). Its labels are brought up to
// date, which is what moves a proxy between an Ingress and an HTTPRoute.
//
// What comes back says what the pod template's restart annotation must be,
// and what was learned about the proxy's node while checking its key.
//
// parent is the object the proxy is for, read only for what its status
// annotation last said about the proxy's node; nil when there is none.
func ensureAuthKey(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, tags []string, parent runtime.Object) (enrolment, error) {
	l := log.FromContext(ctx).WithValues("host", spec.hostname)

	var existing corev1.Secret
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: spec.authKeySecretName()}, &existing)
	if err == nil {
		changed := setLabels(&existing, spec.labels())
		if recordHostnames(&existing, spec.hostnames) {
			changed = true
		}
		if changed {
			if err := c.Update(ctx, &existing); err != nil {
				return enrolment{}, err
			}
		}
		if existing.Labels[LabelKeyID] == "" {
			// Enrolled before key ids were recorded. Find the id if it can be
			// found safely; what follows then treats the proxy as any other.
			if _, err := backfillKeyID(ctx, c, hs, cfg, spec, &existing); err != nil {
				l.Error(err, "could not look for the node of a proxy with no recorded key id; will look again on the next reconcile")
			}
		}
		restart := existing.Annotations[AnnRestartForKey]
		check, err := renewDeadAuthKey(ctx, c, hs, cfg, spec, &existing, tags, reportedNodeID(parent, spec.hostname))
		if err != nil {
			// Not being able to ask headscale is no reason to stop keeping
			// the rest of the proxy up to date; the next reconcile asks again.
			l.Error(err, "could not check whether the proxy's pre-auth key is still usable; will look again on the next reconcile")
		}
		if check.renewed {
			restart = existing.Annotations[AnnRestartForKey]
		}
		return enrolment{restart: restart, node: check.node, nodeKnown: check.nodeKnown, secret: &existing}, nil
	}
	if !apierrors.IsNotFound(err) {
		return enrolment{}, err
	}

	// Nor for a proxy that could not be finished: what another domain's
	// operator left under these names is not this one's to write over.
	if err := noForeignLeftovers(ctx, c, cfg, spec); err != nil {
		return enrolment{}, err
	}
	// Nothing is minted for a Secret the API server would refuse: each retry
	// would leave another live key behind with nowhere to keep it.
	if err := storable(buildAuthKeySecret(cfg, spec, "")); err != nil {
		return enrolment{}, err
	}
	key, err := mintKey(ctx, hs, cfg, tags)
	if err != nil {
		return enrolment{}, err
	}
	secret := buildAuthKeySecret(cfg, spec, key.Key)
	recordHostnames(secret, spec.hostnames)
	// The id is what teardown later uses to find this proxy's node.
	recorded := recordKeyID(secret, key.ID)
	// The node will join with the key's tags, so they are what it has.
	recordTags(secret, tags, tags)
	if err := c.Create(ctx, secret); err != nil {
		// Whatever stopped the Secret being stored (a quota, an admission
		// webhook, a missing Role, a name that slipped past the check
		// above), the key in it is one nobody will use. Withdraw it: every
		// retry mints another, and each would stay valid for a day.
		if xerr := expireMinted(ctx, hs, key); xerr != nil {
			l.Error(xerr, "expiring a pre-auth key that could not be stored; it lapses by itself", "keyID", key.ID)
		}
		if apierrors.IsAlreadyExists(err) {
			// Something created the Secret between the read and the write: a
			// second reconcile working from a cache that had not caught up,
			// or another parent arriving at the same proxy name. Carrying on
			// would put this parent's labels on a proxy that may be someone
			// else's. Start over, so the retry sees whose the proxy is.
			return enrolment{}, fmt.Errorf("authkey secret %s appeared while a key was being minted for it; retrying", secret.Name)
		}
		return enrolment{}, fmt.Errorf("create authkey secret: %w", err)
	}
	l.Info("minted pre-auth key", "tags", tags, "keyID", key.ID, "keyIDRecorded", recorded)
	// A key minted this moment has registered nothing yet.
	return enrolment{nodeKnown: true, secret: secret}, nil
}

// upsertDeployment creates dep, or overwrites an existing one's labels and
// spec. Create-only would silently pin proxies to the template they were
// first rolled out with, so operator upgrades would never reach them.
//
// When an upgrade reaches them is another matter. Replacing the pod
// template restarts the proxy, so a template that differs is written only
// when PROXY_ROLL lets this proxy go now (roll.go); until then the proxy
// keeps the template it has while everything else about its Deployment is
// kept current. waiting says the proxy is in line and should be looked at
// again soon. A restart for a replacement key is the exception: it is one
// proxy that is already off the tailnet, and it is restarted, onto the
// template it has, whatever PROXY_ROLL says.
//
// serve is the proxy's serve configuration, nil for a proxy that has none
// (egress). It changes a running proxy as surely as its template does, and
// without a restart: containerboot reloads the file when the kubelet
// refreshes it, and the proxy forwards somewhere else from then on. A
// TARGET_SERVICE edited, or set differently from what the running proxies
// were made with, would repoint every one of them within a minute. So an
// existing proxy's serve configuration is rewritten only when its template
// could be: in its turn, by the same PROXY_ROLL decision, in the same
// reconcile; and never while DRY_RUN is on, which says what it would have
// written instead. One that is missing beside an existing Deployment is
// such a change too, recreated only on the same terms. A new proxy simply
// gets it, once its Deployment has been created.
//
// Outside its turn the template is kept exactly as the cluster has it, not
// merged with what was built: whatever the operator does not set (the
// annotation `kubectl rollout restart` stamps, an env var a person added)
// stays, and so does what an older operator set that this one does not.
// That includes the pod template's labels. Older operators stamped the
// parent labels onto the template as well as onto the Deployment, and those
// went stale when the proxy passed from an Ingress to an HTTPRoute: the
// Deployment says HTTPRoute, its template still says Ingress. Nothing reads
// parentage from a template, so the stale labels do no harm, and correcting
// them alone would restart every such proxy for the sake of tidiness. They
// are replaced with the labels a new proxy would get in the update that
// replaces the template for another reason, when the pod is being restarted
// anyway. The new labels name no parent at all, so a later change of parent
// never touches the template.
//
// written is the Deployment as it now stands, whose template is the one the
// proxy runs: what was built, or what it had when that is held back.
//
// A change to which ports its parent asks for, recorded on the serve
// configuration, takes no turn under PROXY_ROLL=one. Turns are for what an
// upgrade or an operator setting changes for every proxy at once; this is
// one proxy, changed by whoever owns it. It is not recorded as a roll, so it
// holds up no other, and the pod template waits for its turn as ever. Found
// on a live cluster: a VM's owner who closed a port and opened it again
// waited out the ten minutes the first change had used up.
//
// keyID is the key id the proxy's auth-key Secret records, as this
// reconcile has it; "" for none, and such a proxy is not rolled one at a
// time (mayRoll).
//
// serve is left as the proxy's serve configuration now is, which is as it
// was where the change is held back.
func upsertDeployment(ctx context.Context, c client.Client, hs headscale.API, cfg Config, dep *appsv1.Deployment, serve *corev1.ConfigMap, keyID string, rec record.EventRecorder, parent runtime.Object) (written *appsv1.Deployment, waiting bool, err error) {
	l := log.FromContext(ctx).WithValues("proxy", dep.Name)

	// The serve configuration as it stands; nil, and missing set, when
	// there is none.
	var have *corev1.ConfigMap
	missing := false
	if serve != nil {
		have = &corev1.ConfigMap{}
		err := c.Get(ctx, client.ObjectKeyFromObject(serve), have)
		switch {
		case apierrors.IsNotFound(err):
			have, missing = nil, true
		case err != nil:
			return nil, false, err
		}
	}

	err = c.Create(ctx, dep)
	if err == nil {
		// A new proxy: no pod is running on what was there before, so its
		// serve config is written as built, created or over what was left.
		// Only now, once the Deployment exists: a serve config written for
		// a Deployment that then could not be created, or turned out to
		// exist already, would be one a running proxy reads.
		switch {
		case missing:
			if err := c.Create(ctx, serve); err != nil {
				return nil, false, err
			}
		case have != nil:
			if err := writeServe(ctx, c, have, serve, true, time.Time{}); err != nil {
				return nil, false, err
			}
		}
		return dep, false, nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return nil, false, err
	}
	var existing appsv1.Deployment
	if err := c.Get(ctx, client.ObjectKeyFromObject(dep), &existing); err != nil {
		return nil, false, err
	}
	if err := refuseForeign(&existing); err != nil {
		return nil, false, err
	}
	prev := existing.Spec.Template
	existing.Labels = dep.Labels
	existing.Spec = dep.Spec
	// The template the proxy runs is kept exactly as it is unless this
	// reconcile is the one allowed to replace it. Kept whole, not merged:
	// the comparison below ignores whatever the built template leaves unset,
	// such as the annotation `kubectl rollout restart` stamps or an env var a
	// person added, and writing the built template over a live one judged
	// unchanged dropped those and restarted the pod under PROXY_ROLL=none
	// and DRY_RUN alike.
	existing.Spec.Template = *prev.DeepCopy()

	// A serve config that has gone from beside a running proxy is a change
	// to it like any other. The pod forwards where the file the kubelet
	// last mounted says, and a new one written from what this operator
	// builds now repoints it.
	reserve := missing || (have != nil && !sameServe(have.Data, serve.Data))
	// Said once for each proxy and each change, not on every reconcile: a
	// dry run is left on for days, and the line would otherwise come round
	// with every resync for every proxy.
	var from map[string]string
	if have != nil {
		from = have.Data
	}
	firstSaid := reserve && cfg.DryRun && cfg.Roll.once(fmt.Sprintf("dry-run-serve/%s/%t/%v/%v", dep.Name, missing, from, serve.Data))
	switch {
	case !firstSaid:
	case missing:
		wouldDo(ctx, "recreate the serve config of a running proxy, which repoints it within a minute without a restart",
			"proxy", dep.Name, "configMap", serve.Name, "to", describeServe(serve.Data),
			"why", "the proxy's serve ConfigMap is missing; its pod forwards where the copy it last mounted says, which may not be what this operator builds")
	default:
		wouldDo(ctx, "rewrite the serve config of a running proxy, which repoints it within a minute without a restart",
			"proxy", dep.Name, "from", describeServe(have.Data), "to", describeServe(serve.Data),
			"why", "what this operator builds (TARGET_SERVICE, TARGET_PORT, or a published Service's ports) differs from what the proxy serves")
	}
	reserve = reserve && !cfg.DryRun

	rolling := false
	retemplate := templateChanged(&prev, &dep.Spec.Template)
	owners := reserve && have != nil && cfg.Roll.Mode() == RollOne && askedOtherPorts(have, serve)
	if owners {
		// It may have asked for a turn before its parent asked again. With a
		// template still to come it asks again below.
		cfg.Roll.forget(dep.Name)
	}
	if retemplate || (reserve && !owners) {
		ok, wait, err := mayRoll(ctx, c, hs, cfg, dep.Name, keyID, rec, parent)
		if err != nil {
			// Whether it may go could not be found out, so it does not; the
			// rest of the Deployment is still kept current below.
			l.Error(err, "could not decide whether the proxy's pod template and serve config may be replaced now; leaving them as they are and looking again")
			ok = false
		}
		waiting = wait
		if !ok {
			retemplate, reserve = false, owners
		} else if cfg.Roll.Mode() == RollOne {
			rolling = true
			if existing.Annotations == nil {
				existing.Annotations = map[string]string{}
			}
			existing.Annotations[AnnRolledAt] = cfg.now().UTC().Format(time.RFC3339)
		}
	}
	if retemplate {
		// Its turn: the pod restarts onto what was built, labels included.
		existing.Spec.Template = dep.Spec.Template
	} else if want := dep.Spec.Template.Annotations[AnnRestartForKey]; want != "" {
		// A replacement key restarts the pod on the template it has.
		restartFor(&existing, want)
	}
	if !retemplate && !cfg.DryRun {
		moved := followTarget(&existing, dep)
		if moved && !templateChanged(&existing.Spec.Template, &dep.Spec.Template) && cfg.Roll.Mode() == RollOne {
			// That was all of it: nothing is left to take a turn for.
			cfg.Roll.forget(dep.Name)
		}
	}
	if err := c.Update(ctx, &existing); err != nil {
		if rolling {
			// Not rolled after all; it must not keep the next from a turn.
			cfg.Roll.giveUp(dep.Name)
		}
		return nil, waiting, err
	}
	if rolling {
		cfg.Roll.rolled(dep.Name, existing.Annotations[AnnRolledAt])
		l.Info("replaced the proxy's pod template and serve config with what this operator builds; its pod restarts onto a changed template. The next proxy follows once this one is healthy and ten minutes have passed (PROXY_ROLL=one)")
	}
	// After the Deployment, so that a roll is on record before the proxy
	// starts forwarding anywhere new. Labels are kept current either way;
	// they are what moves a proxy between parents.
	switch {
	case missing && reserve:
		if err := c.Create(ctx, serve); err != nil {
			return nil, waiting, err
		}
	case have != nil:
		if err := writeServe(ctx, c, have, serve, reserve, cfg.now()); err != nil {
			return nil, waiting, err
		}
		if owners {
			l.Info("the parent asks for other ports: rewrote the proxy's serve config, which its pod reads within about a minute, without a restart", "serves", describeServe(serve.Data))
		}
		serve.Data, serve.Annotations = have.Data, have.Annotations
	case missing:
		serve.Data = nil
	}
	return &existing, waiting, nil
}

// askedOtherPorts reports whether what the parent asks to have served is
// something else than when the proxy's serve configuration was written. A
// configuration that does not record it, or is not for a parent that chooses
// ports, was not changed by its parent as far as anyone can tell.
func askedOtherPorts(have, want *corev1.ConfigMap) bool {
	was, is := have.Annotations[AnnAskedPorts], want.Annotations[AnnAskedPorts]
	return was != "" && is != "" && was != is
}

// portSettle is how long after its serve configuration was written a running
// proxy may go on as it was. Nothing says when it has followed: the kubelet
// refreshes the mounted file on its own round, every minute and up to half a
// minute late, and containerboot then reloads it. 64 to 71 seconds were seen.
const portSettle = 2 * time.Minute

// portChanges is when each port was last added to or taken off a running
// proxy's serve configuration, for the changes it may not have followed yet.
func portChanges(serve *corev1.ConfigMap, now time.Time) map[int32]time.Time {
	var all map[int32]time.Time
	if json.Unmarshal([]byte(serve.Annotations[AnnPortChanges]), &all) != nil {
		return nil
	}
	for p, at := range all {
		// A time still to come is no record of anything (a clock that was
		// far out, a hand edit), and must not keep a port unsettled for good.
		if now.Sub(at) >= portSettle || at.After(now.Add(time.Minute)) {
			delete(all, p)
		}
	}
	return all
}

// recordPortChanges notes which ports differ between was and is. One time
// for each port, and not one for the whole, so that a second change inside
// the two minutes does not settle or unsettle what it does not concern.
func recordPortChanges(serve *corev1.ConfigMap, was, is []int32, now time.Time) {
	changes := portChanges(serve, now)
	if changes == nil {
		changes = map[int32]time.Time{}
	}
	for _, p := range without(is, was) {
		changes[p] = now.UTC().Truncate(time.Second)
	}
	for _, p := range without(was, is) {
		changes[p] = now.UTC().Truncate(time.Second)
	}
	if len(changes) == 0 {
		delete(serve.Annotations, AnnPortChanges)
		return
	}
	b, _ := json.Marshal(changes) // a map of numbers to times cannot fail
	annotate(serve, AnnPortChanges, string(b))
}

// settlingPorts is which ports of a serve configuration the proxy may not
// listen on yet, and which it may still listen on though they are gone.
func settlingPorts(serve *corev1.ConfigMap, now time.Time) (opening, closing []int32) {
	serving := map[int32]bool{}
	for _, p := range servedPorts(serve.Data) {
		serving[p] = true
	}
	for p := range portChanges(serve, now) {
		if serving[p] {
			opening = append(opening, p)
		} else {
			closing = append(closing, p)
		}
	}
	for _, l := range [][]int32{opening, closing} {
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	}
	return opening, closing
}

// without is a's members that are not in b, in a's order.
func without(a, b []int32) []int32 {
	in := map[int32]bool{}
	for _, p := range b {
		in[p] = true
	}
	var out []int32
	for _, p := range a {
		if !in[p] {
			out = append(out, p)
		}
	}
	return out
}

// servedPorts is the ports a serve configuration listens on, in order.
func servedPorts(data map[string]string) []int32 {
	var cfg struct {
		TCP map[int32]json.RawMessage
	}
	if json.Unmarshal([]byte(data["serve.json"]), &cfg) != nil {
		return nil
	}
	var out []int32
	for p := range cfg.TCP {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// writeServe brings an existing serve ConfigMap's labels up to date, and
// its data too when withData says so, writing only when that changes
// anything. now is when a running proxy's was written, for recordPortChanges;
// zero for a proxy that has no pod yet to read what was there before.
func writeServe(ctx context.Context, c client.Client, have, want *corev1.ConfigMap, withData bool, now time.Time) error {
	if err := refuseForeign(have); err != nil {
		return err
	}
	changed := setLabels(have, want.Labels)
	if withData && !sameServe(have.Data, want.Data) {
		if now.IsZero() {
			delete(have.Annotations, AnnPortChanges)
		} else {
			recordPortChanges(have, servedPorts(have.Data), servedPorts(want.Data), now)
		}
		have.Data = want.Data
		changed = true
	}
	// What was asked is recorded with the ports it led to and never ahead of
	// them, so that a change held back is still seen as one later.
	if asked := want.Annotations[AnnAskedPorts]; asked != "" && sameServe(have.Data, want.Data) && annotate(have, AnnAskedPorts, asked) {
		changed = true
	}
	if !changed {
		return nil
	}
	return c.Update(ctx, have)
}

// sameServe reports whether two serve ConfigMaps' data say the same thing.
// A value that reads as JSON is compared as JSON, so that the same forwards
// written with other spacing or key order are not a change.
func sameServe(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok {
			return false
		}
		if av == bv {
			continue
		}
		var aj, bj any
		if json.Unmarshal([]byte(av), &aj) != nil || json.Unmarshal([]byte(bv), &bj) != nil || !reflect.DeepEqual(aj, bj) {
			return false
		}
	}
	return true
}

// describeServe is a serve configuration in a few words, for a log line:
// each port and where it forwards. A serve configuration holds no
// credential, only addresses.
func describeServe(data map[string]string) string {
	var cfg struct {
		TCP map[string]struct{ TCPForward string }
	}
	if err := json.Unmarshal([]byte(data["serve.json"]), &cfg); err != nil || len(cfg.TCP) == 0 {
		return fmt.Sprintf("a serve config that does not read as TCP forwards (%d bytes)", len(data["serve.json"]))
	}
	ports := make([]string, 0, len(cfg.TCP))
	for p := range cfg.TCP {
		ports = append(ports, p)
	}
	sort.Strings(ports)
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, p+" -> "+cfg.TCP[p].TCPForward)
	}
	return strings.Join(out, ", ")
}

// templateChanged reports whether want differs from have in anything but
// its labels and the restart-for-key annotation: whether writing it would
// restart the pod for the sake of the template itself, which is what
// PROXY_ROLL governs.
func templateChanged(have, want *corev1.PodTemplateSpec) bool {
	strip := func(t *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
		out := t.DeepCopy()
		delete(out.Annotations, AnnRestartForKey)
		return out
	}
	return podWillRestart(strip(have), strip(want))
}

// podWillRestart reports whether writing want over have changes the pod
// template apart from its labels, which makes the Deployment replace its pod.
//
// have comes from the API server and carries the defaults it fills in; want
// is as built here and carries none. The comparison therefore asks only
// whether everything want sets is also what have has, and ignores what want
// leaves unset. That makes it blind to anything have carries beyond want: a
// field this operator stops setting, kubectl's restartedAt annotation, an
// env var added by hand. Writing want over such a template does restart the
// pod, though this says it would not. So a "no" here is only ever taken as
// leave to keep have exactly as it is (upsertDeployment), never to write
// want; and a field this operator stops setting reaches a running proxy
// only with the next change it does see.
func podWillRestart(have, want *corev1.PodTemplateSpec) bool {
	return !equality.Semantic.DeepDerivative(want.Spec, have.Spec) ||
		!equality.Semantic.DeepDerivative(want.Annotations, have.Annotations)
}

// proxyHostsOf is every mesh host a parent has children for, read off the
// children themselves. This, not the parent's current hostnames, is what a
// parent has published: a host it named last week and has since dropped
// still has a proxy and a node, and only its labels say so.
//
// Every kind is looked at, not just one, so a proxy that an interrupted
// cleanup or takeover left half-present is still found.
func proxyHostsOf(ctx context.Context, c client.Client, cfg Config, parent parentRef) ([]string, error) {
	sel := client.MatchingLabels(parentLabels(parent.kind, parent.namespace, parent.name))
	seen := map[string]bool{}
	var out []string
	for _, list := range []client.ObjectList{
		&appsv1.DeploymentList{},
		&corev1.ConfigMapList{},
		&corev1.SecretList{},
		&corev1.ServiceAccountList{},
		&rbacv1.RoleList{},
		&rbacv1.RoleBindingList{},
		&corev1.ServiceList{},
	} {
		if err := c.List(ctx, list, client.InNamespace(cfg.Namespace), sel); err != nil {
			return nil, err
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			host := item.(client.Object).GetLabels()[LabelHost]
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out, nil
}

// childrenOf names every object in the proxy namespace that carries parent's
// labels, as "Kind/name". It is what cleanupChildren would delete, for a dry
// run to report instead.
func childrenOf(ctx context.Context, c client.Client, cfg Config, parent parentRef) ([]string, error) {
	sel := client.MatchingLabels(parentLabels(parent.kind, parent.namespace, parent.name))
	var out []string
	for _, k := range proxyKinds {
		list := k.list()
		if err := c.List(ctx, list, client.InNamespace(cfg.Namespace), sel); err != nil {
			return nil, err
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			out = append(out, k.kind+"/"+item.(client.Object).GetName())
		}
	}
	return out, nil
}

// cleanupChildren deletes every proxy-namespace object labelled as belonging
// to the given parent. This is the explicit replacement for garbage
// collection, which cannot run across namespaces.
func cleanupChildren(ctx context.Context, c client.Client, cfg Config, kind, namespace, name string) error {
	return cleanupBySelector(ctx, c, cfg, parentLabels(kind, namespace, name))
}

// cleanupHostChildren deletes proxy-namespace objects belonging to one parent
// and one mesh host, allowing multi-host parents to hand off individual hosts
// without tearing down the rest.
func cleanupHostChildren(ctx context.Context, c client.Client, cfg Config, kind, namespace, name, host string) error {
	sel := parentLabels(kind, namespace, name)
	sel[LabelHost] = host
	return cleanupBySelector(ctx, c, cfg, sel)
}

func cleanupBySelector(ctx context.Context, c client.Client, cfg Config, labels map[string]string) error {
	sel := client.MatchingLabels(labels)
	in := client.InNamespace(cfg.Namespace)
	for _, obj := range []client.Object{
		&appsv1.Deployment{},
		&corev1.ConfigMap{},
		&corev1.Secret{},
		&corev1.ServiceAccount{},
		&rbacv1.Role{},
		&rbacv1.RoleBinding{},
		// No longer created, but still reaped so clusters that ran the
		// volume-backed layout do not keep stale state claims around.
		&corev1.PersistentVolumeClaim{},
	} {
		if err := c.DeleteAllOf(ctx, obj, in, sel); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}

	// Services are listed and deleted one by one instead. The operator's
	// grant on Services is cluster-wide, because egress watches them
	// everywhere, and it deliberately stops at delete: deletecollection there
	// would let one call remove every Service in any namespace. Without that
	// verb a DeleteAllOf is refused outright -- even when nothing matches --
	// which used to fail every cleanup after the Deployment and Secrets were
	// already gone and leave the parent stuck in Terminating.
	var services corev1.ServiceList
	if err := c.List(ctx, &services, in, sel); err != nil {
		return err
	}
	for i := range services.Items {
		if err := c.Delete(ctx, &services.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// storable says why the API server would refuse obj for its name or its
// labels, the two parts of a proxy's objects that come from what someone
// else wrote: a hostname's first label, a parent's name.
func storable(obj client.Object) error {
	if errs := validation.IsDNS1123Subdomain(obj.GetName()); len(errs) > 0 {
		return fmt.Errorf("%q cannot be the name of an object: %s", obj.GetName(), strings.Join(errs, "; "))
	}
	for k, v := range obj.GetLabels() {
		if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
			return fmt.Errorf("%q cannot be the value of the label %s: %s", v, k, strings.Join(errs, "; "))
		}
	}
	return nil
}

// refuseForeign is an error for an object filed under another annotation
// domain.
func refuseForeign(obj client.Object) error {
	if d := otherDomainOf(obj.GetLabels()); d != "" {
		return fmt.Errorf("%s/%s exists and is filed under the annotation domain %q, not %q: it is left alone", obj.GetNamespace(), obj.GetName(), d, domain)
	}
	return nil
}

// noForeignLeftovers looks at every object a new proxy would be made of, and
// is an error when one of them is another domain's. proxyOwner reads the
// auth-key Secret and the Deployment; this is for what is left without them.
func noForeignLeftovers(ctx context.Context, c client.Client, cfg Config, spec proxySpec) error {
	for name, obj := range map[string]client.Object{
		spec.stateSecretName(): &corev1.Secret{},
		spec.name + "-serve":   &corev1.ConfigMap{},
	} {
		if err := checkForeign(ctx, c, cfg, name, obj); err != nil {
			return err
		}
	}
	for _, obj := range []client.Object{&corev1.ServiceAccount{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
		if err := checkForeign(ctx, c, cfg, spec.name, obj); err != nil {
			return err
		}
	}
	return nil
}

func checkForeign(ctx context.Context, c client.Client, cfg Config, name string, obj client.Object) error {
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: name}, obj)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return refuseForeign(obj)
}

// followTarget gives a running egress proxy the target it is to dial now, on
// the template it has, whatever PROXY_ROLL says. Its target is its owner's to
// change and headscale's to move, and is no part of an upgrade: left for a
// turn that may never come, the proxy would go on dialling an address that
// may by then be another device's.
func followTarget(existing, want *appsv1.Deployment) (moved bool) {
	for _, w := range want.Spec.Template.Spec.Containers {
		if w.Name != "forward" {
			continue
		}
		for i := range existing.Spec.Template.Spec.Containers {
			// The target alone: the port it listens on is part of the
			// template, with the Service that leads to it.
			//
			// Only from one address to another. A proxy that dials a name is
			// an older build's, and changing it is the upgrade, which takes
			// its turn: all of them would restart at once.
			if c := &existing.Spec.Template.Spec.Containers[i]; c.Name == "forward" && len(c.Args) == 2 && len(w.Args) == 2 && dialsAddress(c.Args[1]) {
				moved = moved || c.Args[1] != w.Args[1]
				c.Args[1] = w.Args[1]
			}
		}
	}
	return moved
}

// dialsAddress is whether a forwarder's target, as forwardTo writes it, is an
// IPv4 address.
func dialsAddress(target string) bool {
	parts := strings.Split(target, ":")
	if len(parts) != 5 {
		return false
	}
	_, err := netip.ParseAddr(parts[3])
	return err == nil
}
