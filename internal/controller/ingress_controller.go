// Package controller reconciles Ingress objects onto a headscale mesh.
//
// Watching Ingress rather than Service is deliberate. Charts already declare
// their hostnames there -- GitLab alone produces three -- so a chart installed
// unchanged gets its hosts on the mesh with no extra objects to write.
//
// An Ingress carries exactly one ingressClassName and the real ingress
// controller needs it, so the class cannot itself be the trigger. The operator
// watches a configured class and decides from an annotation.
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

var (
	// AnnExpose opts an Ingress in (or out, when DefaultExpose is set).
	AnnExpose = key("expose")
	// AnnTags asks for ACL tags other than the defaults on a parent's nodes.
	// It is a request, honoured only for tags the operator allows (tags.go).
	AnnTags = key("tags")

	finalizer = key("node-cleanup")

	// LabelHost records which mesh hostname a proxy serves, so the reaper can
	// map cluster state back to headscale state without parsing names.
	LabelHost = key("host")
)

const (
	LabelManaged = "app.kubernetes.io/managed-by"
	managedBy    = "headscale-service-operator"
)

// Config is the operator's runtime configuration.
type Config struct {
	// IngressClass is the class whose Ingresses are considered.
	IngressClass string
	// GatewayName optionally restricts HTTPRoute watching to routes whose
	// parentRefs include this Gateway ("namespace/name" or "name"). Empty
	// accepts any Gateway.
	GatewayName string
	// SkipHTTPRoutes is set when the operator does not watch HTTPRoutes
	// (WATCH_HTTPROUTES=false), which is how it is run on a cluster without
	// the Gateway API. It decides what "no such kind" means when a proxy's
	// other claimants are looked for: with it set there are no routes; with
	// it unset the kind is known to be served, so that answer is discovery
	// failing for a moment and must be retried, never read as "no routes".
	SkipHTTPRoutes bool
	// DefaultExpose exposes every matching Ingress unless annotated false.
	// Off by default: exposing a service should be a decision, not a side
	// effect of installing a chart.
	DefaultExpose bool
	// TargetService is where proxies forward traffic -- the ingress
	// controller's own Service, as namespace/name.
	TargetService string
	// TargetPort on that Service. 443, so TLS stays end-to-end between the
	// client and whatever certificate the ingress holds.
	TargetPort int32
	// LoginServer is the headscale URL that proxy pods register against. It is
	// not necessarily the URL the operator uses: the operator talks to a
	// cluster-internal address, while proxies need the publicly reachable one.
	LoginServer string
	// User owns the pre-auth keys. Tagged nodes get reparented to a synthetic
	// "tagged-devices" user, but creating a key still requires a real one.
	User string
	// Tags applied to every managed node unless its parent overrides them.
	Tags []string
	// AllowedTags are the tags a parent's annotation may ask for besides
	// Tags. Empty means overrides are off: a parent gets Tags or is refused.
	AllowedTags []string
	// AllowedNamespaces are the namespaces whose objects may be published
	// (ALLOWED_NAMESPACES). Empty means every namespace.
	AllowedNamespaces []string
	// NamespaceTags are tags only a namespace's own parents may ask for,
	// besides AllowedTags (NAMESPACE_TAGS).
	NamespaceTags map[string][]string
	// ProxyImage is the tailscale image proxies run.
	ProxyImage string
	// ForwarderImage runs the TCP-to-SOCKS5 forwarder in egress pods. It
	// must be socat 1.8 or newer: SOCKS5-CONNECT (and with it, letting the
	// SOCKS server resolve the target name) does not exist in 1.7.
	ForwarderImage string
	// Namespace holds the proxy workloads.
	Namespace string
	// ResyncInterval controls how often orphaned nodes are reaped.
	ResyncInterval time.Duration
	// PublishServices turns on publishing Services directly
	// (PUBLISH_SERVICES; service_controller.go). Off, no Service is published
	// and none is taken for a published parent: a proxy recorded for one is
	// a proxy of a parent this run cannot judge, and is left alone.
	PublishServices bool
	// PublishVMs turns on publishing KubeVirt VirtualMachines (PUBLISH_VMS;
	// vm_controller.go). It needs PublishServices.
	PublishVMs bool
	// NamespaceNames is which device names each namespace owns
	// (NAMESPACE_NAMES); nil when names are first come, first served.
	NamespaceNames map[string][]string
	// Egress turns on egress proxies (EGRESS; egress_controller.go). Off, none
	// is made or kept up, and one made earlier is left as it is: its parent
	// is not this run's to judge. A parent being deleted still has its
	// finalizer seen to, since nothing else would release it.
	Egress bool
	// TailnetDomain is the tailnet's MagicDNS base domain (TAILNET_DOMAIN),
	// which lets an egress target be written as a device's full name. Empty,
	// a target is a device's short name or its address.
	TailnetDomain string
	// VMTags are the tags of a published VM that asks for none (VM_TAGS).
	// Empty means Tags. A VM may carry them only where its namespace may.
	VMTags []string
	// VMAgentNamespaces are the namespaces whose VMs may be, and by default
	// are, tailnet devices themselves (VM_AGENT_NAMESPACES; vm_agent.go).
	VMAgentNamespaces []string
	// VMSSHTag is the tag the policy's ssh rule names for them (VM_SSH_TAG).
	VMSSHTag string
	// DryRun holds back everything destructive or identity-changing, in
	// every controller and the reaper, and logs what would have been done
	// (DRY_RUN; see dryrun.go). What only adds is still done.
	DryRun bool
	// Brake limits how many proxies are torn down in ten minutes
	// (MAX_TEARDOWNS). One brake is shared by everything that tears down.
	// Nil means no limit.
	Brake *TeardownBrake
	// Roll decides when an existing proxy may be restarted onto a changed
	// pod template (PROXY_ROLL; see roll.go). Nil means at once.
	Roll *ProxyRoll
	// Clock tells the time: whether a pre-auth key has lapsed, and how long
	// ago a teardown was allowed. Nil means the wall clock; tests set it so
	// they need not wait.
	Clock func() time.Time
}

func (c Config) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

// IngressReconciler maps Ingress hosts to headscale nodes.
type IngressReconciler struct {
	client.Client
	HS  headscale.API
	Cfg Config
	// Recorder puts refusals on the parent as Events. Optional.
	Recorder record.EventRecorder
}

func (r *IngressReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := log.FromContext(ctx)

	var ing netv1.Ingress
	if err := r.Get(ctx, req.NamespacedName, &ing); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	parent := parentRef{kind: "Ingress", namespace: ing.Namespace, name: ing.Name}

	// Every headscale call below goes through hs, so a rejected API key is
	// reported on this Ingress whichever step met it.
	hs := watchAPIKey(guardAPI(r.Cfg, r.HS))
	defer hs.report(ctx, r.Cfg, r.Recorder, &ing)
	// Only the teardown below is this Ingress's own; dropping one host of
	// several, or releasing what another parent left, is not (releaser).
	by := releaser{rec: r.Recorder, obj: &ing, why: "its parent no longer names the host"}
	published := func(host string) []string { return hostnamesFor(ingressHostnames(&ing), host) }

	// Deleting, or no longer ours: tear down headscale state, then release.
	if !ing.DeletionTimestamp.IsZero() || !r.manages(&ing) {
		if controllerutilContains(ing.Finalizers, finalizer) {
			// Everything labelled for this Ingress, not just the hosts it
			// names today: one it named before may still have a proxy. A host
			// another parent still claims -- the HTTPRoute replacing this
			// Ingress, or a second Ingress for the same hostname -- keeps its
			// proxy and mesh node; they are passed on.
			own := ownTeardown(r.Recorder, &ing, !ing.DeletionTimestamp.IsZero(), r.classMatches(&ing), ing.Annotations[AnnExpose], "INGRESS_CLASS")
			if err := releaseAll(ctx, r.Client, hs, r.Cfg, parent, published, own); err != nil {
				// Do not block deletion forever on an unreachable control
				// plane -- a stuck finalizer strands the object in
				// Terminating and needs a manual patch to escape. Requeue
				// instead.
				return cleanupRetry(l, r.Cfg, err), nil
			}
			ing.Finalizers = remove(ing.Finalizers, finalizer)
			dropStatus(&ing)
			if err := r.Update(ctx, &ing); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		// Never given a finalizer, so never published: all there can be to
		// take back is a status saying why it was refused.
		return ctrl.Result{}, forgetStatus(ctx, r.Client, &ing)
	}

	// Before anything is written, the finalizer included: a parent asking
	// for tags it may not have gets nothing at all.
	want, err := requestAllowed(r.Cfg, ing.Namespace, ing.Annotations, hostsOf(&ing))
	if err != nil {
		refusal := refuseTags(ctx, r.Client, r.Recorder, &ing, r.Cfg, parent, err)
		reportStatus(ctx, r.Client, r.Recorder, &ing, refusedAll(hostsOf(&ing), err.Error()))
		return ctrl.Result{}, refusal
	}

	if !controllerutilContains(ing.Finalizers, finalizer) {
		ing.Finalizers = append(ing.Finalizers, finalizer)
		if err := r.Update(ctx, &ing); err != nil {
			return ctrl.Result{}, err
		}
	}

	// A host this Ingress named before and no longer does comes off the
	// tailnet now, not when the Ingress is deleted. A failure here is retried
	// soon, and does not hold up the hosts it names today.
	hosts := hostsOf(&ing)
	retry := false
	if err := releaseUnwanted(ctx, r.Client, hs, r.Cfg, parent, hosts, published, by); err != nil {
		retry = releaseFailed(l, err, "removing a proxy for a host this Ingress no longer names")
	}

	var refused []string
	var devices []deviceStatus
	for _, host := range hosts {
		spec := ingressProxySpec(&ing, host)
		// Whose proxy this is comes first. An HTTPRoute or another Ingress
		// for the same hostname may already own it, and then there is
		// nothing to do here: the two must not fight over its labels.
		st, owner, err := settle(ctx, r.Client, hs, r.Cfg, spec, r.Recorder, &ing)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("host %s: %w", host, err)
		}
		switch st {
		case standRefused:
			refused = append(refused, refuse(ctx, r.Recorder, &ing, r.Cfg, spec, owner))
			devices = append(devices, conflictStatus(spec, owner))
			continue
		case standClaimant:
			devices = append(devices, sharedStatus(spec, owner))
			continue
		case standHeld:
			devices = append(devices, heldStatus(spec, owner))
			// A dry run lasts until a person ends it; the brake, minutes.
			retry = retry || !r.Cfg.DryRun
			continue
		}
		enrolled, err := ensureIngressProxy(ctx, r.Client, hs, r.Cfg, spec, want, r.Recorder, &ing)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("host %s: %w", host, err)
		}
		devices = append(devices, deviceStatusOf(spec, enrolled, &ing))
		retry = retry || enrolled.lookAgainSoon(r.Cfg)
	}
	if err := writeStatus(ctx, r.Client, r.Recorder, &ing, devices); err != nil {
		return ctrl.Result{}, err
	}
	if len(refused) > 0 {
		return ctrl.Result{}, fmt.Errorf("%w: %s", errProxyConflict, strings.Join(refused, " "))
	}
	if retry {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}

	return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, nil
}

// classMatches reports whether the Ingress is of the class the operator
// watches (INGRESS_CLASS), whatever its annotations say.
func (r *IngressReconciler) classMatches(ing *netv1.Ingress) bool {
	return ing.Spec.IngressClassName != nil && *ing.Spec.IngressClassName == r.Cfg.IngressClass
}

// manages reports whether this Ingress is ours to expose.
func (r *IngressReconciler) manages(ing *netv1.Ingress) bool {
	if !r.classMatches(ing) {
		return false
	}
	switch ing.Annotations[AnnExpose] {
	case "true":
		return true
	case "false":
		return false
	default:
		return r.Cfg.DefaultExpose
	}
}

// ingressHostnames is every hostname an Ingress routes, as written. A
// wildcard names no one device, as for an HTTPRoute, and is left out.
func ingressHostnames(ing *netv1.Ingress) []string {
	var out []string
	for _, rule := range ing.Spec.Rules {
		if rule.Host != "" && !strings.HasPrefix(rule.Host, "*.") {
			out = append(out, rule.Host)
		}
	}
	return out
}

// hostsOf returns the mesh node names for an Ingress: the first DNS label of
// each rule host. gitlab.example.com becomes "gitlab", which is what MagicDNS
// republishes under the tailnet's base domain.
func hostsOf(ing *netv1.Ingress) []string {
	return meshHosts(ingressHostnames(ing))
}

// ingressProxySpec identifies the proxy serving one Ingress hostname.
func ingressProxySpec(ing *netv1.Ingress, host string) proxySpec {
	return proxySpec{
		name:            proxyNameFor("Ingress", host),
		hostname:        host,
		hostnames:       hostnamesFor(ingressHostnames(ing), host),
		parentKind:      "Ingress",
		parentName:      ing.Name,
		parentNamespace: ing.Namespace,
	}
}

// ensureIngressProxy creates the credential and workload for one tailnet
// device that serves by forwarding TCP: an Ingress or HTTPRoute hostname, or
// a published Service. parent is that object, for the Events about it. What
// it returns is what was learned about the device's node on the way.
func ensureIngressProxy(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, tags []string, rec record.EventRecorder, parent runtime.Object) (enrolment, error) {
	enrolled, err := ensureAuthKey(ctx, c, hs, cfg, spec, tags, parent)
	if err != nil {
		return enrolled, err
	}
	if err := ensureProxyIdentity(ctx, c, cfg, spec); err != nil {
		return enrolled, err
	}
	dep := buildIngressDeployment(cfg, spec, spec.authKeySecretName())
	restartFor(dep, enrolled.restart)
	serve := buildServeConfig(cfg, spec)
	_, waiting, err := upsertDeployment(ctx, c, hs, cfg, dep, serve, enrolled.recordedKey(), rec, parent)
	if err != nil {
		return enrolled, err
	}
	enrolled.rollWaiting = waiting
	enrolled.serving = servedPorts(serve.Data)
	enrolled.opening, enrolled.closing = settlingPorts(serve, cfg.now())
	// Last, so that a node headscale will not retag does not stop the proxy
	// itself being kept up to date.
	if err := syncTags(ctx, c, hs, cfg, spec, enrolled.secret, tags, rec, parent); err != nil {
		return enrolled, err
	}
	if enrolled.node != nil {
		enrolled.tagsWaiting = unappliedTags(enrolled.secret, tags)
	}
	return enrolled, nil
}

// buildAuthKeySecret holds the single-use credential a proxy joins with.
func buildAuthKeySecret(cfg Config, spec proxySpec, key string) *corev1.Secret {
	var ann map[string]string
	if spec.agent {
		ann = map[string]string{AnnMode: ModeAgent}
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        spec.authKeySecretName(),
			Namespace:   cfg.Namespace,
			Labels:      spec.labels(),
			Annotations: ann,
		},
		StringData: map[string]string{authKeyData: key},
	}
}

// clusterTarget is a Service's port by its cluster DNS name. Proxies forward
// to the name rather than the address, so a reinstall that changes the
// ClusterIP does not leave them pointing at an address nothing answers on.
func clusterTarget(namespace, service string, port int32) string {
	return fmt.Sprintf("%s.%s.svc.cluster.local:%d", service, namespace, port)
}

// forwardsOf is what a proxy serves: what its spec says, or for an Ingress
// or HTTPRoute hostname, 443 passed on to TARGET_SERVICE.
func forwardsOf(cfg Config, spec proxySpec) []tcpForward {
	if spec.forwards != nil {
		return spec.forwards
	}
	ns, svc, _ := strings.Cut(cfg.TargetService, "/")
	return []tcpForward{{listen: 443, target: clusterTarget(ns, svc, cfg.TargetPort)}}
}

// serveConfig is tailscale's serve configuration for raw TCP passthrough of
// each forward: a "TCP" entry per tailnet port, each naming where its
// connections go. One entry per port is all the format asks, so several
// ports, each to a DNS name, need nothing but more entries. Nothing here
// terminates TLS.
func serveConfig(forwards []tcpForward) string {
	type handler struct {
		TCPForward string
	}
	tcp := map[string]handler{}
	for _, f := range forwards {
		tcp[strconv.Itoa(int(f.listen))] = handler{TCPForward: f.target}
	}
	// A map of strings to a struct of one string cannot fail to marshal. Keys
	// come out sorted, so the same forwards always give the same bytes.
	b, _ := json.Marshal(struct{ TCP map[string]handler }{tcp})
	return string(b) + "\n"
}

func buildServeConfig(cfg Config, spec proxySpec) *corev1.ConfigMap {
	var ann map[string]string
	if spec.askedPorts != "" {
		ann = map[string]string{AnnAskedPorts: spec.askedPorts}
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        spec.name + "-serve",
			Namespace:   cfg.Namespace,
			Labels:      spec.labels(),
			Annotations: ann,
		},
		Data: map[string]string{
			// Raw TCP passthrough: TLS stays end-to-end between the client and
			// whatever holds the certificate behind the forward.
			"serve.json": serveConfig(forwardsOf(cfg, spec)),
		},
	}
}

func buildIngressDeployment(cfg Config, spec proxySpec, secretName string) *appsv1.Deployment {
	one := int32(1)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &one,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": spec.name}},
			// Recreate, not RollingUpdate: two pods sharing one node identity
			// would fight over the state secret and flap the registration.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: spec.podLabels()},
				Spec: corev1.PodSpec{
					// The per-proxy ServiceAccount is what lets containerboot
					// write node state into its own secret -- and only its own.
					ServiceAccountName: spec.name,
					SecurityContext:    proxyPodSecurityContext(),
					// No probe: the pod listens on nothing in the cluster, and
					// containerboot's health endpoint is not something this
					// repository can show to exist in the configured image.
					Containers: []corev1.Container{{
						Name:  "ts",
						Image: cfg.ProxyImage,
						Env: append(baseProxyEnv(cfg, spec, secretName),
							corev1.EnvVar{Name: "TS_SERVE_CONFIG", Value: "/etc/ts/serve.json"},
						),
						SecurityContext: proxyContainerSecurityContext(false),
						Resources:       tailscaleResources(),
						VolumeMounts: []corev1.VolumeMount{
							{Name: "serve", MountPath: "/etc/ts", ReadOnly: true},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "serve", VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: spec.name + "-serve"},
							},
						}},
					},
				},
			},
		},
	}
}

// baseProxyEnv is the containerboot configuration shared by every proxy:
// join with the minted key, register under the mesh hostname, run userspace
// (kernel mode needs NET_ADMIN, which baseline Pod Security withholds), and
// keep node state in the per-proxy Secret so it survives pod loss. State on
// a volume was defect 2: lose the volume and the proxy re-registers under a
// new name, leaving an orphan no finalizer will ever clean.
func baseProxyEnv(cfg Config, spec proxySpec, secretName string) []corev1.EnvVar {
	return []corev1.EnvVar{
		{Name: "TS_AUTHKEY", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
				Key:                  "TS_AUTHKEY",
			},
		}},
		{Name: "TS_HOSTNAME", Value: spec.hostname},
		{Name: "TS_EXTRA_ARGS", Value: "--login-server=" + cfg.LoginServer},
		{Name: "TS_USERSPACE", Value: "true"},
		{Name: "TS_KUBE_SECRET", Value: spec.stateSecretName()},
	}
}

func controllerutilContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func remove(s []string, v string) []string {
	out := s[:0]
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// SetupWithManager registers the controller.
func (r *IngressReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&netv1.Ingress{}, builder.WithPredicates(ignoreOwnStatus())).
		Owns(&appsv1.Deployment{}).
		Named("headscale-ingress").
		Complete(r)
}
