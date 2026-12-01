package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// AnnEgressTarget marks a Service as an egress request: its value is the
// mesh destination as "<hostname>:<port>". The annotation is the whole
// contract -- egress is always opt-in, and DEFAULT_EXPOSE has no say here,
// because reaching out of the cluster is a different decision from being
// reachable and must never be a side effect of a config default.
var AnnEgressTarget = key("egress-target")

// socksPort is where tailscaled's userspace SOCKS5 proxy listens inside the
// egress pod. Purely pod-internal; nothing outside the pod dials it.
const socksPort = 1055

// EgressReconciler turns annotated Services into egress proxies: a workload
// dials a stable in-cluster name and the connection leaves the cluster as a
// tagged tailscale identity, governed by headscale ACLs like any other node.
//
// Ingress proxies exist to let the mesh reach the cluster; this is the
// reverse direction, reusing the same proxy machinery (containerboot image,
// pre-auth key minting, label parentage, reaper accounting).
type EgressReconciler struct {
	client.Client
	HS  headscale.API
	Cfg Config
	// Recorder puts refusals on the parent as Events. Optional.
	Recorder record.EventRecorder
}

func (r *EgressReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := log.FromContext(ctx)

	var svc corev1.Service
	if err := r.Get(ctx, req.NamespacedName, &svc); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// EGRESS off: nothing is made or kept up, and an annotation taken off
	// leaves the proxy as it is. A Service being deleted is still seen to:
	// the finalizer on it is this controller's, and with nobody to release
	// it the Service, and its namespace with it, would hang in Terminating.
	if !r.Cfg.Egress && svc.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	_, _, annotated := egressTargetOf(&svc)
	parent := parentRef{kind: "Service", namespace: svc.Namespace, name: svc.Name}

	// Every headscale call below goes through hs, so a rejected API key is
	// reported on this Service whichever step met it.
	hs := watchAPIKey(guardAPI(r.Cfg, r.HS))
	defer hs.report(ctx, r.Cfg, r.Recorder, &svc)

	// Deleting, or annotation removed: tear down the node, the proxy objects,
	// and the mesh Service, then release the finalizer.
	if !svc.DeletionTimestamp.IsZero() || !annotated {
		if controllerutilContains(svc.Finalizers, finalizer) {
			// Whatever is labelled for this Service, under the old name or
			// the new: node first, then children. A Service refused for a
			// name another holds has no children and nothing to remove.
			if err := releaseAll(ctx, r.Client, hs, r.Cfg, parent, noHostnames, releaser{rec: r.Recorder, obj: &svc, own: true, why: "its parent is being deleted or is no longer exposed"}); err != nil {
				// Same rule as the Ingress finalizer: requeue, never block.
				// A stuck finalizer strands the Service in Terminating.
				return cleanupRetry(l, r.Cfg, err), nil
			}
			// The mesh Service lives in the annotated Service's namespace, so
			// cleanupChildren (proxy namespace only) does not reach it. Its
			// ownerRef covers Service deletion but not annotation removal.
			if err := r.deleteMeshService(ctx, &svc); err != nil {
				return cleanupRetry(l, r.Cfg, fmt.Errorf("removing the mesh Service: %w", err)), nil
			}
			svc.Finalizers = remove(svc.Finalizers, finalizer)
			if err := r.Update(ctx, &svc); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	targetHost, targetPort, err := parseEgressTarget(svc.Annotations[AnnEgressTarget])
	if err != nil {
		// A malformed annotation cannot be reconciled into anything; say so
		// where its author will look, and wait for it to be fixed rather
		// than requeue-spinning.
		l.Error(err, "invalid egress-target annotation", "value", svc.Annotations[AnnEgressTarget])
		r.warn(&svc, err.Error())
		return ctrl.Result{}, nil
	}
	// A name that parses is not yet a device. The tailnet's SOCKS server
	// dials whatever it is given and falls back to the pod's own network, so
	// "kubernetes.default", or any name that resolves inside the cluster,
	// would make this proxy a way round the asking namespace's NetworkPolicy.
	// The target has to be a node headscale knows.
	nodes, lerr := hs.ListNodes(ctx)
	if lerr != nil {
		// Not being able to ask is no reason to stop looking after a proxy
		// that already forwards to this very target. Anything else waits.
		same, err := r.alreadyForwards(ctx, &svc, targetHost, targetPort)
		if err != nil || !same {
			return ctrl.Result{}, fmt.Errorf("listing the tailnet's nodes to check the egress target: %w", errors.Join(lerr, err))
		}
	} else if err := egressTargetOnTailnet(r.Cfg, nodes, targetHost); err != nil {
		err = fmt.Errorf("egress-target %q: %w", svc.Annotations[AnnEgressTarget], err)
		l.Info("egress target refused; looking again later, in case the device joins", "why", err.Error())
		r.warn(&svc, err.Error())
		return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, nil
	}

	// The egress node's tags decide what on the tailnet this Service's
	// workloads can reach, so they are held to the same list as ingress
	// proxies' and settled before anything is written.
	want, err := requestedTags(r.Cfg, svc.Namespace, svc.Annotations)
	if err != nil {
		return ctrl.Result{}, refuseTags(ctx, r.Client, r.Recorder, &svc, r.Cfg, parent, err)
	}

	// Workloads reach the proxy through "<name>-mesh" in this Service's own
	// namespace. If a person already has a Service of that name, the egress
	// could never be reached and the operator must not take theirs over, so
	// nothing is minted or created until the name is free.
	if err := r.meshNameFree(ctx, &svc); err != nil {
		return ctrl.Result{}, err
	}

	if !controllerutilContains(svc.Finalizers, finalizer) {
		svc.Finalizers = append(svc.Finalizers, finalizer)
		if err := r.Update(ctx, &svc); err != nil {
			return ctrl.Result{}, err
		}
	}

	spec, err := egressSpecFor(ctx, r.Client, r.Cfg, &svc)
	if err != nil {
		return ctrl.Result{}, err
	}
	// The name is built from namespace and name, and can still meet another
	// Service's (a-b/c and a/b-c). Never write to a proxy that is not ours.
	st, owner, err := settle(ctx, r.Client, hs, r.Cfg, spec, r.Recorder, &svc)
	if err != nil {
		return ctrl.Result{}, err
	}
	if st == standHeld {
		// The name is still held for a Service that is gone, and releasing
		// it is being held back. Nothing is refused; it is looked at again.
		return ctrl.Result{RequeueAfter: heldRetry(r.Cfg)}, nil
	}
	if st != standOwner {
		msg := refuse(ctx, r.Recorder, &svc, r.Cfg, spec, owner)
		return ctrl.Result{}, fmt.Errorf("%w: %s", errProxyConflict, msg)
	}

	// A Service has one proxy, so there should be nothing else under its
	// labels; anything that is gets the same treatment as a host an Ingress
	// stopped naming.
	retry := false
	if err := releaseUnwanted(ctx, r.Client, hs, r.Cfg, parent, []string{spec.hostname}, noHostnames, releaser{rec: r.Recorder, obj: &svc, why: "its Service now uses a proxy under another name"}); err != nil {
		retry = releaseFailed(l, err, "removing a proxy this Service no longer uses")
	}

	waiting, err := r.ensureEgressProxy(ctx, hs, &svc, spec, want, targetHost, targetPort)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("egress %s/%s: %w", svc.Namespace, svc.Name, err)
	}
	retry = retry || waiting
	if retry {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}

	return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, nil
}

// egressTargetOf reports the annotation's parsed value and whether it exists.
func egressTargetOf(svc *corev1.Service) (host string, port int32, ok bool) {
	v, present := svc.Annotations[AnnEgressTarget]
	if !present || v == "" {
		return "", 0, false
	}
	host, port, err := parseEgressTarget(v)
	if err != nil {
		// Present but malformed still counts as annotated: the finalizer and
		// cleanup paths must engage for it, or a typo strands objects.
		return "", 0, true
	}
	return host, port, true
}

func parseEgressTarget(v string) (string, int32, error) {
	host, portStr, err := net.SplitHostPort(v)
	if err != nil {
		return "", 0, fmt.Errorf("egress-target %q: want <mesh-hostname>:<port>: %w", v, err)
	}
	// Names are compared as DNS compares them: without case, and with or
	// without the dot that ends a full name.
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", 0, fmt.Errorf("egress-target %q: empty hostname", v)
	}
	if err := checkEgressHost(host); err != nil {
		return "", 0, fmt.Errorf("egress-target %q: %w", v, err)
	}
	port, ok := ParsePort(portStr)
	if !ok {
		return "", 0, fmt.Errorf("egress-target %q: invalid port %q", v, portStr)
	}
	return host, port, nil
}

// tailnetAddresses is the range headscale and Tailscale hand IPv4 addresses
// out of.
var tailnetAddresses = netip.MustParsePrefix("100.64.0.0/10")

// checkEgressHost says why host may not be an egress target. It is written by
// whoever may annotate a Service, and it ends up in two places that would
// each take more than a name from it.
//
// The first is the forwarder's command line, where socat reads a comma as
// the start of its options and "!!" as a second address: a host written as
// "[10.0.0.1:443!!EXEC:...]" passed net.SplitHostPort and became a command
// run in the proxy's pod. Only a DNS name or an IPv4 address gets through
// now, and neither can contain those characters.
//
// The second is the tailnet's SOCKS server, which dials whatever it is asked
// for and falls back to the pod's own network for what is not on the tailnet.
// A target inside the cluster would make the proxy namespace a way round the
// asking namespace's NetworkPolicy, so cluster names, loopback and addresses
// outside the tailnet's range are refused. A cluster whose DNS domain is not
// cluster.local is not recognised here; a NetworkPolicy on the proxy
// namespace is what closes that.
func checkEgressHost(host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return fmt.Errorf("%s is an IPv6 address; name the device, or give its IPv4 tailnet address", host)
		}
		if !tailnetAddresses.Contains(ip) {
			return fmt.Errorf("%s is not a tailnet address (%s); an egress target is a device on the tailnet", host, tailnetAddresses)
		}
		return nil
	}
	if errs := validation.IsDNS1123Subdomain(host); len(errs) > 0 {
		return fmt.Errorf("%q is neither a DNS name nor an IPv4 address: %s", host, strings.Join(errs, "; "))
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".cluster.local") {
		return fmt.Errorf("%q is a name inside the cluster; an egress target is a device on the tailnet", host)
	}
	// A last label that begins with a digit is an address written some other
	// way ("10.0.0.300", "1.2.3", "0xa.0x60.0.1"), which a resolver may still
	// take for one. No device or domain is named like that.
	last := host[strings.LastIndexByte(host, '.')+1:]
	if last[0] >= '0' && last[0] <= '9' {
		return fmt.Errorf("%q is not an IPv4 address", host)
	}
	return nil
}

// alreadyForwards is whether svc's proxy exists and is made for this target.
func (r *EgressReconciler) alreadyForwards(ctx context.Context, svc *corev1.Service, host string, port int32) (bool, error) {
	spec, err := egressSpecFor(ctx, r.Client, r.Cfg, svc)
	if err != nil {
		return false, err
	}
	var dep appsv1.Deployment
	if err := r.Get(ctx, client.ObjectKey{Namespace: r.Cfg.Namespace, Name: spec.name}, &dep); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if p, ok := parentOf(&dep); !ok || p != spec.parent() {
		return false, nil
	}
	want := forwardTo(host, port)
	for _, c := range dep.Spec.Template.Spec.Containers {
		if c.Name == "forward" && len(c.Args) > 0 && c.Args[len(c.Args)-1] == want {
			return true, nil
		}
	}
	return false, nil
}

// forwardTo is the forwarder's second address: the target, through the
// pod's own SOCKS server.
func forwardTo(host string, port int32) string {
	return fmt.Sprintf("SOCKS5-CONNECT:localhost:%d:%s:%d", socksPort, host, port)
}

// ReasonEgressTargetRefused is the Event reason on a Service whose egress
// target is not one the operator will make a proxy for.
const ReasonEgressTargetRefused = "EgressTargetRefused"

func (r *EgressReconciler) warn(svc *corev1.Service, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(svc, corev1.EventTypeWarning, ReasonEgressTargetRefused, msg)
	}
}

// egressTargetOnTailnet says why host, which checkEgressHost has passed, is
// not a device on this tailnet: an address no node has, or a name no node
// goes by. A device's short name is always accepted; its full name is when
// TAILNET_DOMAIN says what the tailnet's names end in, because without that
// "nas.default" cannot be told from a Service called nas in a namespace
// called default.
func egressTargetOnTailnet(cfg Config, nodes []headscale.Node, host string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		for i := range nodes {
			for _, a := range nodes[i].IPAddresses {
				if a == host {
					return nil
				}
			}
		}
		return fmt.Errorf("no device on the tailnet has the address %s", host)
	}
	name, domain, full := strings.Cut(host, ".")
	if full {
		if cfg.TailnetDomain == "" {
			return fmt.Errorf("%q is a full name, and the operator has not been told the tailnet's domain; write the device's short name %q, or set TAILNET_DOMAIN", host, name)
		}
		if domain != cfg.TailnetDomain {
			return fmt.Errorf("%q is not a name under the tailnet's domain %s", host, cfg.TailnetDomain)
		}
	}
	for i := range nodes {
		if strings.EqualFold(nodes[i].GivenName, name) {
			return nil
		}
	}
	return fmt.Errorf("no device on the tailnet is called %q", name)
}

// noHostnames is what an egress proxy publishes: it is dialled from inside
// the cluster, and no hostname leads to it.
func noHostnames(string) []string { return nil }

// maxProxyName is the longest a proxy name may be. It is used as a Service
// name, as the value of the pods' "app" label and as the tailnet hostname,
// and each of those stops at 63 characters.
const maxProxyName = 63

// egressProxyName is "egress-<namespace>-<name>". The namespace is there
// because Service names are only unique within one: without it apps/ollama
// and dev/ollama were one proxy. A pair too long to fit is cut and ends in a
// digest of the whole pair, so two that share a long prefix stay apart.
func egressProxyName(namespace, name string) string {
	full := "egress-" + namespace + "-" + name
	if len(full) <= maxProxyName {
		return full
	}
	sum := sha256.Sum256([]byte(namespace + "/" + name))
	digest := hex.EncodeToString(sum[:])[:8]
	return strings.TrimRight(full[:maxProxyName-len(digest)-1], "-") + "-" + digest
}

// egressProxySpec identifies the proxy for one annotated Service. The
// "egress-" hostname prefix keeps egress nodes visually and namewise apart
// from ingress nodes on the mesh, and gives the reaper an unambiguous
// desired-set entry.
func egressProxySpec(svc *corev1.Service) proxySpec {
	name := egressProxyName(svc.Namespace, svc.Name)
	return proxySpec{
		name:            name,
		hostname:        name,
		parentKind:      "Service",
		parentName:      svc.Name,
		parentNamespace: svc.Namespace,
	}
}

// legacyEgressProxySpec is the proxy an egress Service had before names
// carried the namespace: "egress-<name>".
func legacyEgressProxySpec(svc *corev1.Service) proxySpec {
	spec := egressProxySpec(svc)
	spec.name = "egress-" + svc.Name
	spec.hostname = spec.name
	return spec
}

// egressSpecFor is the proxy a Service uses: the old-named one where it
// already exists and is labelled for this very Service, the namespaced one
// otherwise.
//
// Honouring the old name is what makes an upgrade a non-event. Renaming a
// running proxy would mint a new key and register a second node, and the
// first would be left with no finalizer to remove it. An old-named proxy
// labelled for a different Service -- the same name in another namespace got
// there first -- is that Service's, and this one gets its own.
func egressSpecFor(ctx context.Context, c client.Client, cfg Config, svc *corev1.Service) (proxySpec, error) {
	legacy := legacyEgressProxySpec(svc)
	owner, found, err := proxyOwner(ctx, c, cfg, legacy.name)
	if err != nil {
		return proxySpec{}, err
	}
	if found && owner.parent == legacy.parent() {
		return legacy, nil
	}
	return egressProxySpec(svc), nil
}

func (r *EgressReconciler) ensureEgressProxy(ctx context.Context, hs headscale.API, svc *corev1.Service, spec proxySpec, tags []string, targetHost string, targetPort int32) (soon bool, err error) {
	// The proxy's Service has the proxy's own name, so one that is not this
	// proxy's means the name is taken; nothing is minted for a proxy that
	// could not be reached.
	if err := r.proxyServiceFree(ctx, svc, spec); err != nil {
		return false, err
	}
	// Same one-shot credential handling as ingress proxies.
	enrolled, err := ensureAuthKey(ctx, r.Client, hs, r.Cfg, spec, tags, svc)
	if err != nil {
		return false, err
	}
	if err := ensureProxyIdentity(ctx, r.Client, r.Cfg, spec); err != nil {
		return false, err
	}
	dep := buildEgressDeployment(r.Cfg, spec, spec.authKeySecretName(), targetHost, targetPort)
	restartFor(dep, enrolled.restart)
	written, rollWaiting, err := upsertDeployment(ctx, r.Client, hs, r.Cfg, dep, nil, enrolled.recordedKey(), r.Recorder, svc)
	if err != nil {
		return rollWaiting, err
	}
	// The Service follows the pod template the Deployment now has, which is
	// not the one just built while PROXY_ROLL holds it back: a proxy still
	// on an older template listens where that template says, and a Service
	// sending connections anywhere else breaks it while the pod looks well.
	// The Service changes in the reconcile that changes the template.
	proxySvc := buildEgressProxyService(r.Cfg, spec, targetPort)
	port, listen, known := forwarderPorts(&written.Spec.Template)
	if known {
		proxySvc.Spec.Ports[0].Port = port
		proxySvc.Spec.Ports[0].TargetPort = intstr.FromInt32(listen)
	}
	if err := r.upsertService(ctx, svc, spec, proxySvc, !known); err != nil {
		return rollWaiting, err
	}
	if err := r.upsertMeshService(ctx, svc, buildMeshService(r.Cfg, svc, spec)); err != nil {
		return rollWaiting, err
	}
	if err := syncTags(ctx, r.Client, hs, r.Cfg, spec, enrolled.secret, tags, r.Recorder, svc); err != nil {
		return rollWaiting, err
	}
	enrolled.rollWaiting = rollWaiting
	if enrolled.node != nil {
		enrolled.tagsWaiting = unappliedTags(enrolled.secret, tags)
	}
	return enrolled.lookAgainSoon(r.Cfg), nil
}

// buildEgressDeployment templates the egress proxy pod.
//
// Why two containers rather than containerboot's egress envs: TS_DEST_IP
// requires kernel networking (iptables DNAT), and userspace mode is
// non-negotiable here -- it is what lets proxies run under the restricted Pod
// Security profile with no capabilities. What userspace tailscaled *does*
// provide is a local SOCKS5 server (containerboot's TS_SOCKS5_SERVER), whose
// CONNECT handler resolves MagicDNS names inside the tailnet. socat 1.8's
// SOCKS5-CONNECT address sends non-IP targets as SOCKS5 ATYP=domain, so the
// mesh hostname is resolved by tailscaled, not by cluster DNS -- which is the
// property that makes this work at all: the target's name only exists on the
// tailnet.
func buildEgressDeployment(cfg Config, spec proxySpec, secretName, targetHost string, targetPort int32) *appsv1.Deployment {
	one := int32(1)
	listenPort := egressListenPort(targetPort)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &one,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": spec.name}},
			// One node identity, one pod: same reasoning as ingress proxies.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: spec.podLabels()},
				Spec: corev1.PodSpec{
					ServiceAccountName: spec.name,
					SecurityContext:    proxyPodSecurityContext(),
					// No probes. A TCP probe of the forwarder would not test
					// the path, and would open a connection to the mesh target
					// every few seconds: socat dials out for each one accepted.
					Containers: []corev1.Container{
						{
							Name:  "ts",
							Image: cfg.ProxyImage,
							Env: append(shieldsUp(baseProxyEnv(cfg, spec, secretName)),
								// Loopback only: the SOCKS server is
								// unauthenticated, so it must never be
								// reachable from outside the pod.
								corev1.EnvVar{Name: "TS_SOCKS5_SERVER", Value: fmt.Sprintf("localhost:%d", socksPort)},
							),
							SecurityContext: proxyContainerSecurityContext(false),
							Resources:       tailscaleResources(),
						},
						{
							Name:  "forward",
							Image: cfg.ForwarderImage,
							// fork: one child per connection, so a dead
							// upstream fails that connection instead of
							// killing the listener.
							Args: []string{
								fmt.Sprintf("TCP-LISTEN:%d,fork,reuseaddr", listenPort),
								forwardTo(targetHost, targetPort),
							},
							Ports: []corev1.ContainerPort{{Name: "egress", ContainerPort: listenPort}},
							// socat holds two sockets and writes no file.
							SecurityContext: proxyContainerSecurityContext(true),
							Resources:       forwarderResources(),
						},
					},
				},
			},
		},
	}
}

// buildEgressProxyService fronts the egress pod inside the proxy namespace.
// It exists because a selector-bearing Service can only select pods in its
// own namespace; the workload-facing mesh Service aliases to this one.
func buildEgressProxyService(cfg Config, spec proxySpec, targetPort int32) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      spec.name,
			Namespace: cfg.Namespace,
			Labels:    spec.labels(),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: map[string]string{"app": spec.name},
			Ports: []corev1.ServicePort{{
				Name: "egress",
				Port: targetPort,
				// Where the forwarder listens, which is not the target's port
				// when that one is privileged.
				TargetPort: intstr.FromInt32(egressListenPort(targetPort)),
			}},
		},
	}
}

// forwarderPorts reads, off an egress pod template, the port the forwarder
// passes connections on to and the port it listens on. They are what the
// proxy Service has to match, and they are read from the template rather
// than worked out from the annotation, because a template held back by
// PROXY_ROLL is one an earlier build wrote, by its own rules: before the
// restricted profile, the forwarder listened on the target's port itself.
// ok is false when the template does not say, and the Service is then left
// on the ports it has.
func forwarderPorts(tmpl *corev1.PodTemplateSpec) (port, listen int32, ok bool) {
	for _, c := range tmpl.Spec.Containers {
		if c.Name != "forward" {
			continue
		}
		for _, arg := range c.Args {
			switch {
			case strings.HasPrefix(arg, "TCP-LISTEN:"):
				v, _, _ := strings.Cut(strings.TrimPrefix(arg, "TCP-LISTEN:"), ",")
				listen = parsePort(v)
			case strings.HasPrefix(arg, "SOCKS5-CONNECT:"):
				v, _, _ := strings.Cut(arg[strings.LastIndex(arg, ":")+1:], ",")
				port = parsePort(v)
			}
		}
	}
	return port, listen, port != 0 && listen != 0
}

// shieldsUp makes a proxy's tailscale refuse every connection from the
// tailnet. An egress proxy only dials out. Without this, a userspace
// tailscale hands an inbound connection for the node's address to the same
// port on the pod's loopback, which is where the unauthenticated SOCKS server
// listens: a peer the ACL let reach that port would have had a proxy onto the
// tailnet as this node, and into the pod network.
func shieldsUp(env []corev1.EnvVar) []corev1.EnvVar {
	for i := range env {
		if env[i].Name == "TS_EXTRA_ARGS" {
			env[i].Value += " --shields-up"
		}
	}
	return env
}

// parsePort is a TCP port number, or 0 for anything that is not one.
func parsePort(v string) int32 {
	n, _ := ParsePort(v)
	return n
}

// ParsePort reads a TCP port number, 1 to 65535 in plain decimal. It is read
// into sixteen bits, so the number handed to the API as an int32 is the number
// that was written and never a larger one cut down to fit.
func ParsePort(v string) (int32, bool) {
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return int32(uint16(n)), true
}

// buildMeshService is what workloads actually dial:
// <name>-mesh.<ns>.svc:<port>. It is an ExternalName alias to the proxy
// Service because a ClusterIP Service cannot select pods in another
// namespace, and hand-managing EndpointSlices would re-implement what DNS
// already does. A separate Service, rather than retargeting the annotated
// one, keeps the annotated Service doing whatever it already did.
func buildMeshService(cfg Config, svc *corev1.Service, spec proxySpec) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svc.Name + "-mesh",
			Namespace: svc.Namespace,
			Labels:    spec.labels(),
			// Same namespace as the parent, so an owner reference is valid
			// here and covers deletion of the annotated Service; the
			// finalizer covers annotation removal.
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: corev1.SchemeGroupVersion.String(),
				Kind:       "Service",
				Name:       svc.Name,
				UID:        svc.UID,
			}},
		},
		Spec: corev1.ServiceSpec{
			Type:         corev1.ServiceTypeExternalName,
			ExternalName: fmt.Sprintf("%s.%s.svc.cluster.local", spec.name, cfg.Namespace),
		},
	}
}

// upsertService creates the egress proxy's Service, or brings the one this
// proxy already has up to date, preserving the immutable fields Kubernetes
// assigns (clusterIP, resourceVersion). keepPorts leaves an existing
// Service's ports as they are, for a pod template that does not say where
// it listens.
//
// Like the mesh Service, it is written only when its labels say it is this
// proxy's: the check before minting can be overtaken by a Service created
// in between, and someone else's must never be overwritten.
func (r *EgressReconciler) upsertService(ctx context.Context, parent *corev1.Service, spec proxySpec, svc *corev1.Service, keepPorts bool) error {
	err := r.Create(ctx, svc)
	if err == nil || !apierrors.IsAlreadyExists(err) {
		return err
	}
	var existing corev1.Service
	if err := r.Get(ctx, client.ObjectKeyFromObject(svc), &existing); err != nil {
		return err
	}
	if !madeFor(&existing, spec.parent()) {
		return r.refuseProxyServiceName(ctx, parent, spec)
	}
	existing.Labels = svc.Labels
	existing.OwnerReferences = svc.OwnerReferences
	// ClusterIP is immutable; carry it over so the update is not rejected.
	svc.Spec.ClusterIP = existing.Spec.ClusterIP
	svc.Spec.ClusterIPs = existing.Spec.ClusterIPs
	if keepPorts && len(existing.Spec.Ports) > 0 {
		svc.Spec.Ports = existing.Spec.Ports
	}
	existing.Spec = svc.Spec
	return r.Update(ctx, &existing)
}

// proxyServiceFree is the check made before anything is minted for an
// egress proxy: its Service's name is unused, or already this proxy's.
func (r *EgressReconciler) proxyServiceFree(ctx context.Context, parent *corev1.Service, spec proxySpec) error {
	var existing corev1.Service
	err := r.Get(ctx, client.ObjectKey{Namespace: r.Cfg.Namespace, Name: spec.name}, &existing)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if madeFor(&existing, spec.parent()) {
		return nil
	}
	return r.refuseProxyServiceName(ctx, parent, spec)
}

func (r *EgressReconciler) refuseProxyServiceName(ctx context.Context, parent *corev1.Service, spec proxySpec) error {
	name := r.Cfg.Namespace + "/" + spec.name
	msg := fmt.Sprintf("Service %s already exists and is not labelled as the egress proxy of this Service; "+
		"no egress proxy was created or changed for it and that Service was left as it is. Rename or remove it to have this egress served", name)
	log.FromContext(ctx).Info("egress refused: the name of its proxy's Service is taken", "service", name)
	if r.Recorder != nil {
		r.Recorder.Event(parent, corev1.EventTypeWarning, ReasonProxyConflict, msg)
	}
	return fmt.Errorf("%w: %s", errProxyConflict, msg)
}

// ReasonMeshServiceConflict is the Event on an egress Service whose
// "<name>-mesh" Service in its own namespace belongs to someone else.
const ReasonMeshServiceConflict = "MeshServiceConflict"

// errMeshServiceConflict is returned so the workqueue backs off and looks
// again: the name may be freed by the person who holds it.
var errMeshServiceConflict = errors.New("the mesh Service name is held by a Service the operator did not make for this one")

// meshServiceName is the Service workloads dial the egress proxy by.
func meshServiceName(svc *corev1.Service) string { return svc.Name + "-mesh" }

// ownsMeshService reports whether existing is the mesh Service the operator
// made for svc. The labels are the record, as for every other child: the
// operator's managed-by label and parent labels naming exactly this Service.
// The host label is not consulted, because a Service enrolled before proxy
// names carried the namespace has a mesh Service labelled with the old name,
// and it is still this Service's. The live version labelled it the same way.
func ownsMeshService(existing, svc *corev1.Service) bool {
	return madeFor(existing, parentRef{kind: "Service", namespace: svc.Namespace, name: svc.Name})
}

// madeFor reports whether obj's labels say the operator made it for parent:
// its managed-by label, and parent labels naming exactly that parent.
// Either half alone is something a person, or a copied chart, can carry.
func madeFor(obj client.Object, parent parentRef) bool {
	if obj.GetLabels()[LabelManaged] != managedBy {
		return false
	}
	p, ok := parentOf(obj)
	return ok && p == parent
}

// meshNameFree is the check made before anything is written for svc: the
// mesh name is either unused or already this Service's. When it is held by
// someone else the Service is refused with a Warning, and nothing is written.
func (r *EgressReconciler) meshNameFree(ctx context.Context, svc *corev1.Service) error {
	var existing corev1.Service
	err := r.Get(ctx, client.ObjectKey{Namespace: svc.Namespace, Name: meshServiceName(svc)}, &existing)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if ownsMeshService(&existing, svc) {
		return nil
	}
	return r.refuseMeshName(ctx, svc)
}

func (r *EgressReconciler) refuseMeshName(ctx context.Context, svc *corev1.Service) error {
	name := svc.Namespace + "/" + meshServiceName(svc)
	msg := fmt.Sprintf("Service %s already exists and was not made by the operator for this Service; "+
		"no egress proxy was created and it was left as it is. Rename or remove it to have this egress served", name)
	log.FromContext(ctx).Info("egress refused: its mesh Service name is taken", "service", name)
	if r.Recorder != nil {
		r.Recorder.Event(svc, corev1.EventTypeWarning, ReasonMeshServiceConflict, msg)
	}
	return fmt.Errorf("%w: %s", errMeshServiceConflict, name)
}

// upsertMeshService creates the mesh Service, or brings the operator's own
// one up to date. It checks ownership itself rather than trusting the check
// made before minting, because a Service can appear in between, and a person's
// Service must never be overwritten.
func (r *EgressReconciler) upsertMeshService(ctx context.Context, svc, mesh *corev1.Service) error {
	err := r.Create(ctx, mesh)
	if err == nil || !apierrors.IsAlreadyExists(err) {
		return err
	}
	var existing corev1.Service
	if err := r.Get(ctx, client.ObjectKeyFromObject(mesh), &existing); err != nil {
		return err
	}
	if !ownsMeshService(&existing, svc) {
		return r.refuseMeshName(ctx, svc)
	}
	existing.Labels = mesh.Labels
	existing.OwnerReferences = mesh.OwnerReferences
	existing.Spec = mesh.Spec
	return r.Update(ctx, &existing)
}

// deleteMeshService removes the mesh Service the operator made for svc, and
// only that. A Service of the same name that is not the operator's is left
// alone; that is not a failure, so the finalizer can still be released. The
// delete carries the UID and resourceVersion that were checked, so a Service
// replaced between the read and the delete is not removed in its place.
func (r *EgressReconciler) deleteMeshService(ctx context.Context, svc *corev1.Service) error {
	var mesh corev1.Service
	err := r.Get(ctx, client.ObjectKey{Namespace: svc.Namespace, Name: meshServiceName(svc)}, &mesh)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ownsMeshService(&mesh, svc) {
		log.FromContext(ctx).Info("left alone: a Service of the mesh name that the operator did not make for this Service",
			"service", mesh.Namespace+"/"+mesh.Name)
		return nil
	}
	if r.Cfg.DryRun {
		// A delete cannot be tried out, so a dry run says what it would do.
		wouldDo(ctx, "delete the Service workloads reach the egress proxy by",
			"service", mesh.Namespace+"/"+mesh.Name, "why", "its Service is being deleted or no longer names an egress target")
		return heldByDryRun("Service %s/%s was not deleted", mesh.Namespace, mesh.Name)
	}
	uid, rv := mesh.UID, mesh.ResourceVersion
	err = r.Delete(ctx, &mesh, client.Preconditions{UID: &uid, ResourceVersion: &rv})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// SetupWithManager registers the controller.
func (r *EgressReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}).
		Named("headscale-egress").
		Complete(r)
}

// TailnetDomainSetting reads TAILNET_DOMAIN. Empty is allowed, and means that
// egress targets are written as short names or addresses. A domain of the
// cluster's own is refused: it would let the names inside it through as
// devices.
func TailnetDomainSetting(v string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
	if d == "" {
		return "", nil
	}
	if errs := validation.IsDNS1123Subdomain(d); len(errs) > 0 {
		return "", fmt.Errorf("TAILNET_DOMAIN is %q, which is not a DNS name: %s", v, strings.Join(errs, "; "))
	}
	if !strings.Contains(d, ".") || d == "cluster.local" || strings.HasSuffix(d, ".cluster.local") || strings.HasSuffix(d, ".svc") {
		return "", fmt.Errorf("TAILNET_DOMAIN is %q; want the tailnet's base domain, such as tail.example.com, and not a name inside the cluster", v)
	}
	return d, nil
}
