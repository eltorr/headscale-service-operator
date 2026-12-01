// Publishing a Service directly: one tailnet device for one Service.
//
// An Ingress or HTTPRoute hostname gets a device that forwards 443 to the
// Gateway, which is right for web services and for nothing else. A database,
// a second port, or a workload that terminates its own TLS has no route to
// annotate. For those the Service itself is annotated, and gets a device of
// its own whose proxy forwards each published TCP port straight to that
// Service. This is the Tailscale operator's "expose a Service", on headscale.
//
// Such a device can reach exactly one Service. That is the point of it: an
// ACL that lets somebody reach the device lets them reach that Service's
// ports and nothing behind a shared Gateway.
//
// A Service annotation already has a meaning here: egress-target makes a
// Service a way out of the cluster (egress_controller.go). The two are told
// apart by which annotation is present, and neither changes what the other
// means:
//
//   - headscale.local/expose: "true" on a Service publishes it on the
//     tailnet. It is the annotation Ingresses and HTTPRoutes use, and means
//     the same: make this reachable from the tailnet. DEFAULT_EXPOSE does
//     not apply to Services. It exists so that a cluster can put everything
//     behind its ingress on the mesh, and read for Services it would publish
//     every Service in the cluster.
//   - headscale.local/egress-target is egress, as before, and the
//     egress controller reads nothing else.
//
// Two controllers watching one kind must not share a finalizer or a parent
// label, or each would undo the other's work on a Service it does not
// manage. A published Service therefore has its own finalizer, and its proxy
// is labelled with a parent kind of its own, "PublishedService", where an
// egress proxy says "Service". A Service may carry both annotations; it then
// has two proxies that know nothing of each other.
//
// It is off unless PUBLISH_SERVICES=true. A Service can already carry
// headscale.local/expose: "true" for reasons that have nothing to do
// with this operator -- a chart that copies its Ingress annotations onto
// its Services, say -- and with publishing on by default the first rollout
// of a build that had it would have made each such Service a device.
//
// Everything else is the code the other parents use: one owner per proxy
// name, a single-use key whose id is recorded, renewal of a dead key, tags
// from the allow-list, the restricted pod, teardown by key id, the reaper.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

var (
	// AnnHostname sets the tailnet hostname of a published Service's device.
	// Without it the device is named after the Service.
	AnnHostname = key("hostname")
	// AnnPorts narrows which of a published Service's TCP ports the device
	// listens on: a comma-separated list of port numbers or port names.
	// Without it every TCP port is published.
	AnnPorts = key("ports")
)

const (
	// kindPublishedService is the parent kind recorded on the proxy of a
	// published Service. It is not "Service" because that is what an egress
	// proxy records, and a Service can have one of each: under one kind the
	// egress controller would find the published proxy among its Service's
	// children, see a host it does not want, and tear it down.
	kindPublishedService = "PublishedService"
)

var (
	// publishFinalizer holds a published Service until its device is off the
	// tailnet. It is not the finalizer the other controllers use, because
	// the egress controller watches Services too, and takes that one off any
	// Service that carries no egress annotation.
	publishFinalizer = key("published-node-cleanup")
)

const (
	// ReasonNotPublished is the Event reason on a Service whose hostname or
	// ports annotation cannot be used as written.
	ReasonNotPublished = "NotPublished"
)

// ServiceReconciler publishes annotated Services on the tailnet, each as a
// device of its own.
type ServiceReconciler struct {
	client.Client
	HS  headscale.API
	Cfg Config
	// Recorder puts refusals and state changes on the Service as Events.
	// Optional.
	Recorder record.EventRecorder
}

func (r *ServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := log.FromContext(ctx)
	if !r.Cfg.PublishServices {
		// cmd/main.go does not start this controller then; this is the
		// second lock on the same door.
		return ctrl.Result{}, nil
	}

	var svc corev1.Service
	if err := r.Get(ctx, req.NamespacedName, &svc); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	parent := parentRef{kind: kindPublishedService, namespace: svc.Namespace, name: svc.Name}

	// Every headscale call below goes through hs, so a rejected API key is
	// reported on this Service whichever step met it.
	hs := watchAPIKey(guardAPI(r.Cfg, r.HS))
	defer hs.report(ctx, r.Cfg, r.Recorder, &svc)
	by := releaser{rec: r.Recorder, obj: &svc, why: "its Service is now published under another hostname"}

	// Deleting, or no longer published: take the device off the tailnet,
	// then let go.
	if !svc.DeletionTimestamp.IsZero() || !publishes(&svc) {
		if controllerutilContains(svc.Finalizers, publishFinalizer) {
			// Everything labelled for this Service, under whatever hostname
			// it had: node first, then children.
			if err := releaseAll(ctx, r.Client, hs, r.Cfg, parent, noHostnames, releaser{rec: by.rec, obj: by.obj, own: true, why: "its parent is being deleted or is no longer exposed"}); err != nil {
				// Same rule as every finalizer here: requeue, never block.
				return cleanupRetry(l, r.Cfg, err), nil
			}
			svc.Finalizers = remove(svc.Finalizers, publishFinalizer)
			dropStatus(&svc)
			if err := r.Update(ctx, &svc); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		// Never given the finalizer, so never published: all there can be
		// to take back is a status saying why it was refused.
		return ctrl.Result{}, forgetStatus(ctx, r.Client, &svc)
	}

	// Everything the annotations ask for is settled before anything is
	// written, the finalizer included: a request that cannot be met as
	// written gets nothing at all rather than something near it.
	want, err := requestAllowed(r.Cfg, svc.Namespace, svc.Annotations, []string{hostnameAsked(&svc)})
	if err != nil {
		refusal := refuseTags(ctx, r.Client, r.Recorder, &svc, r.Cfg, parent, err)
		reportStatus(ctx, r.Client, r.Recorder, &svc, []deviceStatus{refusedStatus(hostnameAsked(&svc), err.Error())})
		return ctrl.Result{}, refusal
	}
	host, err := publishedHostname(&svc)
	if err != nil {
		return r.refuse(ctx, &svc, parent, err)
	}
	agent, agentTags, err := agentService(ctx, r.Client, r.Cfg, &svc)
	if unread := (*vmUnread)(nil); errors.As(err, &unread) {
		return ctrl.Result{}, err
	}
	if err != nil {
		return r.refuse(ctx, &svc, parent, err)
	}
	var forwards []tcpForward
	var skipped []string
	if agent {
		want = agentTags
	} else {
		forwards, skipped, err = publishedPorts(&svc)
	}
	if err != nil {
		return r.refuse(ctx, &svc, parent, err)
	}

	if !controllerutilContains(svc.Finalizers, publishFinalizer) {
		svc.Finalizers = append(svc.Finalizers, publishFinalizer)
		if err := r.Update(ctx, &svc); err != nil {
			return ctrl.Result{}, err
		}
	}

	// A hostname this Service had before and no longer asks for comes off
	// the tailnet now, by the key its device joined with. A failure is
	// retried soon and does not hold up the device it asks for today.
	retry := false
	if err := releaseUnwanted(ctx, r.Client, hs, r.Cfg, parent, []string{host}, noHostnames, by); err != nil {
		retry = releaseFailed(l, err, "removing the device this Service had under another hostname")
	}

	spec := publishedProxySpec(&svc, host, forwards)
	// The tailnet name may be taken: by a route's hostname, or by a Service
	// of the same name in another namespace. Never write to a proxy that is
	// not ours.
	st, owner, err := settle(ctx, r.Client, hs, r.Cfg, spec, r.Recorder, &svc)
	if err != nil {
		return ctrl.Result{}, err
	}
	if st == standHeld {
		reportStatus(ctx, r.Client, r.Recorder, &svc, []deviceStatus{heldStatus(spec, owner)})
		return ctrl.Result{RequeueAfter: heldRetry(r.Cfg)}, nil
	}
	if st != standOwner {
		msg := refuse(ctx, r.Recorder, &svc, r.Cfg, spec, owner)
		reportStatus(ctx, r.Client, r.Recorder, &svc, []deviceStatus{conflictStatus(spec, owner)})
		return ctrl.Result{}, fmt.Errorf("%w: %s", errProxyConflict, msg)
	}

	spec.agent = agent
	if err := otherMode(ctx, r.Client, r.Cfg, spec, agent); err != nil {
		return ctrl.Result{}, err
	}
	var enrolled enrolment
	if agent {
		enrolled, err = ensureAgent(ctx, r.Client, hs, r.Cfg, spec, want, r.Recorder, &svc)
	} else {
		enrolled, err = ensureIngressProxy(ctx, r.Client, hs, r.Cfg, spec, want, r.Recorder, &svc)
	}
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("service %s/%s: %w", svc.Namespace, svc.Name, err)
	}
	device := deviceStatusOf(spec, enrolled, &svc)
	device.SkippedPorts = skipped
	retry = retry || enrolled.lookAgainSoon(r.Cfg)
	if err := writeStatus(ctx, r.Client, r.Recorder, &svc, []deviceStatus{device}); err != nil {
		return ctrl.Result{}, err
	}
	if retry {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}

	return ctrl.Result{RequeueAfter: r.Cfg.ResyncInterval}, nil
}

// refuse reports a Service whose hostname or ports annotation cannot be used
// as written: a log line, an Event, and the status. Nothing is returned to
// retry on. The request cannot become usable by itself, and the edit that
// fixes it wakes the reconcile.
//
// A device the Service already has is left running and untouched, for the
// reason refuseTags gives: a typo in an annotation should not take a service
// off the tailnet.
func (r *ServiceReconciler) refuse(ctx context.Context, svc *corev1.Service, parent parentRef, why error) (ctrl.Result, error) {
	existing, err := proxyHostsOf(ctx, r.Client, r.Cfg, parent)
	if err != nil {
		// Only for the wording; failing to find out must not hide the refusal.
		log.FromContext(ctx).Error(err, "could not list the proxies of a Service that was refused")
	}
	msg := fmt.Sprintf("Not publishing Service %s/%s on the tailnet: %v. Nothing was minted, created or changed.", svc.Namespace, svc.Name, why)
	if len(existing) > 0 {
		msg += fmt.Sprintf(" The device it already has (%s) keeps running as it is and is not updated or removed meanwhile; remove the %s annotation to take it off the tailnet.",
			strings.Join(existing, ", "), AnnExpose)
	}
	log.FromContext(ctx).Info("refused: the Service cannot be published as its annotations ask",
		"service", svc.Namespace+"/"+svc.Name, "reason", why.Error(), "existingProxies", existing)
	if r.Recorder != nil {
		r.Recorder.Event(svc, corev1.EventTypeWarning, ReasonNotPublished, msg)
	}
	reportStatus(ctx, r.Client, r.Recorder, svc, []deviceStatus{refusedStatus(hostnameAsked(svc), why.Error())})
	return ctrl.Result{}, nil
}

// publishes reports whether a Service asks to be put on the tailnet. Only
// the annotation says so; see the note on DEFAULT_EXPOSE at the top.
func publishes(svc *corev1.Service) bool {
	return svc.Annotations[AnnExpose] == "true"
}

// hostnameAsked is the tailnet hostname a Service asks for, as written:
// the annotation's, or the Service's own name.
func hostnameAsked(svc *corev1.Service) string {
	if v := strings.TrimSpace(svc.Annotations[AnnHostname]); v != "" {
		return v
	}
	return svc.Name
}

// publishedHostname is the tailnet hostname of a Service's device, checked.
// It has to be one DNS label, because MagicDNS publishes it as the first
// label of the device's name, and it has to leave room for the proxy name
// built on it, which is a Deployment name and a label value.
func publishedHostname(svc *corev1.Service) (string, error) {
	host := hostnameAsked(svc)
	_, annotated := svc.Annotations[AnnHostname]
	from := "the Service's name"
	if annotated && strings.TrimSpace(svc.Annotations[AnnHostname]) != "" {
		from = "the " + AnnHostname + " annotation"
	}
	if problems := validation.IsDNS1123Label(host); len(problems) > 0 {
		return "", fmt.Errorf("%s gives the tailnet hostname %q, which is not a single DNS label (%s)", from, host, strings.Join(problems, "; "))
	}
	if limit := maxProxyName - len("-mesh"); len(host) > limit {
		return "", fmt.Errorf("%s gives the tailnet hostname %q, which is %d characters; the longest that can be used is %d. Set a shorter one with the %s annotation",
			from, host, len(host), limit, AnnHostname)
	}
	return host, nil
}

// publishedPorts is what a Service's device listens on and where each port
// goes: every TCP port of the Service, or those the ports annotation names,
// each forwarded to the same port of the Service by its cluster DNS name.
// skipped lists the ports left out because they are not TCP, which is all
// tailscale's serve configuration forwards.
//
// A port named in the annotation that the Service does not have is an error
// rather than something to skip: publishing the rest would look like success
// to whoever was waiting for that port.
func publishedPorts(svc *corev1.Service) (forwards []tcpForward, skipped []string, err error) {
	isTCP := func(p corev1.ServicePort) bool {
		return p.Protocol == "" || p.Protocol == corev1.ProtocolTCP
	}
	chosen := map[int]bool{}
	asked := splitTags(svc.Annotations[AnnPorts]) // a comma list like any other
	if len(asked) == 0 {
		for i := range svc.Spec.Ports {
			chosen[i] = true
		}
	}
	for _, item := range asked {
		found := false
		number, numErr := strconv.Atoi(item)
		if numErr == nil && (number < 1 || number > 65535) {
			return nil, nil, fmt.Errorf("the %s annotation names %q, which is not a port number", AnnPorts, item)
		}
		for i, p := range svc.Spec.Ports {
			if (numErr == nil && int(p.Port) == number) || (numErr != nil && p.Name == item) {
				chosen[i] = true
				found = true
			}
		}
		if !found {
			return nil, nil, fmt.Errorf("the %s annotation names %q, and the Service has no such port", AnnPorts, item)
		}
	}

	for i, p := range svc.Spec.Ports {
		if !chosen[i] {
			continue
		}
		if !isTCP(p) {
			skipped = append(skipped, fmt.Sprintf("%d/%s", p.Port, p.Protocol))
			continue
		}
		forwards = append(forwards, tcpForward{listen: p.Port, target: clusterTarget(svc.Namespace, svc.Name, p.Port)})
	}
	sort.Slice(forwards, func(i, j int) bool { return forwards[i].listen < forwards[j].listen })
	sort.Strings(skipped)
	if len(forwards) == 0 {
		what := "the Service has no TCP port"
		if len(asked) > 0 {
			what = "none of the ports the " + AnnPorts + " annotation names is a TCP port"
		}
		if len(skipped) > 0 {
			what += " (" + strings.Join(skipped, ", ") + " cannot be forwarded)"
		}
		return nil, nil, fmt.Errorf("%s, and only TCP is published", what)
	}
	return forwards, skipped, nil
}

// publishedProxySpec identifies the proxy of a published Service. It is
// named like a route's proxy for the same tailnet hostname, on purpose: the
// name is what ownership is decided on, so a Service and a route that would
// both be "minio" on the tailnet meet at "minio-mesh" and one is refused.
func publishedProxySpec(svc *corev1.Service, host string, forwards []tcpForward) proxySpec {
	return proxySpec{
		name:            proxyNameFor(kindPublishedService, host),
		hostname:        host,
		parentKind:      kindPublishedService,
		parentName:      svc.Name,
		parentNamespace: svc.Namespace,
		forwards:        forwards,
		askedPorts:      askedPorts(svc),
	}
}

// askedPorts is everything on a Service that its owner chooses its published
// ports by, written down. It is deliberately not what this operator makes of
// it: a build that reads the same Service differently must not look like the
// owner having changed it.
func askedPorts(svc *corev1.Service) string {
	var out []string
	for _, p := range svc.Spec.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		out = append(out, fmt.Sprintf("%s=%d/%s", p.Name, p.Port, proto))
	}
	sort.Strings(out)
	return strings.Join(out, ",") + ";" + svc.Annotations[AnnPorts]
}

// publishedClaim is a published Service's claim on the device called host,
// or nil when it has none: it is being deleted, is no longer published, or
// asks for another hostname now.
//
// A hostname annotation that cannot be used does not end the claim. The
// reconcile refuses such a Service and leaves the device it already has
// running, and the reaper must come to the same answer.
//
// It is not called with PUBLISH_SERVICES off: no Service is a published
// parent then (see liveClaim).
func publishedClaim(svc *corev1.Service, host string) *claim {
	if !svc.DeletionTimestamp.IsZero() || !publishes(svc) {
		return nil
	}
	if want, err := publishedHostname(svc); err == nil && want != host {
		return nil
	}
	return &claim{
		parent:  parentRef{kind: kindPublishedService, namespace: svc.Namespace, name: svc.Name},
		created: svc.CreationTimestamp.Time,
	}
}

// SetupWithManager registers the controller.
func (r *ServiceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}, builder.WithPredicates(ignoreOwnStatus())).
		Named("headscale-service").
		Complete(r)
}
