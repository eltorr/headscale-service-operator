package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

var (
	httpRouteGVK = schema.GroupVersionKind{
		Group:   "gateway.networking.k8s.io",
		Version: "v1",
		Kind:    "HTTPRoute",
	}
	httpRouteListGVK = schema.GroupVersionKind{
		Group:   "gateway.networking.k8s.io",
		Version: "v1",
		Kind:    "HTTPRouteList",
	}
)

func newHTTPRoute() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(httpRouteGVK)
	return u
}

func newHTTPRouteList() *unstructured.UnstructuredList {
	u := &unstructured.UnstructuredList{}
	u.SetGroupVersionKind(httpRouteListGVK)
	return u
}

// HTTPRouteReconciler maps Gateway API HTTPRoute hostnames onto headscale
// mesh nodes, using the same proxy naming and lifecycle model as
// IngressReconciler so an existing Ingress can hand off to an HTTPRoute in
// place without dropping the mesh node or recreating the proxy pod.
type HTTPRouteReconciler struct {
	client.Client
	HS  headscale.API
	Cfg Config
	// Recorder puts refusals on the parent as Events. Optional.
	Recorder record.EventRecorder
}

func (r *HTTPRouteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := log.FromContext(ctx)

	hr := newHTTPRoute()
	if err := r.Get(ctx, req.NamespacedName, hr); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	parent := parentRef{kind: "HTTPRoute", namespace: hr.GetNamespace(), name: hr.GetName()}

	// Every headscale call below goes through hs, so a rejected API key is
	// reported on this HTTPRoute whichever step met it.
	hs := watchAPIKey(guardAPI(r.Cfg, r.HS))
	defer hs.report(ctx, r.Cfg, r.Recorder, hr)
	by := releaser{rec: r.Recorder, obj: hr, why: "its parent no longer names the host"}
	published := func(host string) []string { return hostnamesFor(httpRouteHostnames(hr), host) }

	if !hr.GetDeletionTimestamp().IsZero() || !r.manages(hr) {
		if controllerutilContains(hr.GetFinalizers(), finalizer) {
			// Everything labelled for this route, whatever it names today. A
			// host another route, or an Ingress, still claims keeps its proxy
			// and mesh node; same rule as the Ingress finalizer.
			own := ownTeardown(r.Recorder, hr, !hr.GetDeletionTimestamp().IsZero(), r.gatewayMatches(hr), hr.GetAnnotations()[AnnExpose], "GATEWAY_NAME")
			if err := releaseAll(ctx, r.Client, hs, r.Cfg, parent, published, own); err != nil {
				// Requeue, never block: see the Ingress finalizer.
				return cleanupRetry(l, r.Cfg, err), nil
			}
			hr.SetFinalizers(remove(hr.GetFinalizers(), finalizer))
			dropStatus(hr)
			if err := r.Update(ctx, hr); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		// Same as the Ingress controller: only a refusal's status can be left.
		return ctrl.Result{}, forgetStatus(ctx, r.Client, hr)
	}

	// Same rule as the Ingress controller: refused tags get nothing, and
	// that is settled before anything is written.
	want, err := requestAllowed(r.Cfg, hr.GetNamespace(), hr.GetAnnotations(), meshHosts(httpRouteHostnames(hr)))
	if err != nil {
		refusal := refuseTags(ctx, r.Client, r.Recorder, hr, r.Cfg, parent, err)
		reportStatus(ctx, r.Client, r.Recorder, hr, refusedAll(httpRouteHostsOf(hr), err.Error()))
		return ctrl.Result{}, refusal
	}

	if !controllerutilContains(hr.GetFinalizers(), finalizer) {
		hr.SetFinalizers(append(hr.GetFinalizers(), finalizer))
		if err := r.Update(ctx, hr); err != nil {
			return ctrl.Result{}, err
		}
	}

	// A hostname taken off the route comes off the tailnet now; same as the
	// Ingress controller, and with the same rule about failures.
	hosts := httpRouteHostsOf(hr)
	retry := false
	if err := releaseUnwanted(ctx, r.Client, hs, r.Cfg, parent, hosts, published, by); err != nil {
		retry = releaseFailed(l, err, "removing a proxy for a host this HTTPRoute no longer names")
	}

	var refused []string
	var devices []deviceStatus
	for _, host := range hosts {
		spec := httpRouteProxySpec(hr, host)
		// Several routes for one hostname is ordinary Gateway API usage; the
		// first owns the proxy and the rest leave it alone. An Ingress for
		// the same hostname is being migrated from, and is taken over.
		st, owner, err := settle(ctx, r.Client, hs, r.Cfg, spec, r.Recorder, hr)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("host %s: %w", host, err)
		}
		switch st {
		case standRefused:
			refused = append(refused, refuse(ctx, r.Recorder, hr, r.Cfg, spec, owner))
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
		enrolled, err := ensureIngressProxy(ctx, r.Client, hs, r.Cfg, spec, want, r.Recorder, hr)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("host %s: %w", host, err)
		}
		devices = append(devices, deviceStatusOf(spec, enrolled, hr))
		retry = retry || enrolled.lookAgainSoon(r.Cfg)
	}
	if err := writeStatus(ctx, r.Client, r.Recorder, hr, devices); err != nil {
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

// gatewayMatches reports whether the route is attached to the Gateway the
// operator watches (GATEWAY_NAME, any when empty), whatever its annotations
// say.
func (r *HTTPRouteReconciler) gatewayMatches(hr *unstructured.Unstructured) bool {
	return r.Cfg.GatewayName == "" || matchesGateway(hr, r.Cfg.GatewayName)
}

// manages reports whether this HTTPRoute is ours to expose.
func (r *HTTPRouteReconciler) manages(hr *unstructured.Unstructured) bool {
	if !r.gatewayMatches(hr) {
		return false
	}
	ann := hr.GetAnnotations()
	switch ann[AnnExpose] {
	case "true":
		return true
	case "false":
		return false
	default:
		return r.Cfg.DefaultExpose
	}
}

// matchesGateway checks whether any spec.parentRefs entry targets wantGateway
// (either "namespace/name" or bare "name").
func matchesGateway(hr *unstructured.Unstructured, wantGateway string) bool {
	wantNS, wantName, hasNS := strings.Cut(wantGateway, "/")
	if !hasNS {
		wantName = wantGateway
		wantNS = ""
	}
	refs, found, err := unstructured.NestedSlice(hr.Object, "spec", "parentRefs")
	if err != nil || !found {
		return false
	}
	for _, raw := range refs {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name != wantName {
			continue
		}
		if wantNS == "" {
			return true
		}
		ns, _ := m["namespace"].(string)
		if ns == "" {
			ns = hr.GetNamespace()
		}
		if ns == wantNS {
			return true
		}
	}
	return false
}

// httpRouteHostnames is every concrete hostname on an HTTPRoute. Wildcard
// entries are skipped because MagicDNS nodes are concrete hostnames.
func httpRouteHostnames(hr *unstructured.Unstructured) []string {
	hosts, found, err := unstructured.NestedStringSlice(hr.Object, "spec", "hostnames")
	if err != nil || !found {
		return nil
	}
	var out []string
	for _, h := range hosts {
		if h == "" || strings.HasPrefix(h, "*.") {
			continue
		}
		out = append(out, h)
	}
	return out
}

// httpRouteHostsOf returns the mesh node names (first DNS label) for each
// hostname on an HTTPRoute.
func httpRouteHostsOf(hr *unstructured.Unstructured) []string {
	return meshHosts(httpRouteHostnames(hr))
}

func httpRouteProxySpec(hr *unstructured.Unstructured, host string) proxySpec {
	return proxySpec{
		name:            proxyNameFor("HTTPRoute", host),
		hostname:        host,
		hostnames:       hostnamesFor(httpRouteHostnames(hr), host),
		parentKind:      "HTTPRoute",
		parentName:      hr.GetName(),
		parentNamespace: hr.GetNamespace(),
	}
}

func isNoMatchOrNotFound(err error) bool {
	return meta.IsNoMatchError(err) || apierrors.IsNotFound(err)
}

// SetupWithManager registers the HTTPRoute controller.
func (r *HTTPRouteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(newHTTPRoute(), builder.WithPredicates(ignoreOwnStatus())).
		Owns(&appsv1.Deployment{}).
		Named("headscale-httproute").
		Complete(r)
}
