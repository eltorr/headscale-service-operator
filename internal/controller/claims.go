// Deciding which parent a proxy belongs to.
//
// A proxy's name is derived from its parent: "<first DNS label>-mesh" for a
// hostname, "<tailnet hostname>-mesh" for a published Service,
// "egress-<namespace>-<name>" for an egress Service. Derived names can
// meet. gitlab.example.com and gitlab.staging.example.com both come to
// "gitlab-mesh", as does a published Service called gitlab, and if two
// parents simply wrote to that name they would
// share one Deployment, one key and one tailnet node: each reconcile
// overwrites the other's work, and deleting either removes the node for both.
//
// So every proxy has exactly one owner, recorded where parentage already is:
// the parent labels on its children. The auth-key Secret is the copy that
// decides, because it is created first and is already the record of which
// node the proxy is. A parent that finds the name owned by someone else is
// in one of two positions:
//
//   - It publishes the same hostname as the owner. That is ordinary -- paths
//     of one host split across several HTTPRoutes or Ingresses -- and such a
//     parent is an additional claimant. Nothing records it: it creates
//     nothing and changes nothing, and it is found again whenever it matters
//     by listing the parents that want the host, the way the Ingress to
//     HTTPRoute handoff always has. When the owner goes, the proxy is
//     relabelled for a remaining claimant in place, so the pod, its state and
//     its node carry on; they are torn down when the last claimant goes.
//   - It publishes a different hostname that merely reduces to the same name.
//     It is refused, and retried, until the owner is gone. It then enrols a
//     proxy of its own rather than inherit a node minted with another
//     parent's tags.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// ReasonProxyConflict is the Event reason on a parent whose proxy name is
// taken by another parent.
const ReasonProxyConflict = "ProxyNameConflict"

// ReasonNodeNotRemoved is the Event reason on a parent whose teardown left a
// tailnet node it could not show to be the proxy's own.
const ReasonNodeNotRemoved = "NodeNotRemoved"

// AnnHostnames records, on a proxy's auth-key Secret, the full hostnames its
// owner publishes through it, comma-separated. While the owner still names
// the host this is redundant -- the owner says the same. It matters once the
// owner has stopped naming it: the proxy then has to go either to another
// parent publishing that hostname or away, and the host label alone
// ("gitlab") cannot tell gitlab.example.com from gitlab.staging.example.com.
// An annotation, not a label, because a hostname can be longer than the 63
// characters a label value may have.
var AnnHostnames = key("hostnames")

// recordHostnames stamps the owner's hostnames on its auth-key Secret and
// reports whether that changed anything. A proxy with none (egress) carries
// no record.
func recordHostnames(secret *corev1.Secret, hostnames []string) bool {
	want := strings.Join(hostnames, ",")
	if want == "" || secret.Annotations[AnnHostnames] == want {
		return false
	}
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	secret.Annotations[AnnHostnames] = want
	return true
}

// errProxyConflict is returned from a reconcile that refused a host, so the
// workqueue retries it with its usual exponential backoff: the conflict ends
// when a person renames or removes one of the two parents, and there is no
// event to wake on when the owner merely stops wanting the host.
var errProxyConflict = errors.New("proxy name is owned by another parent")

// parentRef names the object a proxy follows.
type parentRef struct {
	kind, namespace, name string
}

// String is how a parent is named to people, in logs and Events. A published
// Service is a Service to them; "PublishedService" is only how its proxy's
// labels tell it from an egress proxy of the same Service.
func (p parentRef) String() string {
	kind := p.kind
	if kind == kindPublishedService {
		kind = "Service"
	}
	return kind + " " + p.namespace + "/" + p.name
}

// soleUse reports whether a proxy of this parent kind serves that one parent
// and can never be shared with, or passed on to, another: an egress proxy,
// which leads out to one target for one Service, and a published Service's
// device, which leads in to one Service. Only hostname proxies, which all
// forward to the same Gateway, are interchangeable between parents.
func soleUse(kind string) bool {
	return kind == "Service" || kind == kindPublishedService
}

func (s proxySpec) parent() parentRef {
	return parentRef{kind: s.parentKind, namespace: s.parentNamespace, name: s.parentName}
}

// childLabels is the full label set on the children of parent's proxy for
// one mesh host.
func childLabels(parent parentRef, host string) map[string]string {
	l := parentLabels(parent.kind, parent.namespace, parent.name)
	l[LabelHost] = host
	l[LabelManaged] = managedBy
	return l
}

// parentOf reads the parent labels off a child. ok is false for an object
// that carries none, which is then not a proxy child at all.
func parentOf(obj client.Object) (parentRef, bool) {
	l := obj.GetLabels()
	p := parentRef{kind: l[LabelParentKind], namespace: l[LabelParentNamespace], name: l[LabelParentName]}
	return p, p.kind != "" && p.name != ""
}

// ownerRecord is what a proxy's children say about whose it is.
type ownerRecord struct {
	parent parentRef
	// hostnames is AnnHostnames; nil on a proxy written before it existed.
	hostnames []string
}

// proxyOwner reports which parent the proxy called name is recorded for. The
// auth-key Secret decides. The Deployment is consulted only when that Secret
// is missing, so a proxy whose Secret someone deleted is still recognised as
// taken instead of being adopted by whoever reconciles next.
func proxyOwner(ctx context.Context, c client.Client, cfg Config, name string) (owner ownerRecord, found bool, err error) {
	records := []struct {
		name string
		obj  client.Object
	}{
		{proxySpec{name: name}.authKeySecretName(), &corev1.Secret{}},
		{name, &appsv1.Deployment{}},
	}
	for _, r := range records {
		err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: r.name}, r.obj)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return ownerRecord{}, false, err
		}
		if p, ok := parentOf(r.obj); ok {
			rec := ownerRecord{parent: p}
			if v := r.obj.GetAnnotations()[AnnHostnames]; v != "" {
				rec.hostnames = strings.Split(v, ",")
			}
			return rec, true, nil
		}
		// Labelled, but under another annotation domain: another operator's
		// proxy, or this one's from before the domain was changed. Without
		// this it would read as nobody's and be taken over, node and all.
		if d := otherDomainOf(r.obj.GetLabels()); d != "" {
			return ownerRecord{}, false, fmt.Errorf("%s/%s in the proxy namespace is filed under the annotation domain %q, not %q: it is left alone, and the name %q is not free", cfg.Namespace, r.name, d, domain, name)
		}
	}
	return ownerRecord{}, false, nil
}

// meshHostOf is the mesh node name for a hostname: its first DNS label.
// gitlab.example.com becomes "gitlab", which is what MagicDNS republishes
// under the tailnet's base domain.
func meshHostOf(hostname string) string {
	return strings.SplitN(hostname, ".", 2)[0]
}

// meshHosts is the distinct mesh hosts of a parent's hostnames, in order.
func meshHosts(hostnames []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hostnames {
		label := meshHostOf(h)
		if label == "" || seen[label] {
			continue
		}
		seen[label] = true
		out = append(out, label)
	}
	return out
}

// hostnamesFor is the subset of hostnames that reduce to one mesh host,
// lower-cased and sorted so two parents' sets can be compared.
func hostnamesFor(hostnames []string, host string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hostnames {
		h = strings.ToLower(h)
		if meshHostOf(h) != host || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// within reports whether every hostname in want is also in have.
func within(want, have []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// claim is one live, exposed parent's wish for a mesh host.
type claim struct {
	parent parentRef
	// hostnames are the full names it publishes that reduce to the host.
	// Empty for an egress Service, which publishes none.
	hostnames []string
	created   time.Time
}

func ingressClaim(cfg Config, ing *netv1.Ingress, host string) *claim {
	if !ing.DeletionTimestamp.IsZero() || !(&IngressReconciler{Cfg: cfg}).manages(ing) {
		return nil
	}
	names := hostnamesFor(ingressHostnames(ing), host)
	if len(names) == 0 {
		return nil
	}
	return &claim{
		parent:    parentRef{kind: "Ingress", namespace: ing.Namespace, name: ing.Name},
		hostnames: names,
		created:   ing.CreationTimestamp.Time,
	}
}

func httpRouteClaim(cfg Config, hr *unstructured.Unstructured, host string) *claim {
	if !hr.GetDeletionTimestamp().IsZero() || !(&HTTPRouteReconciler{Cfg: cfg}).manages(hr) {
		return nil
	}
	names := hostnamesFor(httpRouteHostnames(hr), host)
	if len(names) == 0 {
		return nil
	}
	return &claim{
		parent:    parentRef{kind: "HTTPRoute", namespace: hr.GetNamespace(), name: hr.GetName()},
		hostnames: names,
		created:   hr.GetCreationTimestamp().Time,
	}
}

// serviceClaim is an egress Service's claim on its proxy, or nil when it is
// being deleted or no longer carries the egress annotation. A Service has
// one proxy, so there is no host to ask about.
func serviceClaim(svc *corev1.Service) *claim {
	if _, _, annotated := egressTargetOf(svc); !annotated || !svc.DeletionTimestamp.IsZero() {
		return nil
	}
	return &claim{
		parent:  parentRef{kind: "Service", namespace: svc.Namespace, name: svc.Name},
		created: svc.CreationTimestamp.Time,
	}
}

// liveClaim looks one parent up and returns its claim on host, or nil when
// it no longer exists, is being deleted, is no longer exposed, or no longer
// names the host. A proxy whose recorded owner has no live claim is on its
// way out.
func liveClaim(ctx context.Context, c client.Client, cfg Config, p parentRef, host string) (*claim, error) {
	key := client.ObjectKey{Namespace: p.namespace, Name: p.name}
	switch p.kind {
	case "Ingress":
		var ing netv1.Ingress
		if err := c.Get(ctx, key, &ing); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		return ingressClaim(cfg, &ing, host), nil
	case "HTTPRoute":
		hr := newHTTPRoute()
		if err := c.Get(ctx, key, hr); err != nil {
			if routesAbsent(cfg, err) {
				return nil, nil
			}
			if meta.IsNoMatchError(err) {
				return nil, fmt.Errorf("looking up %s: %w", p, errRoutesUnknown(err))
			}
			return nil, client.IgnoreNotFound(err)
		}
		return httpRouteClaim(cfg, hr, host), nil
	case "Service":
		if !cfg.Egress {
			// Egress is off, so whether the Service still wants its proxy
			// is not this run's to judge, and the proxy is left as it is.
			if noteOnce("egress-off", p.String()) {
				log.FromContext(ctx).Info("a proxy is recorded for an egress Service, and EGRESS is off; it is taken to be live and left alone. Turn EGRESS on to have it looked after, or remove it by hand",
					"parent", p.String())
			}
			return &claim{parent: p}, nil
		}
		var svc corev1.Service
		if err := c.Get(ctx, key, &svc); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		return serviceClaim(&svc), nil
	case kindPublishedService:
		if !cfg.PublishServices {
			// Publishing is off, so whether the Service still wants its
			// device is not this run's to judge, and its device is left as
			// it is, the way a parent of an unknown kind's is.
			if noteOnce("publishing-off", p.String()+"/"+host) {
				log.FromContext(ctx).Info("a proxy is recorded for a published Service, and PUBLISH_SERVICES is off; it is taken to be live and left alone. Turn PUBLISH_SERVICES on to have it looked after, or remove it by hand",
					"parent", p.String(), "host", host)
			}
			return &claim{parent: p}, nil
		}
		var svc corev1.Service
		if err := c.Get(ctx, key, &svc); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		return publishedClaim(&svc, host), nil
	}
	// A kind this build does not know cannot be shown to be gone, and taking
	// a proxy from a parent that is still there is the worse mistake. So it
	// is live: its proxy is left alone, and whoever wanted the name is told
	// it is taken. A newer build's proxies look like this after a rollback.
	if noteOnce("unknown-kind", p.String()+"/"+host) {
		log.FromContext(ctx).Info("a proxy is recorded for a parent of a kind this build does not know; it cannot be shown to be gone, so it is taken to be live and its proxy is left alone",
			"parent", p.String(), "host", host)
	}
	return &claim{parent: p}, nil
}

// mayInherit reports whether obj could have been given the proxy in the first
// place. A proxy passed on keeps its node, with the tags it has, and a parent
// that is refused is never reconciled far enough to change them: handed one,
// it would hold a device under a tag it may not ask for.
func mayInherit(cfg Config, obj client.Object, hosts []string) bool {
	_, err := requestAllowed(cfg, obj.GetNamespace(), obj.GetAnnotations(), hosts)
	return err == nil
}

// claimsOn is every live, exposed Ingress and HTTPRoute that wants host,
// ordered by who would take the proxy over: HTTPRoutes first, as a host
// being migrated belongs with the route replacing its Ingress, then the
// oldest, then by name so the choice is stable. One the operator would refuse
// to publish is not among them (mayInherit).
func claimsOn(ctx context.Context, c client.Client, cfg Config, host string) ([]claim, error) {
	var out []claim

	routes := newHTTPRouteList()
	if err := c.List(ctx, routes); err != nil {
		// A cluster without the Gateway API has no routes to claim anything.
		// One where the operator watches routes does have the kind, and a
		// list that says otherwise has told us nothing about who wants host.
		if !routesAbsent(cfg, err) {
			if isNoMatchOrNotFound(err) {
				err = errRoutesUnknown(err)
			}
			return nil, fmt.Errorf("listing HTTPRoutes that publish %s: %w", host, err)
		}
	}
	for i := range routes.Items {
		if cl := httpRouteClaim(cfg, &routes.Items[i], host); cl != nil && mayInherit(cfg, &routes.Items[i], meshHosts(httpRouteHostnames(&routes.Items[i]))) {
			out = append(out, *cl)
		}
	}

	var ingresses netv1.IngressList
	if err := c.List(ctx, &ingresses); err != nil {
		return nil, err
	}
	for i := range ingresses.Items {
		if cl := ingressClaim(cfg, &ingresses.Items[i], host); cl != nil && mayInherit(cfg, &ingresses.Items[i], hostsOf(&ingresses.Items[i])) {
			out = append(out, *cl)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.parent.kind != b.parent.kind {
			return a.parent.kind == "HTTPRoute"
		}
		if !a.created.Equal(b.created) {
			return a.created.Before(b.created)
		}
		if a.parent.namespace != b.parent.namespace {
			return a.parent.namespace < b.parent.namespace
		}
		return a.parent.name < b.parent.name
	})
	return out, nil
}

// routesAbsent reports whether err, from reading HTTPRoutes, means the
// cluster has none because it does not serve the kind. That is only ever the
// reading on an operator that does not watch routes. One that does was
// started against a cluster serving them -- its HTTPRoute controller could
// not have started otherwise -- so "no such kind" at reconcile time is the
// API server's discovery failing, and the question of who else wants a proxy
// is unanswered. Answering it "nobody" tears down, or takes over, a proxy a
// live route owns or is about to inherit.
func routesAbsent(cfg Config, err error) bool {
	return cfg.SkipHTTPRoutes && isNoMatchOrNotFound(err)
}

// errRoutesUnknown wraps a "no such kind" answer for HTTPRoutes on an
// operator that watches them, so the log line says what to make of it.
func errRoutesUnknown(err error) error {
	return fmt.Errorf("the HTTPRoute kind could not be found although this operator watches HTTPRoutes, so discovery is failing and whether a route claims the proxy is not known; retrying (set WATCH_HTTPROUTES=false on a cluster without the Gateway API): %w", err)
}

// standing is where a parent stands with the proxy it would use.
type standing int

const (
	// standOwner: the proxy is this parent's to create or keep.
	standOwner standing = iota
	// standClaimant: another parent owns it and publishes the same
	// hostname. There is nothing for this parent to do.
	standClaimant
	// standRefused: another parent owns it for a different hostname.
	standRefused
	// standOrphaned: the proxy is recorded for a parent that no longer
	// wants it, and has to be released before anyone can use the name.
	standOrphaned
	// standHeld: as standOrphaned, but the release is being held back by
	// DRY_RUN or the teardown brake. The parent creates nothing and waits.
	standHeld
)

// standingOf decides whether spec's parent may write to the proxy spec
// names. The owner's claim is returned with a refusal, and its parent alone
// with an orphan, so each can be acted on.
func standingOf(ctx context.Context, c client.Client, cfg Config, spec proxySpec) (standing, *claim, error) {
	rec, found, err := proxyOwner(ctx, c, cfg, spec.name)
	if err != nil {
		return standRefused, nil, err
	}
	owner := rec.parent
	if !found || owner == spec.parent() {
		return standOwner, nil, nil
	}
	live, err := liveClaim(ctx, c, cfg, owner, spec.hostname)
	if err != nil {
		return standRefused, nil, err
	}
	switch {
	case live == nil:
		return standOrphaned, &claim{parent: owner}, nil
	case soleUse(spec.parentKind) || soleUse(owner.kind):
		// An egress proxy, and a published Service's device, belong to one
		// Service; there is no hostname for a second parent to share. A
		// route must not ride along on a device that forwards to one
		// Service, nor a Service on one that forwards to the Gateway.
		return standRefused, live, nil
	case !within(spec.hostnames, live.hostnames):
		return standRefused, live, nil
	case spec.parentKind == "HTTPRoute" && owner.kind == "Ingress":
		// The migration case: an HTTPRoute created beside the Ingress it
		// replaces takes the proxy over at once, so removing the Ingress
		// afterwards has nothing left to hand off. Taking it over is a
		// relabelling, which a dry run does not do: the route rides along
		// as any other claimant until it is allowed.
		if cfg.DryRun {
			wouldDo(ctx, "take the proxy over from the Ingress this HTTPRoute replaces, relabelling it in place and keeping its node",
				"proxy", spec.name, "host", spec.hostname, "from", owner.String(), "to", spec.parent().String(),
				"why", "an HTTPRoute publishing the same hostname as an Ingress is taken to be replacing it")
			return standClaimant, live, nil
		}
		return standOwner, nil, nil
	}
	return standClaimant, live, nil
}

// settle is standingOf with orphans dealt with: a proxy recorded for a
// parent that no longer wants it is released on that parent's behalf, and
// the question asked again.
//
// The parent's own reconcile normally does that release, and usually gets
// there first. It does not when the parent vanished without its finalizer
// running, or when a parent waiting for the name retries before the one that
// just dropped it has been reconciled. Releasing here, by the same rules,
// means the outcome does not depend on who arrives first: the proxy goes on
// in place under a parent publishing its hostname, or it is torn down and
// the newcomer enrols its own. Simply relabelling it for the newcomer would
// hand over a node minted with someone else's tags.
//
// The release is never the newcomer's own teardown, so no node is looked
// for by name on its account (rec and obj are the newcomer, for the Warning
// that says a node may have been left).
func settle(ctx context.Context, c client.Client, hs headscale.API, cfg Config, spec proxySpec, rec record.EventRecorder, obj runtime.Object) (standing, *claim, error) {
	st, other, err := standingOf(ctx, c, cfg, spec)
	if err != nil || st != standOrphaned {
		return st, other, err
	}
	if err := releaseProxies(ctx, c, hs, cfg, other.parent, []string{spec.hostname}, noHostnames,
		releaser{rec: rec, obj: obj, why: fmt.Sprintf("%s, which it is recorded for, no longer wants it, and %s needs the name", other.parent, spec.parent())}); err != nil {
		if isHeld(err) {
			// Not released, on purpose. The name stays taken and the
			// newcomer waits, without being told its hostname is refused.
			return standHeld, other, nil
		}
		return standRefused, nil, fmt.Errorf("releasing the proxy left by %s: %w", other.parent, err)
	}
	st, other, err = standingOf(ctx, c, cfg, spec)
	if err == nil && st == standOrphaned {
		err = fmt.Errorf("proxy %s is still recorded for %s after being released; retrying", spec.name, other.parent)
	}
	return st, other, err
}

// refuse reports a parent whose proxy name is taken: a log line, and an
// Event on the parent, where the person who wrote it will look.
func refuse(ctx context.Context, rec record.EventRecorder, obj runtime.Object, cfg Config, spec proxySpec, owner *claim) string {
	hostnames := spec.hostnames
	what := "the egress proxy for " + spec.parent().String()
	switch {
	case len(hostnames) > 0:
		what = strings.Join(hostnames, ", ")
	case spec.parentKind == kindPublishedService:
		what = fmt.Sprintf("%s as the tailnet device %q", spec.parent(), spec.hostname)
	}
	held := ""
	if len(owner.hostnames) > 0 {
		held = fmt.Sprintf(", which publishes %s; both reduce to the mesh name %q", strings.Join(owner.hostnames, ", "), spec.hostname)
	}
	msg := fmt.Sprintf("Not publishing %s: the proxy %s/%s it would use already belongs to %s%s. Nothing was created or changed. Rename or remove one of the two; this is retried.",
		what, cfg.Namespace, spec.name, owner.parent, held)
	log.FromContext(ctx).Info("refused: proxy name is owned by another parent",
		"proxy", spec.name, "host", spec.hostname, "hostnames", hostnames,
		"owner", owner.parent.String(), "ownerHostnames", owner.hostnames)
	if rec != nil {
		rec.Event(obj, corev1.EventTypeWarning, ReasonProxyConflict, msg)
	}
	return msg
}

// proxyNameFor is the name stem of the proxy a parent of this kind has for a
// mesh host. For an egress Service the two are the same string. A published
// Service's is named like a route's, so that the two meet on one name when
// they would be one name on the tailnet.
func proxyNameFor(kind, host string) string {
	if kind == "Service" {
		return host
	}
	return host + "-mesh"
}

// handOver relabels every child of from's proxy for host, so the proxy
// carries on under another parent with its pod, state and node untouched.
//
// The auth-key Secret goes last. It is the copy that decides ownership, so
// until everything else has moved the proxy still counts as from's, and a
// handover interrupted half-way is simply done again on the retry. Moving it
// first would leave the stragglers labelled for a parent that no longer owns
// the proxy, where that parent's own cleanup would delete them.
func handOver(ctx context.Context, c client.Client, cfg Config, from parentRef, host string, to map[string]string) error {
	sel := client.MatchingLabels(parentLabels(from.kind, from.namespace, from.name))
	sel[LabelHost] = host
	var authKeys []client.Object
	for _, list := range []client.ObjectList{
		&appsv1.DeploymentList{},
		&corev1.ConfigMapList{},
		&corev1.ServiceAccountList{},
		&rbacv1.RoleList{},
		&rbacv1.RoleBindingList{},
		&corev1.SecretList{},
	} {
		if err := c.List(ctx, list, client.InNamespace(cfg.Namespace), sel); err != nil {
			return err
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return err
		}
		for _, item := range items {
			obj := item.(client.Object)
			if _, isSecret := obj.(*corev1.Secret); isSecret && strings.HasSuffix(obj.GetName(), "-authkey") {
				authKeys = append(authKeys, obj)
				continue
			}
			if err := relabelObject(ctx, c, obj, to); err != nil {
				return err
			}
		}
	}
	for _, obj := range authKeys {
		if err := relabelObject(ctx, c, obj, to); err != nil {
			return err
		}
	}
	return nil
}

// disposal is what ending a parent's hold on one host's proxy comes to.
type disposal struct {
	// to is the parent the proxy's children are relabelled for. Nil means
	// the proxy is torn down.
	to *parentRef
	// heir says to is taking the proxy over now. When false, to already owns
	// it and only stragglers of an interrupted takeover are sent after it.
	heir bool
}

// planRelease decides what releasing parent's proxy for host comes to,
// without doing it. It is separate from releaseProxies so that the reaper's
// dry run reports the same decision a real pass would act on.
//
// What makes another parent a claimant rather than a stranger is that it
// publishes the hostname the proxy was for. That is read from the record on
// the proxy; current, the parent's hostnames for the host as it stands now,
// is the fallback for a proxy written before the record existed. With
// neither, any parent wanting the host keeps the proxy alive, which is how
// it always was.
func planRelease(ctx context.Context, c client.Client, cfg Config, parent parentRef, host string, current func(host string) []string) (disposal, error) {
	rec, found, err := proxyOwner(ctx, c, cfg, proxyNameFor(parent.kind, host))
	if err != nil {
		return disposal{}, err
	}
	if owner := rec.parent; found && owner != parent {
		// Not this parent's: it was a claimant, or was refused, or the proxy
		// has been taken over. Its node is not ours to delete. Any child
		// still carrying this parent's labels was caught mid-way through a
		// takeover; it is sent after the rest.
		return disposal{to: &owner}, nil
	}
	// An egress proxy, and a published Service's device, serve one Service
	// and are never passed on.
	if soleUse(parent.kind) {
		return disposal{}, nil
	}
	claims, err := claimsOn(ctx, c, cfg, host)
	if err != nil {
		return disposal{}, err
	}
	published := rec.hostnames
	if len(published) == 0 {
		published = current(host)
	}
	for i := range claims {
		if claims[i].parent == parent {
			continue
		}
		if len(published) == 0 || within(claims[i].hostnames, published) {
			return disposal{to: &claims[i].parent, heir: true}, nil
		}
	}
	return disposal{}, nil
}

// releaseProxies ends a parent's hold on its proxies for hosts: each is
// passed to another claimant of the same hostname if there is one, and torn
// down otherwise -- node first, then children. planRelease decides which.
//
// by says who is asking. It matters only for a proxy with no recorded key
// id: its node is looked for without one on its own parent's teardown and
// nowhere else (removeProxyNode).
//
// An error means "try again later". Callers requeue; they never block.
func releaseProxies(ctx context.Context, c client.Client, hs headscale.API, cfg Config, parent parentRef, hosts []string, current func(host string) []string, by releaser) error {
	l := log.FromContext(ctx)
	why := by.why
	if why == "" {
		why = "the parent it is recorded for no longer wants it"
	}

	// held is what DRY_RUN or the teardown brake kept from being done. The
	// rest is still done, and the caller is told at the end that something
	// remains.
	var held error
	var doomed []string
	for _, host := range hosts {
		plan, err := planRelease(ctx, c, cfg, parent, host, current)
		if err != nil {
			return err
		}
		proxy := proxyNameFor(parent.kind, host)
		kv := []any{"proxy", proxy, "host", host, "parent", parent.String(), "why", why}
		switch {
		case plan.to == nil && cfg.DryRun:
			wouldDo(ctx, "tear down a proxy: remove the headscale node its auth-key Secret records, then delete its objects",
				append(kv, "keyID", recordedKeyID(ctx, c, cfg, proxy))...)
			held = heldByDryRun("proxy %s of %s was not torn down", proxy, parent)
		case plan.to == nil:
			if err := brakeTeardown(ctx, cfg, proxy, fmt.Sprintf("the proxy %s/%s for %q", cfg.Namespace, proxy, host), by); err != nil {
				held = err
				continue
			}
			doomed = append(doomed, host)
		case cfg.DryRun:
			what := "relabel what is left of the proxy for the parent that already owns it"
			if plan.heir {
				what = "pass the proxy on to a parent that still publishes its hostname, keeping its node"
			}
			wouldDo(ctx, what, append(kv, "to", plan.to.String())...)
			held = heldByDryRun("proxy %s of %s was not relabelled for %s", proxy, parent, plan.to)
		default:
			if err := handOver(ctx, c, cfg, parent, host, childLabels(*plan.to, host)); err != nil {
				return err
			}
			if plan.heir {
				l.Info("host is still claimed; passed its proxy on, keeping the mesh node",
					"host", host, "from", parent.String(), "to", plan.to.String())
			}
		}
	}

	// Nodes first, for every host, before any child is deleted: the auth-key
	// Secret is the record of which node belongs to a proxy.
	for _, host := range doomed {
		spec := proxySpec{name: proxyNameFor(parent.kind, host), hostname: host}
		if err := removeProxyNode(ctx, c, hs, cfg, spec, by); err != nil {
			return fmt.Errorf("host %s: removing headscale node: %w", host, err)
		}
	}
	// The proxy objects live in a different namespace than the parent, so no
	// owner reference can garbage-collect them; they go by their labels.
	for _, host := range doomed {
		if err := cleanupHostChildren(ctx, c, cfg, parent.kind, parent.namespace, parent.name, host); err != nil {
			return fmt.Errorf("host %s: removing proxy objects: %w", host, err)
		}
	}
	return held
}

// recordedKeyID is the key id on a proxy's auth-key Secret, for a log line
// only: "" when there is none or it could not be read.
func recordedKeyID(ctx context.Context, c client.Client, cfg Config, proxy string) string {
	var secret corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: proxySpec{name: proxy}.authKeySecretName()}, &secret); err != nil {
		return ""
	}
	return secret.Labels[LabelKeyID]
}

// releaseUnwanted releases every proxy labelled for parent whose host is not
// in keep. Run on each reconcile of a live parent it is what takes a host
// off the tailnet when the parent is edited to stop naming it; run with
// nothing to keep it is the parent's whole teardown, and only then does the
// caller pass a releaser that is the parent's own.
func releaseUnwanted(ctx context.Context, c client.Client, hs headscale.API, cfg Config, parent parentRef, keep []string, current func(host string) []string, by releaser) error {
	have, err := proxyHostsOf(ctx, c, cfg, parent)
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, h := range keep {
		kept[h] = true
	}
	var unwanted []string
	for _, h := range have {
		if !kept[h] {
			unwanted = append(unwanted, h)
		}
	}
	if len(unwanted) == 0 {
		return nil
	}
	return releaseProxies(ctx, c, hs, cfg, parent, unwanted, current, by)
}

// releaseAll is a parent's teardown: every proxy it has, found by its
// labels rather than by the hosts it names today, and then whatever else
// carries its labels. By the time that sweep runs nothing of another
// parent's is left under them -- a proxy passed on has been relabelled.
func releaseAll(ctx context.Context, c client.Client, hs headscale.API, cfg Config, parent parentRef, current func(host string) []string, by releaser) error {
	if err := releaseUnwanted(ctx, c, hs, cfg, parent, nil, current, by); err != nil {
		return err
	}
	if cfg.DryRun {
		// The sweep deletes by label without looking, so a dry run looks.
		left, err := childrenOf(ctx, c, cfg, parent)
		if err != nil || len(left) == 0 {
			return err
		}
		wouldDo(ctx, "delete what is left in the proxy namespace under a parent's labels",
			"parent", parent.String(), "objects", left, "why", by.why)
		return heldByDryRun("%d objects labelled for %s were not deleted", len(left), parent)
	}
	return cleanupChildren(ctx, c, cfg, parent.kind, parent.namespace, parent.name)
}
