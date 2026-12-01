// Cleaning up what no finalizer got to.
//
// The finalizer covers deliberate deletion, and reconcile covers a hostname
// taken off a live parent. Neither runs for a parent that went away while
// the operator was down, or lost its finalizer by hand, or whose cleanup an
// earlier build left half done. Only a periodic look at what exists finds
// those.
//
// What the reaper may remove is decided by recorded identity, not by tags or
// names. It used to compare the names of nodes carrying the first default
// tag against the hostnames the cluster wanted and delete the difference.
// That deleted proxies somebody built by hand under the same tag, could
// delete a live proxy headscale had renamed "gitlab-1", never looked at a
// node enrolled under an allowed tag override, and left every Kubernetes
// object behind.
//
// The record is the parent labels on a proxy's objects, and the pre-auth key
// id on its auth-key Secret. A proxy whose recorded parent no longer wants it
// is released by the code that parent's own reconcile would have run, which
// removes the node that joined with the recorded key and then the objects. A
// node no Secret records is not provably the operator's, whatever its tags,
// and is left alone unless the operator's owner has said otherwise.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// Reaper removes proxies whose parent is gone, and, only when told to,
// tagged nodes that nothing in the cluster records.
type Reaper struct {
	client.Client
	HS  headscale.API
	Cfg Config
	// DryRun logs what would be removed, one line per object or node,
	// without removing it.
	DryRun bool
	// ReapUnrecorded allows deleting a node that carries a managed tag and
	// joined with a single-use key, but whose key no auth-key Secret records
	// (REAP_UNRECORDED). Off by default: such a node cannot be told from a
	// proxy somebody enrolled by hand with a key of their own.
	ReapUnrecorded bool
	// SkipHTTPRoutes is set when the operator does not watch HTTPRoutes
	// (WATCH_HTTPROUTES=false). Routes are then not listed, and a proxy
	// recorded for one is left alone: whether its route exists is not
	// something this operator has been asked to know.
	SkipHTTPRoutes bool

	// PassTimeout bounds one pass. Zero means the default (passTimeout).
	PassTimeout time.Duration

	// noted is what has been said once already. Only the reap loop touches
	// it, so it needs no lock.
	noted map[string]bool
}

// Start satisfies manager.Runnable.
func (rp *Reaper) Start(ctx context.Context) error {
	l := log.FromContext(ctx).WithName("reaper")
	t := time.NewTicker(rp.Cfg.ResyncInterval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			rp.pass(ctx, l)
		}
	}
}

// defaultPassTimeout is how long one pass may take. A pass is a handful of
// lists and one call to headscale per removal; minutes means something is
// stuck, not slow.
const defaultPassTimeout = 2 * time.Minute

func (rp *Reaper) passTimeout() time.Duration {
	d := rp.PassTimeout
	if d <= 0 {
		d = defaultPassTimeout
	}
	// Never longer than the gap to the next pass: the ticker does not wait.
	if every := rp.Cfg.ResyncInterval; every > 0 && d > every {
		d = every
	}
	return d
}

// pass runs reap once, inside a deadline, and says when it began and how it
// ended.
//
// Both exist because of a pass that never ended. A read through the cache
// waits for its informer to sync; an informer RBAC refuses never does, and
// the reaper sat in its first pass for as long as the pod lived with
// nothing in the log to tell that from a reaper with nothing to do. With a
// deadline the read gives up and the next tick tries again; with a line at
// each end, a pass that started and did not finish is there to be seen.
func (rp *Reaper) pass(ctx context.Context, l lineLogger) {
	timeout := rp.passTimeout()
	began := rp.Cfg.now()
	l.Info("reap pass started", "dryRun", rp.dry(), "reapUnrecorded", rp.ReapUnrecorded, "timeout", timeout.String())

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := rp.reap(ctx, l)
	took := rp.Cfg.now().Sub(began).String()

	switch {
	case err == nil:
		l.Info("reap pass finished", "took", took)
		return
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		l.Error(err, "reap pass gave up at its timeout and removed nothing further; will retry next interval. A read that never returns is usually an informer that cannot sync: check that the operator's Role and ClusterRole grant list and watch for every kind it reads, in the namespaces its cache watches",
			"timeout", timeout.String())
	default:
		// Never fatal: a control plane blip must not take the operator
		// down, and the next tick retries anyway.
		l.Error(err, "reap pass failed; will retry next interval")
		var ae *headscale.APIError
		if headscale.Unauthorized(err) && errors.As(err, &ae) {
			logRejectedKey(l.Error, rp.Cfg, ae.Status)
		}
	}
	l.Info("reap pass finished", "took", took, "failed", true)
}

// dry reports whether this pass removes nothing. Either setting does it:
// REAP_DRY_RUN is the reaper's own, and DRY_RUN covers the whole operator.
func (rp *Reaper) dry() bool { return rp.DryRun || rp.Cfg.DryRun }

// hs is headscale as the reaper may use it: with DRY_RUN on, the calls that
// change the tailnet are refused underneath whatever the pass decides.
func (rp *Reaper) hs() headscale.API { return guardAPI(rp.Cfg, rp.HS) }

// once reports whether what has not been said about subject before. A node
// that is left alone stays left alone, and saying so every pass would bury
// the lines that change.
func (rp *Reaper) once(what, subject string) bool {
	if rp.noted == nil {
		rp.noted = map[string]bool{}
	}
	k := what + "/" + subject
	if rp.noted[k] {
		return false
	}
	rp.noted[k] = true
	return true
}

// proxyKinds is every kind of object a proxy is made of, in the proxy
// namespace. Parentage is read from the metadata of these and of nothing
// else. Pods and ReplicaSets are deliberately absent: they carry whatever
// labels the pod template had when they were created, and a template is not
// rewritten when a proxy changes parent (that would restart the pod). A
// proxy handed from an Ingress to an HTTPRoute therefore still has pods
// saying "Ingress", and reading them would invent a second owner that is
// gone, and tear the proxy down.
var proxyKinds = []struct {
	kind string
	list func() client.ObjectList
}{
	{"Secret", func() client.ObjectList { return &corev1.SecretList{} }},
	{"Deployment", func() client.ObjectList { return &appsv1.DeploymentList{} }},
	{"ConfigMap", func() client.ObjectList { return &corev1.ConfigMapList{} }},
	{"ServiceAccount", func() client.ObjectList { return &corev1.ServiceAccountList{} }},
	{"Role", func() client.ObjectList { return &rbacv1.RoleList{} }},
	{"RoleBinding", func() client.ObjectList { return &rbacv1.RoleBindingList{} }},
	{"Service", func() client.ObjectList { return &corev1.ServiceList{} }},
	{"PersistentVolumeClaim", func() client.ObjectList { return &corev1.PersistentVolumeClaimList{} }},
}

// proxyObject is one object of a proxy, with the kind to call it in a log.
type proxyObject struct {
	kind string
	obj  client.Object
}

// proxyGroup is everything in the proxy namespace labelled for one parent
// and one mesh host: a proxy, or what is left of one.
type proxyGroup struct {
	parent  parentRef
	host    string
	objects []proxyObject
}

// keyID is the pre-auth key id recorded on the group's auth-key Secret, or
// "" when it has no such Secret or the Secret records none.
func (g *proxyGroup) keyID() string {
	want := proxySpec{name: proxyNameFor(g.parent.kind, g.host)}.authKeySecretName()
	for _, o := range g.objects {
		if o.kind == "Secret" && o.obj.GetName() == want {
			return o.obj.GetLabels()[LabelKeyID]
		}
	}
	return ""
}

// proxies reads the proxy namespace: the groups of objects by recorded
// parent and host, and every pre-auth key id recorded on a Secret there.
//
// It also returns the hosts of proxies filed under another annotation
// domain. They are not this operator's to judge or release, but their nodes
// are somebody's, and a node named for one is left alone like the node of
// any proxy with no recorded key.
func (rp *Reaper) proxies(ctx context.Context) (groups []*proxyGroup, recorded map[string]bool, otherHosts map[string]string, err error) {
	type key struct {
		parent parentRef
		host   string
	}
	index := map[key]*proxyGroup{}
	recorded = map[string]bool{}
	otherHosts = map[string]string{}

	for _, k := range proxyKinds {
		list := k.list()
		if err := rp.List(ctx, list, client.InNamespace(rp.Cfg.Namespace)); err != nil {
			return nil, nil, nil, fmt.Errorf("listing %ss in %s: %w", k.kind, rp.Cfg.Namespace, err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, item := range items {
			obj := item.(client.Object)
			labels := obj.GetLabels()
			if other := otherDomainOf(labels); other != "" {
				for key, host := range labels {
					if nameOf(key) == nameOf(LabelHost) && host != "" {
						otherHosts[host] = obj.GetName() + " (annotation domain " + other + ")"
					}
				}
			}
			if id := labels[LabelKeyID]; id != "" && k.kind == "Secret" {
				recorded[id] = true
			}
			// A key recorded under another annotation domain belongs to a
			// proxy all the same, and its node is not a stray.
			if k.kind == "Secret" && otherDomainOf(labels) != "" {
				for key, id := range labels {
					if nameOf(key) == nameOf(LabelKeyID) && id != "" {
						recorded[id] = true
					}
				}
			}
			parent, ok := parentOf(obj)
			host := labels[LabelHost]
			if !ok || host == "" {
				// Not a proxy's object, or not one that says which proxy.
				continue
			}
			gk := key{parent, host}
			g := index[gk]
			if g == nil {
				g = &proxyGroup{parent: parent, host: host}
				index[gk] = g
				groups = append(groups, g)
			}
			g.objects = append(g.objects, proxyObject{kind: k.kind, obj: obj})
		}
	}
	// A stable order, so two passes over the same cluster log the same lines.
	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if a.host != b.host {
			return a.host < b.host
		}
		return a.parent.String() < b.parent.String()
	})
	return groups, recorded, otherHosts, nil
}

// liveParents is every object that could be a proxy's parent, as listed at
// one moment. It is listed, not looked up one parent at a time, so that a
// list that fails stops the pass: a lookup that fails for one parent is too
// easily read as that parent being gone.
type liveParents struct {
	cfg       Config
	ingresses map[client.ObjectKey]*netv1.Ingress
	routes    map[client.ObjectKey]*unstructured.Unstructured
	services  map[client.ObjectKey]*corev1.Service
	// routesListed is false when HTTPRoutes were not looked at.
	routesListed bool
	// exposing counts the parents that want something on the tailnet now.
	exposing int
}

func (rp *Reaper) parents(ctx context.Context) (*liveParents, error) {
	p := &liveParents{
		cfg:       rp.Cfg,
		ingresses: map[client.ObjectKey]*netv1.Ingress{},
		routes:    map[client.ObjectKey]*unstructured.Unstructured{},
		services:  map[client.ObjectKey]*corev1.Service{},
	}

	var ingresses netv1.IngressList
	if err := rp.List(ctx, &ingresses); err != nil {
		return nil, fmt.Errorf("listing Ingresses: %w", err)
	}
	irc := &IngressReconciler{Cfg: rp.Cfg}
	for i := range ingresses.Items {
		ing := &ingresses.Items[i]
		p.ingresses[client.ObjectKeyFromObject(ing)] = ing
		if ing.DeletionTimestamp.IsZero() && irc.manages(ing) && len(hostsOf(ing)) > 0 {
			p.exposing++
		}
	}

	if !rp.SkipHTTPRoutes {
		// Every error counts, "no such kind" included. The operator watches
		// HTTPRoutes, so the kind is served; an answer that it is not means
		// discovery is failing, and treating that as "no routes" would make
		// every proxy that belongs to a route look abandoned.
		routes := newHTTPRouteList()
		if err := rp.List(ctx, routes); err != nil {
			return nil, fmt.Errorf("listing HTTPRoutes: %w", err)
		}
		hrc := &HTTPRouteReconciler{Cfg: rp.Cfg}
		for i := range routes.Items {
			hr := &routes.Items[i]
			p.routes[client.ObjectKeyFromObject(hr)] = hr
			if hr.GetDeletionTimestamp().IsZero() && hrc.manages(hr) && len(httpRouteHostsOf(hr)) > 0 {
				p.exposing++
			}
		}
		p.routesListed = true
	}

	var services corev1.ServiceList
	if err := rp.List(ctx, &services); err != nil {
		return nil, fmt.Errorf("listing Services: %w", err)
	}
	for i := range services.Items {
		svc := &services.Items[i]
		p.services[client.ObjectKeyFromObject(svc)] = svc
		if p.cfg.Egress && serviceClaim(svc) != nil {
			p.exposing++
		}
		// Published on the tailnet, which is a claim of its own; a Service
		// can be that and an egress one at once.
		if rp.Cfg.PublishServices && svc.DeletionTimestamp.IsZero() && publishes(svc) {
			p.exposing++
		}
	}
	return p, nil
}

// claim is the recorded parent's claim on host, or nil when it has none: it
// no longer exists, is being deleted, is no longer exposed, or no longer
// names the host. known is false when that cannot be told, and the proxy
// must then be left alone.
func (p *liveParents) claim(ref parentRef, host string) (cl *claim, known bool) {
	key := client.ObjectKey{Namespace: ref.namespace, Name: ref.name}
	switch ref.kind {
	case "Ingress":
		if ing := p.ingresses[key]; ing != nil {
			return ingressClaim(p.cfg, ing, host), true
		}
		return nil, true
	case "HTTPRoute":
		if !p.routesListed {
			return nil, false
		}
		if hr := p.routes[key]; hr != nil {
			return httpRouteClaim(p.cfg, hr, host), true
		}
		return nil, true
	case "Service":
		if !p.cfg.Egress {
			// Not this run's to judge; see liveClaim.
			return nil, false
		}
		if svc := p.services[key]; svc != nil {
			return serviceClaim(svc), true
		}
		return nil, true
	case kindPublishedService:
		if !p.cfg.PublishServices {
			// Not this run's to judge; see liveClaim.
			return nil, false
		}
		if svc := p.services[key]; svc != nil {
			return publishedClaim(svc, host), true
		}
		return nil, true
	}
	// A kind this build does not know cannot be shown to be gone. Not
	// known, never "no claim": the proxy is left alone.
	return nil, false
}

// reap is one pass. Everything is read before anything is removed, and a
// read that fails ends the pass: no list that came back with an error is
// ever taken to mean there is nothing there.
func (rp *Reaper) reap(ctx context.Context, l lineLogger) error {
	// The tags a node of the operator's can carry: the defaults and the
	// overrides its owner allows. Without any there is nothing to tell an
	// operator node from a person's device.
	managed := rp.Cfg.allowedTags()
	if len(managed) == 0 {
		l.Info("no managed tag configured (NODE_TAGS); skipping reap rather than consider untagged nodes")
		return nil
	}

	// Each thing is read before what must already exist for it to exist.
	//
	// The nodes first, then the proxy namespace. A proxy's auth-key Secret
	// is written before its pod can start, so a node that is seen has its
	// Secret in the cluster by then; read the other way round, a node that
	// joined between the two reads had no record in view, looked
	// unrecorded, and could be deleted minutes into its life.
	//
	// The proxy namespace before the parents, for the same reason one step
	// up. A proxy is created by its parent's reconcile, so a proxy that is
	// seen has a parent that existed before it; a parent created between
	// those two reads would otherwise have a proxy and no parent, and be
	// torn down.
	nodes, err := rp.hs().ListNodes(ctx)
	if err != nil {
		return fmt.Errorf("listing headscale nodes: %w", err)
	}
	groups, recorded, otherHosts, err := rp.proxies(ctx)
	if err != nil {
		return err
	}
	parents, err := rp.parents(ctx)
	if err != nil {
		return err
	}

	// Refuse to act when nothing at all is exposed. If the lists came back
	// empty because of a problem rather than because nothing is wanted,
	// every proxy would look abandoned at once. Skipping a pass is
	// recoverable; deleting a tailnet's services is not.
	if parents.exposing == 0 {
		l.Info("no exposed Ingress, HTTPRoute, published Service or egress Service resolved; skipping reap rather than risk treating every proxy as abandoned")
		return nil
	}

	byKey := map[string]*headscale.Node{}
	for i := range nodes {
		if id := nodes[i].KeyID(); id != "" {
			byKey[id] = &nodes[i]
		}
	}

	var errs []error
	// hosts is every mesh host something in the proxy namespace is for,
	// with its proxy's name.
	hosts := map[string]string{}
	for host, what := range otherHosts {
		hosts[host] = what
	}
	for _, g := range groups {
		proxy := proxyNameFor(g.parent.kind, g.host)
		hosts[g.host] = proxy

		cl, known := parents.claim(g.parent, g.host)
		if !known {
			if rp.once("unknown-parent", proxy+"/"+g.parent.String()) {
				l.Info("left alone: whether the proxy's recorded parent still exists cannot be checked, because this operator does not watch that kind or does not know it",
					"proxy", proxy, "host", g.host, "parent", g.parent.String())
			}
			continue
		}
		if cl != nil {
			continue
		}
		if err := rp.release(ctx, l, g, byKey, managed); err != nil {
			errs = append(errs, fmt.Errorf("proxy %s left by %s: %w", proxy, g.parent, err))
		}
	}

	for i := range nodes {
		if err := rp.unrecorded(ctx, l, &nodes[i], recorded, hosts, managed); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// release deals with one proxy whose recorded parent has no claim on it any
// more, the way that parent's reconcile would have: passed on to another
// parent publishing the same hostname, or torn down, node first.
func (rp *Reaper) release(ctx context.Context, l lineLogger, g *proxyGroup, byKey map[string]*headscale.Node, managed []string) error {
	proxy := proxyNameFor(g.parent.kind, g.host)
	plan, err := planRelease(ctx, rp.Client, rp.Cfg, g.parent, g.host, noHostnames)
	if err != nil {
		return err
	}
	kv := []any{"proxy", proxy, "host", g.host, "parent", g.parent.String()}

	var node *headscale.Node
	if plan.to == nil {
		node = byKey[g.keyID()]
		// The key id says the operator enrolled the node. A node that no
		// longer carries any tag the operator hands out has since been
		// changed by somebody, and what they made of it is not known here.
		if node != nil && !hasAnyTag(node, managed) {
			if rp.once("retagged", proxy) {
				l.Info("left alone: the proxy's parent is gone, but its node carries none of the operator's tags, so somebody has changed it since it was enrolled. Remove the node and the proxy's objects by hand if they are not wanted",
					append(kv, "nodeID", node.ID, "nodeTags", node.Tags, "managedTags", managed)...)
			}
			return nil
		}
	}

	if !rp.dry() {
		// The reaper acts for a parent that is gone, never as one, so a proxy
		// with no recorded key id has no node removed for it here: the
		// reaper does not delete on a name match.
		err := releaseProxies(ctx, rp.Client, rp.hs(), rp.Cfg, g.parent, []string{g.host}, noHostnames,
			releaser{why: "the parent it is recorded for is gone or no longer wants it"})
		if isHeld(err) {
			// The teardown brake, which has said so itself. Nothing was
			// removed for this proxy, and the next pass asks again.
			l.Info("left for a later pass: the limit on teardowns (MAX_TEARDOWNS) has been reached", kv...)
			return nil
		}
		if err != nil {
			return err
		}
	}
	// In a dry run this is the whole of what happens: one line for each
	// thing a real pass would have removed.
	say := func(would, did string) string {
		if rp.dry() {
			return would
		}
		return did
	}
	if plan.to != nil {
		l.Info(say("would pass the proxy on to a parent that still wants it, keeping its node and removing nothing",
			"passed the proxy on to a parent that still wants it, keeping its node"),
			"proxy", proxy, "host", g.host, "from", g.parent.String(), "to", plan.to.String())
		return nil
	}
	if node != nil {
		l.Info(say("would remove headscale node: its proxy's parent is gone", "removed headscale node: its proxy's parent is gone"),
			append(kv, "nodeID", node.ID, "nodeName", nodeName(node), "keyID", node.KeyID())...)
	}
	for _, o := range g.objects {
		l.Info(say("would delete proxy object: its parent is gone", "deleted proxy object: its parent is gone"),
			append(kv, "kind", o.kind, "name", o.obj.GetName(), "namespace", o.obj.GetNamespace())...)
	}
	return nil
}

// unrecorded decides about one node whose key no auth-key Secret records.
//
// Such a node is not provably the operator's. Headscale keys carry no
// description the operator could mark its own with, and people enrol proxies
// by hand under the same tags, with pre-auth keys too. Two things can still
// be said. The operator mints only single-use keys, so a node that joined
// with a reusable one is certainly not its own and is never touched. A
// single-use key with no record is either a proxy whose objects are all gone
// or somebody's one-off, and only the operator's owner knows which: it is
// removed when they have set REAP_UNRECORDED, and reported otherwise.
func (rp *Reaper) unrecorded(ctx context.Context, l lineLogger, n *headscale.Node, recorded map[string]bool, hosts map[string]string, managed []string) error {
	keyID := n.KeyID()
	// No key: signed in interactively, so a person's. Recorded: a proxy's,
	// dealt with through its objects. No managed tag: nothing to do with us.
	if keyID == "" || recorded[keyID] || !hasAnyTag(n, managed) {
		return nil
	}
	kv := []any{"nodeID", n.ID, "nodeName", nodeName(n), "keyID", keyID, "nodeTags", n.Tags}

	if n.PreAuthKey.Reusable {
		if rp.once("reusable", n.ID) {
			l.Info("left alone: the node carries a managed tag but joined with a reusable pre-auth key, and the operator mints only single-use keys, so it is not the operator's", kv...)
		}
		return nil
	}
	// A proxy enrolled before key ids were recorded has a node that looks
	// exactly like this one. Its name is all there is to know it by, and
	// that is enough to leave a node alone, though never to delete one.
	for _, name := range []string{n.Name, n.GivenName} {
		if proxy, ok := hosts[name]; ok {
			if rp.once("named-for-proxy", n.ID) {
				l.Info("left alone: no auth-key Secret records the node's key, but a proxy for its hostname exists, enrolled before key ids were recorded; the node is taken to be that proxy's",
					append(kv, "proxy", proxy)...)
			}
			return nil
		}
	}
	if !rp.ReapUnrecorded {
		if rp.once("unrecorded", n.ID) {
			l.Info("left alone: the node carries a managed tag and joined with a single-use pre-auth key, but no auth-key Secret records that key, so it cannot be shown to be the operator's. Set REAP_UNRECORDED=true to have such nodes removed", kv...)
		}
		return nil
	}
	if rp.dry() {
		l.Info("would remove headscale node: no auth-key Secret records its key, and REAP_UNRECORDED is set", kv...)
		return nil
	}
	// Counted with the proxies: a setting that makes every node look
	// unrecorded is the same mistake by another road.
	if err := brakeTeardown(ctx, rp.Cfg, "node/"+n.ID, fmt.Sprintf("the node %s (id %s), which no auth-key Secret records", nodeName(n), n.ID), releaser{}); err != nil {
		l.Info("left for a later pass: the limit on teardowns (MAX_TEARDOWNS) has been reached", kv...)
		return nil
	}
	if err := deleteNode(ctx, rp.hs(), n.ID); err != nil {
		return fmt.Errorf("removing unrecorded node %s: %w", n.ID, err)
	}
	l.Info("removed headscale node: no auth-key Secret records its key, and REAP_UNRECORDED is set", kv...)
	return nil
}

// nodeName is what to call a node in a log: the name headscale gave it,
// which is the one a person sees, or the one it asked for.
func nodeName(n *headscale.Node) string {
	if n.GivenName != "" {
		return n.GivenName
	}
	return n.Name
}

// NeedLeaderElection ensures only one replica reaps.
func (rp *Reaper) NeedLeaderElection() bool { return true }

var _ manager.Runnable = &Reaper{}
