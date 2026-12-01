package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// DRY_RUN is what the operator is first rolled out with, onto a tailnet
// that has proxies it manages and proxies it does not. These tests are the
// promise that goes with it: whatever the operator concludes, it removes
// nothing, retags nothing and passes nothing on, and it says what it would
// have done.

// captureLogs collects every log line of the reconciles that follow.
func (w *world) captureLogs() *[]string {
	var lines []string
	w.ctx = log.IntoContext(w.ctx, funcr.New(func(prefix, args string) {
		lines = append(lines, prefix+" "+args)
	}, funcr.Options{Verbosity: 2}))
	return &lines
}

// wouldLines is the lines among logs that report a decision a dry run held.
func wouldLines(logs []string) []string {
	var out []string
	for _, line := range logs {
		if strings.Contains(line, `"msg"="dry run: would `) {
			out = append(out, line)
		}
	}
	return out
}

// countDeletes makes the operator's client count the deletes it is asked
// for, single or by collection, whether or not anything matched.
func (w *world) countDeletes() *int {
	n := new(int)
	w.c = interceptor.NewClient(w.c, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			*n++
			return c.Delete(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			*n++
			return c.DeleteAllOf(ctx, obj, opts...)
		},
	})
	return n
}

// proxyState is what must not move in a dry run, for every object in the
// proxy namespace: whose it is, and for a Secret what it holds (the key,
// the node identity). Labels and annotations that only add are left out.
func (w *world) proxyState() map[string]string {
	w.t.Helper()
	out := map[string]string{}
	for _, k := range proxyKinds {
		list := k.list()
		if err := w.admin.List(w.ctx, list, client.InNamespace(w.cfg.Namespace)); err != nil {
			w.t.Fatal(err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			w.t.Fatal(err)
		}
		for _, item := range items {
			obj := item.(client.Object)
			l := obj.GetLabels()
			v := fmt.Sprintf("%s %s/%s host=%s", l[LabelParentKind], l[LabelParentNamespace], l[LabelParentName], l[LabelHost])
			if s, ok := obj.(*corev1.Secret); ok {
				v += fmt.Sprintf(" key=%q data=%v restart=%q", authKeyOf(s), s.Data, s.Annotations[AnnRestartForKey])
			}
			// What a running proxy forwards to, which it reloads as soon as
			// it changes.
			if cm, ok := obj.(*corev1.ConfigMap); ok {
				v += fmt.Sprintf(" data=%v", cm.Data)
			}
			if svc, ok := obj.(*corev1.Service); ok {
				v += fmt.Sprintf(" ports=%v", svc.Spec.Ports)
			}
			out[k.kind+"/"+obj.GetName()] = v
		}
	}
	return out
}

func (w *world) wantNoHeadscaleMutations() {
	w.t.Helper()
	if len(w.hs.deleted) != 0 || len(w.hs.tagged) != 0 || len(w.hs.expired) != 0 {
		w.t.Errorf("headscale was changed in a dry run: deleted %v, tagged %v, expired %v", w.hs.deleted, w.hs.tagged, w.hs.expired)
	}
}

// Each case stages a cluster with DRY_RUN off, then returns what happens
// next. That is run with DRY_RUN on.
func TestDryRunHoldsEveryDestructiveDecision(t *testing.T) {
	enrolled := func(t *testing.T, parent client.Object, nodeID, host string) *world {
		w := newWorld(t, parent)
		w.cfg.AllowedTags = []string{"tag:web"}
		w.mustReconcile(parent)
		w.joined(nodeID, host)
		w.mustReconcile(parent)
		return w
	}
	deleted := func(w *world, obj client.Object) func() {
		return func() {
			if err := w.admin.Delete(w.ctx, obj); err != nil {
				w.t.Fatal(err)
			}
			res := w.mustReconcile(obj)
			if w.gone(obj) || res.RequeueAfter == 0 {
				w.t.Errorf("the parent was let go (requeue %v) although its teardown was not carried out", res.RequeueAfter)
			}
		}
	}

	cases := map[string]func(t *testing.T) (*world, func()){
		"a legacy proxy with two nodes of its name, parent deleted": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			w.legacyProxy(ingressProxySpec(ing, "nas"), "not-a-whole-key")
			w.hs.nodes = []headscale.Node{node("1", "nas", "nas", "5", "tag:svc"), handBuilt("2", "nas", "nas-x7f2")}
			return w, deleted(w, ing)
		},
		"a legacy proxy with one node of its name, parent deleted": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			w.legacyProxy(ingressProxySpec(ing, "nas"), "not-a-whole-key")
			w.hs.nodes = []headscale.Node{node("1", "nas", "nas", "5", "tag:svc")}
			return w, deleted(w, ing)
		},
		"only a ServiceAccount left, parent deleted": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			if err := w.admin.Create(w.ctx, buildProxyServiceAccount(w.cfg, ingressProxySpec(ing, "nas"))); err != nil {
				t.Fatal(err)
			}
			w.hs.nodes = []headscale.Node{handBuilt("2", "nas", "nas")}
			return w, deleted(w, ing)
		},
		// The sweep after the proxies deletes by label without looking. It is
		// reached in a dry run only when nothing was held before it: here a
		// state volume of the earlier layout, which no host list includes.
		"only a leftover state volume, parent deleted": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
				Name: "nas-mesh-state", Namespace: w.cfg.Namespace,
				Labels: ingressProxySpec(ing, "nas").labels(),
			}}
			if err := w.admin.Create(w.ctx, pvc); err != nil {
				t.Fatal(err)
			}
			return w, deleted(w, ing)
		},
		// The mesh Service sits in the egress Service's own namespace and is
		// removed after the proxy. In a dry run that is reached only when the
		// proxy is already gone, as after a cleanup interrupted half-way.
		"an egress Service deleted after its proxy had gone": func(t *testing.T) (*world, func()) {
			svc := egressIn("apps", "ollama")
			w := newWorld(t, svc)
			w.mustReconcile(svc)
			if err := cleanupChildren(w.ctx, w.admin, w.cfg, "Service", "apps", "ollama"); err != nil {
				t.Fatal(err)
			}
			return w, func() {
				deleted(w, svc)()
				if w.meshService("apps", "ollama-mesh") == nil {
					w.t.Errorf("the Service workloads reach the proxy by was deleted in a dry run")
				}
			}
		},
		"a leftover under a live route": func(t *testing.T) (*world, func()) {
			web := exposedRoute("web", nil, "web.example.com")
			w := newWorld(t, web)
			if err := w.admin.Create(w.ctx, buildProxyServiceAccount(w.cfg, httpRouteProxySpec(web, "grafana"))); err != nil {
				t.Fatal(err)
			}
			w.hs.nodes = []headscale.Node{handBuilt("2", "grafana", "grafana")}
			return w, func() { w.mustReconcile(web) }
		},
		"a route arriving at the name of a vanished parent's proxy": func(t *testing.T) (*world, func()) {
			route := exposedRoute("nas", nil, "nas.example.com")
			w := newWorld(t, route)
			w.legacyProxy(ingressProxySpec(exposedIngress("old", nil, "nas.old.example.com"), "nas"), "not-a-whole-key")
			w.hs.nodes = []headscale.Node{handBuilt("2", "nas", "nas")}
			return w, func() {
				w.mustReconcile(route)
				if len(w.hs.keys) != 0 {
					w.t.Errorf("a key was minted for a proxy name that is still taken")
				}
				st := w.status(route)
				if len(st) != 1 || st[0].State != StateRefused || !strings.Contains(st[0].Reason, "DRY_RUN") {
					w.t.Errorf("status = %+v, want the host reported as waiting on DRY_RUN", st)
				}
			}
		},
		"a host renamed": func(t *testing.T) (*world, func()) {
			route := exposedRoute("nas", nil, "nas.example.com")
			w := enrolled(t, route, "1", "nas")
			w.setHosts(route, "files.example.com")
			return w, func() {
				w.mustReconcile(route)
				if w.deployment("files-mesh") == nil {
					w.t.Errorf("the new host was not enrolled; adding is not held back")
				}
			}
		},
		"a parent un-exposed": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := enrolled(t, ing, "1", "nas")
			live := w.live(ing)
			live.SetAnnotations(map[string]string{AnnExpose: "false"})
			if err := w.admin.Update(w.ctx, live); err != nil {
				t.Fatal(err)
			}
			return w, func() {
				res := w.mustReconcile(ing)
				if !controllerutilContains(w.live(ing).GetFinalizers(), finalizer) || res.RequeueAfter == 0 {
					w.t.Errorf("the finalizer was dropped (requeue %v) although the proxy is still there", res.RequeueAfter)
				}
			}
		},
		"an Ingress deleted": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := enrolled(t, ing, "1", "nas")
			return w, deleted(w, ing)
		},
		"an HTTPRoute deleted": func(t *testing.T) (*world, func()) {
			route := exposedRoute("nas", nil, "nas.example.com")
			w := enrolled(t, route, "1", "nas")
			return w, deleted(w, route)
		},
		"an egress Service deleted": func(t *testing.T) (*world, func()) {
			svc := egressIn("apps", "ollama")
			w := enrolled(t, svc, "1", "egress-apps-ollama")
			return w, func() {
				deleted(w, svc)()
				var mesh corev1.Service
				if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "apps", Name: "ollama-mesh"}, &mesh); err != nil {
					w.t.Errorf("the Service workloads reach the proxy by is gone: %v", err)
				}
			}
		},
		"a published Service deleted": func(t *testing.T) (*world, func()) {
			svc := cobalt(nil)
			w := newWorld(t, svc)
			w.mustPublish(svc)
			w.joined("1", "cobalt")
			w.mustPublish(svc)
			return w, func() {
				if err := w.admin.Delete(w.ctx, svc); err != nil {
					t.Fatal(err)
				}
				res := w.mustPublish(svc)
				if w.gone(svc) || res.RequeueAfter == 0 {
					w.t.Errorf("the Service was let go (requeue %v) although its teardown was not carried out", res.RequeueAfter)
				}
			}
		},
		"a key used up with no node to show for it": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			w.mustReconcile(ing)
			w.hs.keys[0].Used = true
			// Somebody's device, so the tailnet is not an empty listing.
			w.hs.nodes = []headscale.Node{handBuilt("9", "other", "other")}
			state := w.secret("nas-mesh-state")
			state.Data = map[string][]byte{"_machinekey": []byte("identity")}
			if err := w.admin.Update(w.ctx, state); err != nil {
				t.Fatal(err)
			}
			return w, func() {
				w.mustReconcile(ing)
				if len(w.hs.keys) != 1 {
					w.t.Errorf("%d keys minted in all; a dry run replaces none", len(w.hs.keys))
				}
			}
		},
		"TARGET_SERVICE changed under running proxies": func(t *testing.T) (*world, func()) {
			route := exposedRoute("nas", nil, "nas.example.com")
			w := enrolled(t, route, "1", "nas")
			w.cfg.TargetService = "gateway/cilium-gateway-lab"
			return w, func() { w.mustReconcile(route) }
		},
		"a published Service's ports changed": func(t *testing.T) (*world, func()) {
			svc := cobalt(nil)
			w := newWorld(t, svc)
			w.mustPublish(svc)
			w.joined("1", "cobalt")
			w.mustPublish(svc)
			w.edit(svc, func(s *corev1.Service) { s.Annotations[AnnPorts] = "443" })
			return w, func() { w.mustPublish(svc) }
		},
		// The other way a key is dead: its pod never started within the day.
		// No call to headscale changes anything here (a lapsed key needs no
		// expiring), so the state wipe and the new key are all there is.
		"a key that lapsed unused, with node state to wipe": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			w.mustReconcile(ing)
			w.hs.keys[0].Expiration = time.Now().Add(-time.Minute)
			w.hs.nodes = []headscale.Node{handBuilt("9", "other", "other")}
			state := w.secret("nas-mesh-state")
			state.Data = map[string][]byte{"_machinekey": []byte("identity")}
			if err := w.admin.Update(w.ctx, state); err != nil {
				t.Fatal(err)
			}
			return w, func() {
				w.mustReconcile(ing)
				if len(w.hs.keys) != 1 {
					w.t.Errorf("%d keys minted in all; a dry run replaces none", len(w.hs.keys))
				}
			}
		},
		"a key that lapsed unused, with no node state": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := newWorld(t, ing)
			w.mustReconcile(ing)
			w.hs.keys[0].Expiration = time.Now().Add(-time.Minute)
			w.hs.nodes = []headscale.Node{handBuilt("9", "other", "other")}
			return w, func() {
				w.mustReconcile(ing)
				if len(w.hs.keys) != 1 {
					w.t.Errorf("%d keys minted in all; a dry run replaces none", len(w.hs.keys))
				}
			}
		},
		"the tags annotation changed": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := enrolled(t, ing, "1", "nas")
			w.setTagsAnnotation(ing, "tag:web")
			return w, func() {
				w.mustReconcile(ing)
				if got := w.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:svc" {
					w.t.Errorf("applied tags recorded as %q although the node was not retagged", got)
				}
			}
		},
		"an HTTPRoute arriving beside the Ingress it replaces": func(t *testing.T) (*world, func()) {
			ing := exposedIngress("nas", nil, "nas.example.com")
			w := enrolled(t, ing, "1", "nas")
			route := exposedRoute("nas", nil, "nas.example.com")
			if err := w.admin.Create(w.ctx, route); err != nil {
				t.Fatal(err)
			}
			return w, func() {
				w.mustReconcile(route)
				w.wantOwner("nas-mesh", "Ingress apps/nas")
			}
		},
		"an owner deleted while another parent publishes its hostname": func(t *testing.T) (*world, func()) {
			first := exposedIngress("first", nil, "nas.example.com")
			second := exposedIngress("second", nil, "nas.example.com")
			w := newWorld(t, first, second)
			w.mustReconcile(first)
			w.joined("1", "nas")
			w.mustReconcile(second)
			return w, func() {
				deleted(w, first)()
				w.wantOwner("nas-mesh", "Ingress apps/first")
			}
		},
	}
	for name, stage := range cases {
		t.Run(name, func(t *testing.T) {
			w, act := stage(t)
			w.drainEvents()
			nodes := append([]headscale.Node(nil), w.hs.nodes...)
			before := w.proxyState()
			w.cfg.DryRun = true
			deletes := w.countDeletes()
			logs := w.captureLogs()

			act()

			w.wantNoHeadscaleMutations()
			if !reflect.DeepEqual(w.hs.nodes, nodes) {
				t.Errorf("the tailnet's nodes changed in a dry run:\n was %+v\n now %+v", nodes, w.hs.nodes)
			}
			if *deletes != 0 {
				t.Errorf("%d deletes were sent to the cluster in a dry run", *deletes)
			}
			after := w.proxyState()
			for obj, was := range before {
				if after[obj] != was {
					t.Errorf("%s changed in a dry run:\n was %s\n now %s", obj, was, after[obj])
				}
			}
			if len(wouldLines(*logs)) == 0 {
				t.Errorf("nothing was logged about what a real run would have done:\n%s", strings.Join(*logs, "\n"))
			}
			for _, line := range wouldLines(*logs) {
				if !strings.Contains(line, `"why"=`) && !strings.Contains(line, "DRY_RUN is on") {
					t.Errorf("a dry-run line does not say why: %s", line)
				}
			}
			if events := w.drainEvents(); len(events) != 0 {
				t.Errorf("a dry run raised Events for things it did not do: %q", events)
			}
			w.noDenials()
		})
	}
}

// What only adds is still done, or a dry run would have nothing to show.
func TestDryRunStillEnrolsReportsAndRecords(t *testing.T) {
	t.Run("a newly exposed parent gets its key, proxy and status", func(t *testing.T) {
		route := exposedRoute("nas", nil, "nas.example.com")
		w := newWorld(t, route)
		w.cfg.DryRun = true
		w.mustReconcile(route)
		if len(w.hs.keys) != 1 || w.deployment("nas-mesh") == nil {
			t.Fatalf("%d keys minted, Deployment present %v; want the proxy enrolled", len(w.hs.keys), w.deployment("nas-mesh") != nil)
		}
		if st := w.status(route); len(st) != 1 || st[0].State != StatePending {
			t.Errorf("status = %+v, want the device reported Pending", st)
		}
		w.noDenials()
	})
	t.Run("a key id found by backfill is recorded", func(t *testing.T) {
		lw := newLegacyWorld(t, "nas")
		lw.cfg.DryRun = true
		lw.hs.nodes = []headscale.Node{joinedWith("1", "nas", lw.keyID, legacyKeyShown, "tag:svc")}
		lw.mustReconcile(lw.parent)
		if got := lw.recordedKeyID(); got != lw.keyID {
			t.Errorf("recorded key id = %q, want %q", got, lw.keyID)
		}
		lw.wantNotDisturbed()
	})
}

// Turning DRY_RUN off carries out what it held, with nothing lost meanwhile.
func TestWhatADryRunHeldIsDoneOnceItIsTurnedOff(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.mustReconcile(ing)
	w.joined("1", "nas")
	w.cfg.DryRun = true
	if err := w.admin.Delete(w.ctx, ing); err != nil {
		t.Fatal(err)
	}
	w.mustReconcile(ing)
	if w.gone(ing) || !w.hs.hasNode("1") {
		t.Fatalf("the dry run let the Ingress go or removed its node")
	}

	w.cfg.DryRun = false
	w.mustReconcile(ing)
	if !reflect.DeepEqual(w.hs.deleted, []string{"1"}) || !w.gone(ing) || !w.proxyGone("nas-mesh") {
		t.Errorf("after DRY_RUN was turned off: deleted %v, Ingress gone %v, proxy gone %v", w.hs.deleted, w.gone(ing), w.proxyGone("nas-mesh"))
	}
	w.noDenials()
}

// REAP_DRY_RUN is the reaper's own switch and DRY_RUN the operator's; a
// reaper told to act by one and not by the other does not act.
func TestReaperIsDryUnderEitherSetting(t *testing.T) {
	for name, set := range map[string]func(*world, *Reaper){
		"REAP_DRY_RUN alone": func(_ *world, rp *Reaper) { rp.DryRun = true },
		"DRY_RUN alone":      func(w *world, _ *Reaper) { w.cfg.DryRun = true },
	} {
		t.Run(name, func(t *testing.T) {
			w, _, _ := orphanWorld(t)
			w.hs.nodes = append(w.hs.nodes, keyed("9", "stray", "77", false, "tag:svc"))
			rp := &Reaper{ReapUnrecorded: true}
			set(w, rp)
			deletes := w.countDeletes()

			l := w.reap(rp)

			w.wantNoHeadscaleMutations()
			if *deletes != 0 || w.proxyGone("nas-mesh") {
				t.Errorf("a dry reaper deleted from the cluster (%d deletes)", *deletes)
			}
			if len(l.matching("would remove headscale node")) != 2 || len(l.matching("would delete proxy object")) != ingressProxyObjects {
				t.Errorf("want the orphan's node, the unrecorded node and each of the orphan's objects reported:%s", l.dump())
			}
		})
	}
}

// Replacing a key that lapsed unused calls nothing in headscale that the
// guarded client refuses: there is nothing to expire. What it does is empty
// the proxy's node state and mint a key, and those refuse under DRY_RUN by
// themselves, so the decision's own check is not the only thing in the way.
func TestKeyReplacementStepsRefuseUnderDryRunWhoeverAsks(t *testing.T) {
	ing := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, ing)
	w.mustReconcile(ing)
	spec := ingressProxySpec(ing, "nas")
	state := w.secret("nas-mesh-state")
	state.Data = map[string][]byte{"_machinekey": []byte("identity")}
	if err := w.admin.Update(w.ctx, state); err != nil {
		t.Fatal(err)
	}
	w.cfg.DryRun = true
	logs := w.captureLogs()
	hs := guardAPI(w.cfg, w.hs)

	if err := wipeNodeState(w.ctx, w.c, w.cfg, spec); !isDryRunHeld(err) {
		t.Errorf("emptying the node state under DRY_RUN returned %v, want it held", err)
	}
	if got := string(w.secret("nas-mesh-state").Data["_machinekey"]); got != "identity" {
		t.Errorf("the node state is now %q", got)
	}
	if key, err := mintReplacementKey(w.ctx, hs, w.cfg, spec, w.cfg.Tags); !isDryRunHeld(err) || key != nil {
		t.Errorf("minting a replacement under DRY_RUN returned %v, %v; want it held", key, err)
	}
	if len(w.hs.keys) != 1 {
		t.Errorf("%d keys exist, want the one the proxy was enrolled with", len(w.hs.keys))
	}
	if len(wouldLines(*logs)) != 2 {
		t.Errorf("want each refusal said in a dry-run line:\n%s", strings.Join(*logs, "\n"))
	}
	w.noDenials()
}

// Underneath the checks, the client itself refuses: a path that forgot to
// ask must fail safe, not act.
func TestGuardedClientRefusesWhatChangesTheTailnet(t *testing.T) {
	hs := &fakeHeadscale{nodes: []headscale.Node{node("1", "nas", "nas", "5", "tag:svc")}}
	ctx := context.Background()

	if got := guardAPI(Config{}, hs); got != headscale.API(hs) {
		t.Errorf("without DRY_RUN the client should be passed through untouched")
	}
	dry := guardAPI(Config{DryRun: true}, hs)
	for what, err := range map[string]error{
		"DeleteNode":       dry.DeleteNode(ctx, "1"),
		"SetTags":          dry.SetTags(ctx, "1", []string{"tag:web"}),
		"ExpirePreAuthKey": dry.ExpirePreAuthKey(ctx, "5"),
	} {
		if !isDryRunHeld(err) {
			t.Errorf("%s in a dry run returned %v, want it refused as held", what, err)
		}
	}
	if len(hs.deleted) != 0 || len(hs.tagged) != 0 || len(hs.expired) != 0 || !hs.hasNode("1") {
		t.Errorf("a refused call reached headscale: deleted %v, tagged %v, expired %v", hs.deleted, hs.tagged, hs.expired)
	}
	if nodes, err := dry.ListNodes(ctx); err != nil || len(nodes) != 1 {
		t.Errorf("reads must still go through: %v, %v", nodes, err)
	}
	if k, err := dry.CreatePreAuthKey(ctx, "u", []string{"tag:svc"}, authKeyTTL); err != nil || k == nil {
		t.Errorf("minting must still go through, or nothing new could be enrolled: %v", err)
	}
}

// Every controller and the reaper must reach headscale through guardAPI. A
// new one that used its client directly would be outside DRY_RUN.
func TestEveryHeadscaleClientIsGuarded(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	guarded := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			code, _, _ := strings.Cut(line, "//")
			for _, field := range []string{"r.HS", "rp.HS"} {
				if !strings.Contains(code, field) {
					continue
				}
				if strings.Contains(code, "guardAPI(r.Cfg, r.HS)") || strings.Contains(code, "guardAPI(rp.Cfg, rp.HS)") {
					guarded++
					continue
				}
				t.Errorf("%s:%d uses %s without guardAPI: %s", f, i+1, field, strings.TrimSpace(line))
			}
		}
	}
	if guarded < 5 {
		t.Errorf("found %d guarded uses of the headscale client; want the four controllers and the reaper at least", guarded)
	}
}
