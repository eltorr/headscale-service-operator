package controller

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// An upgrade that changes the pod template used to restart every proxy
// within seconds, all into a template none had run. These tests cover the
// three ways PROXY_ROLL lets that happen instead.

const (
	oldImage = "tailscale/tailscale:v1"
	newImage = "tailscale/tailscale:v2"
)

// rollWorld is three enrolled, joined proxies -- two routes and an egress
// Service, reconciled out of name order -- under PROXY_ROLL=mode, with a
// clock. Their nodes are online and their pods available, as a healthy
// fleet is before an upgrade.
type rollWorld struct {
	*world
	now     time.Time
	parents map[string]client.Object
}

var rollProxies = []string{"a-mesh", "b-mesh", "egress-apps-ollama"}

func newRollWorld(t *testing.T, mode string) *rollWorld {
	t.Helper()
	parents := map[string]client.Object{
		"b-mesh":             exposedRoute("b", nil, "b.example.com"),
		"egress-apps-ollama": egressIn("apps", "ollama"),
		"a-mesh":             exposedRoute("a", nil, "a.example.com"),
	}
	rw := &rollWorld{world: newWorld(t, parents["b-mesh"], parents["egress-apps-ollama"], parents["a-mesh"]), parents: parents}
	rw.now = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	rw.cfg.Clock = func() time.Time { return rw.now }
	rw.hs.clock = rw.cfg.Clock
	if rw.cfg.ProxyImage != oldImage {
		t.Fatalf("the test configuration's proxy image is %q", rw.cfg.ProxyImage)
	}
	for i, proxy := range []string{"b-mesh", "egress-apps-ollama", "a-mesh"} {
		rw.mustReconcile(parents[proxy])
		rw.hs.keys[len(rw.hs.keys)-1].Used = true
		rw.joined(string(rune('1'+i)), strings.TrimSuffix(proxy, "-mesh"))
		rw.well(proxy, true)
	}
	roll, err := NewProxyRoll(mode)
	if err != nil {
		t.Fatal(err)
	}
	rw.cfg.Roll = roll
	rw.drainEvents()
	return rw
}

// upgrade is the operator starting to build a different pod template.
func (rw *rollWorld) upgrade() { rw.cfg.ProxyImage = newImage }

func (rw *rollWorld) image(proxy string) string {
	rw.t.Helper()
	return rw.deployment(proxy).Spec.Template.Spec.Containers[0].Image
}

// onNew is the proxies now on the new template, in name order.
func (rw *rollWorld) onNew() []string {
	rw.t.Helper()
	var out []string
	for _, p := range rollProxies {
		if rw.image(p) == newImage {
			out = append(out, p)
		}
	}
	return out
}

// well sets what a proxy's health is read from: its Deployment's status and
// whether its node is online.
func (rw *rollWorld) well(proxy string, ok bool) {
	rw.t.Helper()
	dep := rw.deployment(proxy)
	n := int32(0)
	if ok {
		n = 1
	}
	dep.Status.ObservedGeneration = dep.Generation
	dep.Status.Replicas, dep.Status.UpdatedReplicas, dep.Status.AvailableReplicas = 1, 1, n
	// Through the status subresource, as the Deployment controller writes
	// it: the operator's own updates never carry status.
	if err := rw.admin.Status().Update(rw.ctx, dep); err != nil {
		rw.t.Fatal(err)
	}
	rw.online(proxy, ok)
}

func (rw *rollWorld) online(proxy string, ok bool) {
	rw.t.Helper()
	keyID := rw.secret(proxy + "-authkey").Labels[keyIDLabel]
	for i := range rw.hs.nodes {
		if rw.hs.nodes[i].KeyID() == keyID {
			rw.hs.nodes[i].Online = ok
			return
		}
	}
	rw.t.Fatalf("no node for proxy %s", proxy)
}

// pass reconciles every parent once, in an order that is not name order,
// and returns how many asked to be looked at again within a minute.
func (rw *rollWorld) pass() (soon int) {
	rw.t.Helper()
	for _, proxy := range []string{"egress-apps-ollama", "b-mesh", "a-mesh"} {
		if res := rw.mustReconcile(rw.parents[proxy]); res.RequeueAfter > 0 && res.RequeueAfter <= time.Minute && rw.cfg.ResyncInterval > time.Minute {
			soon++
		}
	}
	return soon
}

// wait lets d pass the way it does in a cluster: a proxy waiting its turn
// is reconciled again every minute.
func (rw *rollWorld) wait(d time.Duration) (soon int) {
	rw.t.Helper()
	for ; d > 0; d -= time.Minute {
		rw.now = rw.now.Add(time.Minute)
		soon = rw.pass()
	}
	return soon
}

func (rw *rollWorld) wantOnNew(when string, want ...string) {
	rw.t.Helper()
	got := rw.onNew()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		rw.t.Fatalf("%s: proxies on the new template = %v, want %v", when, got, want)
	}
}

func TestProxyRollNoneLeavesExistingProxiesAlone(t *testing.T) {
	rw := newRollWorld(t, RollNone)
	rw.cfg.ResyncInterval = 10 * time.Minute
	logs := rw.captureLogs()
	rw.upgrade()

	for i := 0; i < 4; i++ {
		if soon := rw.pass(); soon != 0 {
			t.Errorf("%d proxies asked to be looked at again soon; with PROXY_ROLL=none there is nothing to wait for", soon)
		}
		rw.now = rw.now.Add(15 * time.Minute)
	}
	rw.wantOnNew("after an hour of reconciles")
	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "PROXY_ROLL=none") {
			said++
		}
	}
	if said != len(rollProxies) {
		t.Errorf("%d lines say a proxy was left on its old template, want one for each of the %d, once", said, len(rollProxies))
	}

	// A proxy created from now on has nothing to roll: it gets the template
	// this operator builds.
	fresh := exposedRoute("fresh", nil, "fresh.example.com")
	if err := rw.admin.Create(rw.ctx, fresh); err != nil {
		t.Fatal(err)
	}
	rw.mustReconcile(fresh)
	if got := rw.image("fresh-mesh"); got != newImage {
		t.Errorf("a new proxy was created with image %q, want the current template", got)
	}
	rw.noDenials()
}

func TestProxyRollAllRollsAtOnce(t *testing.T) {
	rw := newRollWorld(t, RollAll)
	rw.upgrade()
	rw.pass()
	rw.wantOnNew("after one pass", rollProxies...)
}

// One at a time, by name, ten minutes apart, each only after the last is
// healthy.
func TestProxyRollOneGoesInOrderOfNameAndWaitsForHealth(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.cfg.ResyncInterval = 10 * time.Minute
	rw.upgrade()

	// Reconciles arrive in any order. Nobody goes until each has been seen.
	if soon := rw.pass(); soon != 3 {
		t.Errorf("%d proxies asked to be looked at again within a minute, want all three while they wait", soon)
	}
	rw.wantOnNew("in the first minute")

	rw.wait(time.Minute)
	rw.wantOnNew("once every proxy has asked", "a-mesh")
	if rw.deployment("a-mesh").Annotations[AnnRolledAt] == "" {
		t.Errorf("the roll of a-mesh is not recorded on its Deployment")
	}

	// Its pod is restarting. However long that takes, nothing else moves.
	rw.well("a-mesh", false)
	rw.wait(3 * time.Minute)
	rw.wantOnNew("while a-mesh is restarting", "a-mesh")

	// Healthy again, but ten minutes have not passed.
	rw.well("a-mesh", true)
	rw.wait(time.Minute)
	rw.wantOnNew("four minutes after a-mesh was rolled", "a-mesh")

	rw.wait(6 * time.Minute)
	rw.wantOnNew("ten minutes after a-mesh was rolled", "a-mesh", "b-mesh")

	rw.well("b-mesh", true)
	rw.wait(9 * time.Minute)
	rw.wantOnNew("nine minutes after b-mesh was rolled", "a-mesh", "b-mesh")

	if soon := rw.wait(time.Minute); soon != 0 {
		t.Errorf("%d proxies still ask to be looked at again soon after the last was rolled", soon)
	}
	rw.wantOnNew("ten minutes after b-mesh was rolled", rollProxies...)

	if ev := rw.drainEvents(); len(ev) != 0 {
		t.Errorf("a roll that went well raised Events: %q", ev)
	}
	rw.noDenials()
}

// A rolled proxy that does not come back stops the roll: the template is
// suspect, and the proxies still on the old one are the ones still working.
func TestProxyRollStopsWhenTheRolledProxyIsNotHealthy(t *testing.T) {
	for name, unwell := range map[string]func(rw *rollWorld){
		"its pod never becomes available": func(rw *rollWorld) { rw.well("a-mesh", false) },
		"its node is not online":          func(rw *rollWorld) { rw.online("a-mesh", false) },
		"its node is gone from headscale": func(rw *rollWorld) {
			keyID := rw.secret("a-mesh-authkey").Labels[keyIDLabel]
			for i := range rw.hs.nodes {
				if rw.hs.nodes[i].KeyID() == keyID {
					rw.hs.nodes = append(rw.hs.nodes[:i], rw.hs.nodes[i+1:]...)
					break
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rw := newRollWorld(t, RollOne)
			rw.upgrade()
			rw.pass()
			rw.wait(time.Minute)
			rw.wantOnNew("once every proxy has asked", "a-mesh")
			unwell(rw)
			logs := rw.captureLogs()

			// Not yet five minutes: waiting, not stopped.
			rw.wait(4 * time.Minute)
			if ev := rw.drainEvents(); len(ev) != 0 {
				t.Errorf("the roll was declared stopped after four minutes: %q", ev)
			}

			rw.wait(2 * time.Minute)
			rw.wait(12 * time.Minute)
			rw.wantOnNew("with a-mesh unwell for a quarter of an hour", "a-mesh")

			stopped := 0
			for _, line := range *logs {
				if strings.Contains(line, "the roll of pod templates has stopped") && strings.Contains(line, "a-mesh") {
					stopped++
				}
			}
			if stopped != 1 {
				t.Errorf("%d error lines say the roll stopped at a-mesh, want one:\n%s", stopped, strings.Join(*logs, "\n"))
			}
			// b-mesh is next in line and is the one told. The key-renewal
			// path may speak for a-mesh itself; that is not this.
			var warned []string
			for _, e := range rw.drainEvents() {
				if strings.Contains(e, ReasonRollStopped) {
					warned = append(warned, e)
				}
			}
			if len(warned) != 1 || !strings.Contains(warned[0], "Warning") || !strings.Contains(warned[0], "a-mesh") || !strings.Contains(warned[0], "b-mesh") {
				t.Errorf("Events = %q, want one Warning on the parent of b-mesh naming a-mesh", warned)
			}
			// Not rolled back.
			if rw.image("a-mesh") != newImage {
				t.Errorf("a-mesh was rolled back")
			}

			// It recovers; the roll goes on from where it stopped.
			if name == "its node is gone from headscale" {
				return
			}
			rw.well("a-mesh", true)
			rw.pass()
			rw.wantOnNew("once a-mesh is healthy again", "a-mesh", "b-mesh")
		})
	}
}

// What was rolled last is read from the cluster. An operator restarted in
// the middle of a roll has no memory, and must neither start over at once
// nor skip the wait.
func TestProxyRollSurvivesAnOperatorRestart(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	rw.pass()
	rw.wait(time.Minute)
	rw.wantOnNew("before the restart", "a-mesh")
	rw.well("a-mesh", false)

	fresh, err := NewProxyRoll(RollOne)
	if err != nil {
		t.Fatal(err)
	}
	rw.cfg.Roll = fresh
	rw.pass()
	rw.wait(2 * time.Minute)
	rw.wantOnNew("after the restart, with a-mesh still restarting", "a-mesh")

	rw.well("a-mesh", true)
	rw.wait(8 * time.Minute)
	rw.wantOnNew("ten minutes after a-mesh was rolled", "a-mesh", "b-mesh")
}

// A running proxy's template may carry what this operator never sets: the
// annotation `kubectl rollout restart` stamps, or an env var a person added
// while debugging. The operator's comparison ignores what it leaves unset,
// so such a template counts as unchanged; and it used to be overwritten all
// the same, with what was built, which dropped those fields and restarted
// the pod under PROXY_ROLL=none and DRY_RUN. With no roll allowed, the
// template is kept exactly as it is.
func TestLiveTemplateIsKeptWhenNothingIsRolled(t *testing.T) {
	type setting struct {
		roll   string
		dryRun bool
	}
	edits := map[string]func(*appsv1.Deployment){
		"kubectl rollout restart": func(dep *appsv1.Deployment) {
			if dep.Spec.Template.Annotations == nil {
				dep.Spec.Template.Annotations = map[string]string{}
			}
			dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = "2026-11-28T08:00:00Z"
		},
		"an env var added by hand": func(dep *appsv1.Deployment) {
			c := &dep.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "TS_DEBUG_X", Value: "1"})
		},
	}
	for _, s := range []setting{{RollNone, false}, {RollNone, true}, {RollAll, true}, {RollOne, false}, {RollAll, false}} {
		for what, edit := range edits {
			name := "PROXY_ROLL=" + s.roll
			if s.dryRun {
				name += ", DRY_RUN"
			}
			t.Run(name+", "+what, func(t *testing.T) {
				rw := newRollWorld(t, s.roll)
				rw.cfg.DryRun = s.dryRun
				for _, proxy := range []string{"a-mesh", "egress-apps-ollama"} {
					dep := rw.deployment(proxy)
					edit(dep)
					if err := rw.admin.Update(rw.ctx, dep); err != nil {
						t.Fatal(err)
					}
					want := rw.deployment(proxy).Spec.Template

					rw.wait(2 * time.Minute)

					if got := rw.deployment(proxy).Spec.Template; !equality.Semantic.DeepEqual(got, want) {
						t.Errorf("%s: the pod template was rewritten, which restarts the pod:\nhad  %+v\nnow  %+v", proxy, want, got)
					}
				}
				rw.noDenials()
			})
		}
	}
}

// A restart onto a replacement key is not a roll. The proxy is already off
// the tailnet; it is restarted, on the template it has.
func TestKeyRestartIsNotHeldByProxyRoll(t *testing.T) {
	for _, mode := range []string{RollNone, RollOne} {
		t.Run(mode, func(t *testing.T) {
			rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
			roll, err := NewProxyRoll(mode)
			if err != nil {
				t.Fatal(err)
			}
			rw.cfg.Roll = roll
			rw.cfg.ProxyImage = newImage
			rw.keyUsed()

			rw.mustReconcile(rw.parent)

			fresh := rw.wantRenewed()
			tmpl := rw.deployment("nas-mesh").Spec.Template
			if tmpl.Annotations[restartAnnotation] != fresh.ID {
				t.Errorf("the pod was not restarted onto the replacement key")
			}
			if got := tmpl.Spec.Containers[0].Image; got != oldImage {
				t.Errorf("the restart for a key also changed the image to %q", got)
			}
		})
	}
}

func TestProxyRollSetting(t *testing.T) {
	for _, ok := range []string{"none", "one", "all"} {
		if g, err := NewProxyRoll(ok); err != nil || g.Mode() != ok {
			t.Errorf("PROXY_ROLL=%q: %v, %v", ok, g, err)
		}
	}
	for _, bad := range []string{"", "None", "1", "true", "each"} {
		if _, err := NewProxyRoll(bad); err == nil || !strings.Contains(err.Error(), "PROXY_ROLL") {
			t.Errorf("PROXY_ROLL=%q accepted, or refused without naming the setting: %v", bad, err)
		}
	}
	var unset *ProxyRoll
	if unset.Mode() != RollAll {
		t.Errorf("no roll configured should behave as %q", RollAll)
	}
}

// servesNew is the route proxies whose serve config forwards to the
// Service the operator is configured with now.
func (rw *rollWorld) servesNew() []string {
	rw.t.Helper()
	var out []string
	for _, p := range []string{"a-mesh", "b-mesh"} {
		if strings.Contains(rw.serve(p), "cilium-gateway-lab.gateway.svc") {
			out = append(out, p)
		}
	}
	return out
}

// A changed serve config is a change to a running proxy as much as a new
// pod template is: containerboot reloads it at once and the proxy forwards
// somewhere else. So it goes to existing proxies the way a template does,
// as PROXY_ROLL says, and to each together with its template.
func TestServeConfigChangeIsRolledLikeATemplate(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		rw := newRollWorld(t, RollNone)
		rw.cfg.TargetService = "gateway/cilium-gateway-lab"
		rw.pass()
		rw.wait(30 * time.Minute)
		if got := rw.servesNew(); len(got) != 0 {
			t.Errorf("PROXY_ROLL=none, and the serve config of %v was rewritten", got)
		}
		fresh := exposedRoute("fresh", nil, "fresh.example.com")
		if err := rw.admin.Create(rw.ctx, fresh); err != nil {
			t.Fatal(err)
		}
		rw.mustReconcile(fresh)
		if !strings.Contains(rw.serve("fresh-mesh"), "cilium-gateway-lab.gateway.svc") {
			t.Errorf("a new proxy was not given the serve config this operator builds: %s", rw.serve("fresh-mesh"))
		}
		rw.noDenials()
	})

	t.Run("one", func(t *testing.T) {
		rw := newRollWorld(t, RollOne)
		rw.cfg.ResyncInterval = 10 * time.Minute
		rw.cfg.TargetService = "gateway/cilium-gateway-lab"
		rw.upgrade()

		rw.pass()
		if got := rw.servesNew(); len(got) != 0 {
			t.Fatalf("in the first minute the serve config of %v was rewritten", got)
		}
		rw.wait(time.Minute)
		if got := rw.servesNew(); strings.Join(got, ",") != "a-mesh" {
			t.Fatalf("once every proxy has asked: %v serve the new config, want a-mesh alone", got)
		}
		rw.wantOnNew("together with its serve config", "a-mesh")

		rw.wait(5 * time.Minute)
		if got := rw.servesNew(); strings.Join(got, ",") != "a-mesh" {
			t.Errorf("before a-mesh's ten minutes are up: %v serve the new config", got)
		}
		rw.wait(5 * time.Minute)
		if got := rw.servesNew(); strings.Join(got, ",") != "a-mesh,b-mesh" {
			t.Errorf("ten minutes after a-mesh: %v serve the new config, want a-mesh and b-mesh", got)
		}
		rw.wantOnNew("ten minutes after a-mesh", "a-mesh", "b-mesh")
		rw.noDenials()
	})

	// The template is what changed for a proxy's neighbours, the serve
	// config alone for this one: it still takes its turn.
	t.Run("one, serve config alone", func(t *testing.T) {
		rw := newRollWorld(t, RollOne)
		rw.cfg.TargetService = "gateway/cilium-gateway-lab"
		rw.pass()
		rw.wait(time.Minute)
		if got := rw.servesNew(); strings.Join(got, ",") != "a-mesh" {
			t.Fatalf("%v serve the new config, want a-mesh alone", got)
		}
		if rw.deployment("a-mesh").Annotations[AnnRolledAt] == "" {
			t.Errorf("rewriting a-mesh's serve config is not recorded as its roll")
		}
		rw.wait(3 * time.Minute)
		if got := rw.servesNew(); strings.Join(got, ",") != "a-mesh" {
			t.Errorf("%v serve the new config three minutes later, want a-mesh alone", got)
		}
	})
}

// A proxy whose auth-key Secret records no key id cannot have its node
// found, so once rolled it could never be shown healthy. Rolled first by
// name, it stopped the roll for good, and the advice was to look at a pod
// that was fine. It is not rolled at all: it keeps what it has, says why
// once, and the others go on without it.
func TestProxyWithoutAKeyIDIsNotRolledAndHoldsUpNobody(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.cfg.ResyncInterval = 10 * time.Minute
	s := rw.secret("a-mesh-authkey")
	delete(s.Labels, keyIDLabel)
	s.Data = map[string][]byte{"TS_AUTHKEY": []byte("not-a-whole-key")}
	s.StringData = nil
	if err := rw.admin.Update(rw.ctx, s); err != nil {
		t.Fatal(err)
	}
	logs := rw.captureLogs()
	rw.upgrade()

	rw.pass()
	rw.wait(time.Minute)
	rw.wantOnNew("once every proxy has asked", "b-mesh")
	rw.well("b-mesh", true)
	rw.wait(10 * time.Minute)
	rw.wantOnNew("ten minutes later", "b-mesh", "egress-apps-ollama")
	rw.well("egress-apps-ollama", true)
	rw.wait(time.Hour)
	rw.wantOnNew("an hour later", "b-mesh", "egress-apps-ollama")

	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "roll of pod templates has stopped") {
			t.Errorf("the roll was declared stopped: %s", line)
		}
		if strings.Contains(line, "records no key id") && strings.Contains(line, `"proxy"="a-mesh"`) {
			said++
			if !strings.Contains(line, "a-mesh-authkey") || !strings.Contains(line, "PROXY_ROLL=all") {
				t.Errorf("the line does not say what to do about it: %s", line)
			}
		}
	}
	if said != 1 {
		t.Errorf("%d lines say a-mesh is not rolled for want of a key id, want one:\n%s", said, strings.Join(*logs, "\n"))
	}
	if ev := rw.drainEvents(); len(ev) != 0 {
		t.Errorf("events: %q", ev)
	}
	rw.noDenials()
}

// staleRolls makes the list of proxy Deployments lastRolled reads answer
// as it stood at the moment of the call: the cache a real operator reads
// from trails its own writes, and can still say no proxy has been rolled
// just after one was.
func (rw *rollWorld) staleRolls() {
	rw.t.Helper()
	var frozen appsv1.DeploymentList
	if err := rw.admin.List(rw.ctx, &frozen, client.InNamespace(rw.cfg.Namespace)); err != nil {
		rw.t.Fatal(err)
	}
	rw.c = interceptor.NewClient(rw.c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			if deps, ok := list.(*appsv1.DeploymentList); ok && lo.LabelSelector != nil && lo.LabelSelector.String() == LabelManaged+"="+managedBy {
				frozen.DeepCopyInto(deps)
				return nil
			}
			return c.List(ctx, list, opts...)
		},
	})
}

// Two proxies must never be rolled at once. Rolling one takes it out of
// line, and the next in line used to learn that a roll had happened only
// from the Deployments, through a cache that could still show none.
func TestProxyRollIsNotDoubledByAStaleCache(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	rw.pass()
	rw.staleRolls()

	rw.wait(time.Minute)
	rw.wantOnNew("once every proxy has asked", "a-mesh")
	rw.well("a-mesh", true)
	rw.wait(5 * time.Minute)
	rw.wantOnNew("five minutes after a-mesh, with a cache that never saw it rolled", "a-mesh")
	rw.wait(5 * time.Minute)
	rw.wantOnNew("ten minutes after a-mesh", "a-mesh", "b-mesh")
}

// When whether a proxy may go cannot be found out, it does not go.
func TestProxyRollThatCannotBeDecidedDoesNotRoll(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	rw.pass()
	rw.failing(nil, func(list client.ObjectList, lo *client.ListOptions) bool {
		_, deps := list.(*appsv1.DeploymentList)
		return deps && lo.LabelSelector != nil && lo.LabelSelector.String() == LabelManaged+"="+managedBy
	})
	logs := rw.captureLogs()

	rw.wait(30 * time.Minute)
	rw.wantOnNew("with the proxy Deployments unreadable")
	if !strings.Contains(strings.Join(*logs, "\n"), "could not decide whether") {
		t.Errorf("nothing says the roll could not be decided:\n%s", strings.Join(*logs, "\n"))
	}
}

// The proxy this process rolled last is read by name, and a copy from
// before its roll -- healthy, as it was then -- says nothing about how it
// is now. However long ago the roll was, that copy is waited on, never
// taken as leave to roll the next.
func TestRolledProxyReadFromBeforeItsRollIsWaitedOn(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	g := rw.cfg.Roll
	g.first = rw.now.Add(-time.Hour)
	rolledAt := rw.now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
	g.rolled("a-mesh", rolledAt)
	if rw.deployment("a-mesh").Annotations[AnnRolledAt] != "" {
		t.Fatal("a-mesh already records a roll")
	}

	ok, wait, err := mayRoll(rw.ctx, rw.c, rw.hs, rw.cfg, "b-mesh", rw.secret("b-mesh-authkey").Labels[keyIDLabel], rw.events, nil)
	if err != nil || ok || !wait {
		t.Errorf("mayRoll = %v, %v, %v; want b-mesh to wait for a roll of a-mesh that the copy read does not show", ok, wait, err)
	}
}

// Being first in line and being rolled are two steps, with reads of the
// cluster between them. A proxy given its turn was not marked as being
// rolled, so a second proxy -- reconciled by another controller at the same
// moment, and first by name once it had asked -- could be given a turn
// too, find no roll recorded yet, and go alongside it. Two proxies ask at
// once here, each reading the proxy Deployments only when the other has
// reached that read too, or a moment has passed; one of them goes.
func TestTwoProxiesAskingAtOnceAreNotBothRolled(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	g := rw.cfg.Roll
	g.first = rw.now.Add(-time.Hour)

	// Each asks twice: whether it is the proxy the roll stopped at, before
	// its turn, and what was rolled last, holding it. The two are brought
	// together at either.
	var arrived atomic.Int32
	rw.c = interceptor.NewClient(rw.c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			if _, deps := list.(*appsv1.DeploymentList); deps && lo.LabelSelector != nil && lo.LabelSelector.String() == LabelManaged+"="+managedBy {
				both := int32(2)
				if arrived.Add(1) > 2 {
					both = 4
				}
				deadline := time.After(200 * time.Millisecond)
				for arrived.Load() < both {
					select {
					case <-deadline:
						return c.List(ctx, list, opts...)
					case <-time.After(time.Millisecond):
					}
				}
			}
			return c.List(ctx, list, opts...)
		},
	})

	proxies := []string{"b-mesh", "a-mesh"}
	keys := map[string]string{}
	for _, p := range proxies {
		keys[p] = rw.secret(p + "-authkey").Labels[keyIDLabel]
	}
	type answer struct {
		ok  bool
		err error
	}
	answers := make([]answer, len(proxies))
	var wg sync.WaitGroup
	for i, p := range proxies {
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			ok, _, err := mayRoll(rw.ctx, rw.c, rw.hs, rw.cfg, p, keys[p], nil, nil)
			answers[i] = answer{ok, err}
		}(i, p)
	}
	wg.Wait()

	var going []string
	for i, a := range answers {
		if a.err != nil {
			t.Fatalf("mayRoll(%s): %v", proxies[i], a.err)
		}
		if a.ok {
			going = append(going, proxies[i])
		}
	}
	if len(going) != 1 {
		t.Fatalf("proxies given leave to roll at once: %v, want exactly one", going)
	}

	// Until that one is rolled, or gives up its turn, nobody else goes.
	other := "a-mesh"
	if going[0] == "a-mesh" {
		other = "b-mesh"
	}
	if ok, _ := g.turn(other, rw.now, false); ok {
		t.Errorf("%s was given a turn while %s was being rolled", other, going[0])
	}
	g.rolled(going[0], rw.now.UTC().Format(time.RFC3339))
	if ok, ahead := g.turn("a-mesh", rw.now, false); !ok {
		t.Errorf("a-mesh was not given its turn once %s was rolled: waiting for %s", going[0], ahead)
	}
}

// A roll whose Deployment write fails has not happened, and its proxy must
// not hold the line as though it were being rolled.
func TestFailedRollWriteGivesUpTheTurn(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	g := rw.cfg.Roll
	g.first = rw.now.Add(-time.Hour)
	rw.c = interceptor.NewClient(rw.c, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, dep := obj.(*appsv1.Deployment); dep && obj.GetName() == "a-mesh" {
				return errAPIServer
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	if _, err := rw.reconcile(rw.parents["a-mesh"]); err == nil {
		t.Fatalf("the reconcile of a-mesh did not fail with its Deployment unwritable")
	}
	rw.wantOnNew("with a-mesh's Deployment unwritable")
	// a-mesh is still in line, so only a proxy earlier by name can be
	// first; what a-mesh may not do is hold it back as though it were
	// being rolled.
	if ok, ahead := g.turn("0-mesh", rw.now, false); !ok {
		t.Errorf("a proxy first by name was kept from its turn by a roll of a-mesh that failed: waiting for %s", ahead)
	}
}

// serveConfigMap is a proxy's serve ConfigMap, nil when there is none.
func (rw *rollWorld) serveConfigMap(proxy string) *corev1.ConfigMap {
	rw.t.Helper()
	var cm corev1.ConfigMap
	err := rw.admin.Get(rw.ctx, client.ObjectKey{Namespace: rw.cfg.Namespace, Name: proxy + "-serve"}, &cm)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		rw.t.Fatal(err)
	}
	return &cm
}

// A running proxy whose serve ConfigMap has gone (deleted by hand, or by a
// cleanup interrupted) still forwards where it did: the kubelet keeps the
// file it last mounted. Writing a new one repoints it as surely as
// rewriting one does, and it used to be written at once from the current
// TARGET_SERVICE, whatever DRY_RUN and PROXY_ROLL said. It is a serve
// change like any other now: never under DRY_RUN, which says what it would
// write, and otherwise in the proxy's turn.
func TestMissingServeConfigOfARunningProxyIsAServeChange(t *testing.T) {
	cases := []struct {
		roll      string
		dryRun    bool
		recreated bool
	}{
		{RollNone, true, false},
		{RollAll, true, false},
		{RollNone, false, false},
		{RollOne, false, true},
		{RollAll, false, true},
	}
	for _, tc := range cases {
		name := "PROXY_ROLL=" + tc.roll
		if tc.dryRun {
			name += ", DRY_RUN"
		}
		t.Run(name, func(t *testing.T) {
			rw := newRollWorld(t, tc.roll)
			rw.cfg.DryRun = tc.dryRun
			if err := rw.admin.Delete(rw.ctx, rw.serveConfigMap("a-mesh")); err != nil {
				t.Fatal(err)
			}
			rw.cfg.TargetService = "gateway/cilium-gateway-lab"
			logs := rw.captureLogs()

			rw.pass()
			rw.wait(time.Minute)

			cm := rw.serveConfigMap("a-mesh")
			if !tc.recreated {
				if cm != nil {
					t.Errorf("the missing serve config of a running proxy was written: %s", cm.Data["serve.json"])
				}
				if tc.dryRun && !strings.Contains(strings.Join(wouldLines(*logs), "\n"), "dry run: would recreate the serve config") {
					t.Errorf("no line says the dry run would have recreated it:\n%s", strings.Join(*logs, "\n"))
				}
				return
			}
			if cm == nil || !strings.Contains(cm.Data["serve.json"], "cilium-gateway-lab.gateway.svc") {
				t.Errorf("in its turn, the serve config was not recreated from what this operator builds: %v", cm)
			}
			rw.noDenials()
		})
	}
}

// A serve ConfigMap with no Deployment beside it is read by nothing, so a
// new proxy gets it rewritten -- but only once its Deployment has been
// created. A Deployment that could not be created leaves it as it is.
func TestServeConfigOfANewProxyIsWrittenWithItsDeployment(t *testing.T) {
	hr := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, hr)
	w.cfg.DryRun = true
	roll, err := NewProxyRoll(RollNone)
	if err != nil {
		t.Fatal(err)
	}
	w.cfg.Roll = roll
	stale := buildServeConfig(w.cfg, httpRouteProxySpec(hr, "nas"))
	stale.Data = map[string]string{"serve.json": serveConfig([]tcpForward{{listen: 443, target: "somewhere-else.default.svc.cluster.local:443"}})}
	if err := w.admin.Create(w.ctx, stale); err != nil {
		t.Fatal(err)
	}
	healthy := w.c
	w.c = interceptor.NewClient(healthy, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, dep := obj.(*appsv1.Deployment); dep {
				return errAPIServer
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	if _, err := w.reconcile(hr); err == nil {
		t.Fatalf("the reconcile did not fail with Deployments uncreatable")
	}
	if got := w.serve("nas-mesh"); !strings.Contains(got, "somewhere-else") {
		t.Errorf("the serve config was rewritten although no Deployment was created: %s", got)
	}

	w.c = healthy
	w.mustReconcile(hr)
	if got := w.serve("nas-mesh"); !strings.Contains(got, "cilium-ingress.kube-system.svc") {
		t.Errorf("the new proxy was created on a serve config this operator did not build: %s", got)
	}
	w.noDenials()
}

// With neither a Deployment nor a serve ConfigMap, the ConfigMap is created
// along with the Deployment, and not when the Deployment could not be.
func TestServeConfigIsNotCreatedWithoutItsDeployment(t *testing.T) {
	hr := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, hr)
	healthy := w.c
	w.c = interceptor.NewClient(healthy, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, dep := obj.(*appsv1.Deployment); dep {
				return errAPIServer
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	if _, err := w.reconcile(hr); err == nil {
		t.Fatalf("the reconcile did not fail with Deployments uncreatable")
	}
	var cm corev1.ConfigMap
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: "nas-mesh-serve"}, &cm); !apierrors.IsNotFound(err) {
		t.Errorf("a serve config was created for a proxy whose Deployment was not: %v", err)
	}
	w.c = healthy
	w.mustReconcile(hr)
	if got := w.serve("nas-mesh"); !strings.Contains(got, "cilium-ingress.kube-system.svc") {
		t.Errorf("the new proxy's serve config: %s", got)
	}
	w.noDenials()
}

// A turn held by a proxy that is not being rolled holds up everyone behind
// it. It is let go of when mayRoll declines it after all, when the proxy is
// taken out of line, and when it has stopped asking.
func TestATurnIsNotHeldByAProxyThatIsNotBeingRolled(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	fresh := func(t *testing.T) *ProxyRoll {
		g, err := NewProxyRoll(RollOne)
		if err != nil {
			t.Fatal(err)
		}
		g.first = t0.Add(-time.Hour)
		return g
	}

	t.Run("declined by mayRoll", func(t *testing.T) {
		rw := newRollWorld(t, RollOne)
		rw.upgrade()
		g := rw.cfg.Roll
		g.first = rw.now.Add(-time.Hour)
		rw.failing(nil, func(list client.ObjectList, lo *client.ListOptions) bool {
			_, deps := list.(*appsv1.DeploymentList)
			return deps && lo.LabelSelector != nil && lo.LabelSelector.String() == LabelManaged+"="+managedBy
		})
		if ok, _, _ := mayRoll(rw.ctx, rw.c, rw.hs, rw.cfg, "b-mesh", rw.secret("b-mesh-authkey").Labels[keyIDLabel], nil, nil); ok {
			t.Fatalf("b-mesh was let go with the proxy Deployments unreadable")
		}
		if ok, ahead := g.turn("a-mesh", rw.now, false); !ok {
			t.Errorf("a-mesh, first by name, was kept from its turn by b-mesh, which was not rolled: waiting for %s", ahead)
		}
	})

	t.Run("taken out of line", func(t *testing.T) {
		g := fresh(t)
		if ok, _ := g.turn("b-mesh", t0, false); !ok {
			t.Fatal("b-mesh was not given its turn")
		}
		g.forget("b-mesh")
		if ok, ahead := g.turn("c-mesh", t0, false); !ok {
			t.Errorf("c-mesh was kept from its turn by b-mesh, taken out of line: waiting for %s", ahead)
		}
	})

	t.Run("silent too long", func(t *testing.T) {
		g := fresh(t)
		if ok, _ := g.turn("b-mesh", t0, false); !ok {
			t.Fatal("b-mesh was not given its turn")
		}
		if ok, _ := g.turn("c-mesh", t0.Add(time.Minute), false); ok {
			t.Fatal("c-mesh was given a turn while b-mesh held it")
		}
		if ok, ahead := g.turn("c-mesh", t0.Add(rollAskFor), false); !ok {
			t.Errorf("c-mesh was kept from its turn by b-mesh, silent for %s: waiting for %s", rollAskFor, ahead)
		}
	})
}

// A roll that stopped at a broken proxy is mended by giving that proxy a
// template that works. It is the one proxy a further change must reach; held
// behind its own health it would never get it, and nor would the rest.
func TestCorrectedTemplateReachesTheProxyTheRollStoppedAt(t *testing.T) {
	const fixedImage = "example.com/tailscale:fixed"
	rw := newRollWorld(t, RollOne)
	rw.upgrade()
	rw.pass()
	rw.wait(time.Minute)
	rw.wantOnNew("the first roll", "a-mesh")
	rw.well("a-mesh", true)
	rw.wait(11 * time.Minute)
	rw.wantOnNew("the second roll", "a-mesh", "b-mesh")

	// b-mesh, which is not first by name, comes up broken; then a template
	// that works is configured, so every proxy has something pending.
	rw.well("b-mesh", false)
	rw.cfg.ProxyImage = fixedImage
	rw.wait(2 * time.Minute)
	if got := rw.image("b-mesh"); got != newImage {
		t.Fatalf("b-mesh was rolled again (%s) before it had its five minutes", got)
	}
	rw.wait(15 * time.Minute)
	if got := rw.image("b-mesh"); got != fixedImage {
		t.Errorf("the proxy the roll stopped at is still on %s; the corrected template never reached it", got)
	}
	for _, p := range []string{"a-mesh", "egress-apps-ollama"} {
		if rw.image(p) == fixedImage {
			t.Errorf("%s was rolled while b-mesh was unwell", p)
		}
	}

	// Still broken on it: with nothing new to give it, it is left alone.
	at := rw.deployment("b-mesh").Annotations[AnnRolledAt]
	rw.well("b-mesh", false)
	rw.wait(20 * time.Minute)
	if got := rw.deployment("b-mesh").Annotations[AnnRolledAt]; got != at {
		t.Errorf("b-mesh was rolled again with no change to give it (%s, then %s)", at, got)
	}
	rw.well("b-mesh", true)
	rw.wait(time.Minute)
	if got := rw.image("a-mesh"); got != fixedImage {
		t.Errorf("the roll did not go on once b-mesh was healthy: a-mesh is on %s", got)
	}
}

// Whether a proxy is the one the roll stopped at is read before it takes its
// turn. If that stops being so in between, it must not go ahead of the line
// on what it read before.
func TestRepairIsDecidedAgainOnceTheTurnIsHeld(t *testing.T) {
	for name, between := range map[string]func(rw *rollWorld){
		"it became healthy": func(rw *rollWorld) { rw.well("b-mesh", true) },
		"another was rolled": func(rw *rollWorld) {
			dep := rw.deployment("egress-apps-ollama")
			dep.Annotations = map[string]string{AnnRolledAt: rw.now.UTC().Format(time.RFC3339)}
			if err := rw.admin.Update(rw.ctx, dep); err != nil {
				t.Fatal(err)
			}
		},
		"the roll stopped at another": func(rw *rollWorld) {
			dep := rw.deployment("egress-apps-ollama")
			dep.Annotations = map[string]string{AnnRolledAt: rw.now.Add(-10 * time.Minute).UTC().Format(time.RFC3339)}
			if err := rw.admin.Update(rw.ctx, dep); err != nil {
				t.Fatal(err)
			}
			rw.well("egress-apps-ollama", false)
		},
		"nothing happened": nil,
	} {
		t.Run(name, func(t *testing.T) {
			rw := newRollWorld(t, RollOne)
			g := rw.cfg.Roll
			g.first = rw.now.Add(-time.Hour)
			dep := rw.deployment("b-mesh")
			dep.Annotations = map[string]string{AnnRolledAt: rw.now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)}
			if err := rw.admin.Update(rw.ctx, dep); err != nil {
				t.Fatal(err)
			}
			rw.well("b-mesh", false)
			g.turn("a-mesh", rw.now, false) // waiting, and first by name
			g.giveUp("a-mesh")

			lists := 0
			rw.c = interceptor.NewClient(rw.c, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, deps := list.(*appsv1.DeploymentList); deps {
						if lists++; lists == 2 && between != nil {
							between(rw)
						}
					}
					return c.List(ctx, list, opts...)
				},
			})
			ok, wait, err := mayRoll(rw.ctx, rw.c, rw.hs, rw.cfg, "b-mesh", rw.secret("b-mesh-authkey").Labels[keyIDLabel], nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if want := between == nil; ok != want {
				t.Errorf("given leave to roll: %v, want %v", ok, want)
			}
			if !ok && !wait {
				t.Errorf("turned down without being asked again")
			}
			if !ok && g.rolling != "" {
				t.Errorf("turned down, %s still holds the turn", g.rolling)
			}
		})
	}
}
