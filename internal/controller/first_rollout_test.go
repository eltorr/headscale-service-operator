package controller

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The first rollout of this build is onto a tailnet that is in use: proxies
// an earlier build enrolled, which record nothing about their nodes and run
// a pod template this build no longer writes, beside service proxies built
// by hand under the same tag and people's own devices. With the settings
// config/deploy.yaml ships, installing it must change none of that. It may
// only add: what it learns about its own proxies, and what it reports.

// shippedSettings is the operator's environment as the manifest sets it.
func shippedSettings(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(deployManifest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := yaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		var dep appsv1.Deployment
		if err := dec.Decode(&dep); errors.Is(err, io.EOF) {
			t.Fatal("no Deployment in the manifest")
		} else if err != nil {
			t.Fatal(err)
		}
		if dep.Kind != "Deployment" {
			continue
		}
		env := map[string]string{}
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
		return env
	}
}

// liveCluster is four HTTPRoute proxies as an earlier build left them, on a
// tailnet with eight hand-built proxies and two people's devices, and the
// operator configured as the manifest ships it.
type liveCluster struct {
	*world
	routes    []client.Object
	hosts     []string
	templates map[string]string
	reaper    *Reaper
}

func newLiveCluster(t *testing.T) *liveCluster {
	t.Helper()
	lc := &liveCluster{hosts: []string{"gitlab", "grafana", "nas", "wiki"}, templates: map[string]string{}}
	for _, h := range lc.hosts {
		lc.routes = append(lc.routes, exposedRoute(h, nil, h+".example.com"))
	}
	lc.world = newWorld(t, lc.routes...)

	// Enrolled the way any build enrols, then cut back to what the earlier
	// one recorded and ran.
	for i, r := range lc.routes {
		host, proxy := lc.hosts[i], lc.hosts[i]+"-mesh"
		lc.mustReconcile(r)
		keyID := lc.hs.keys[i].ID
		lc.hs.keys[i].Used = true
		shown := fmt.Sprintf("hskey-auth-Live%08d-", i)

		secret := lc.secret(proxy + "-authkey")
		delete(secret.Labels, keyIDLabel)
		secret.Annotations = nil
		secret.StringData = nil
		secret.Data = map[string][]byte{"TS_AUTHKEY": []byte(shown + legacyKeySecret)}
		if err := lc.admin.Update(lc.ctx, secret); err != nil {
			t.Fatal(err)
		}
		state := lc.secret(proxy + "-state")
		state.Data = map[string][]byte{"_machinekey": []byte("identity-of-" + host)}
		if err := lc.admin.Update(lc.ctx, state); err != nil {
			t.Fatal(err)
		}
		// The earlier pod template: no security context, and the parent
		// labels it used to stamp on pods.
		dep := lc.deployment(proxy)
		dep.Spec.Template.Spec.SecurityContext = nil
		dep.Spec.Template.Spec.Containers[0].SecurityContext = nil
		dep.Spec.Template.Labels[LabelParentKind] = "HTTPRoute"
		if err := lc.admin.Update(lc.ctx, dep); err != nil {
			t.Fatal(err)
		}
		lc.templates[proxy] = fmt.Sprintf("%+v", lc.deployment(proxy).Spec.Template)

		n := joinedWith(fmt.Sprint(i+1), host, keyID, shown, "tag:svc")
		n.Online = true
		lc.hs.nodes = append(lc.hs.nodes, n)
	}
	// One of them was tagged by hand as well, in headscale.
	lc.hs.nodes[2].Tags = []string{"tag:svc", "tag:storage"}
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("svc-%d", i)
		lc.hs.nodes = append(lc.hs.nodes, handBuilt(fmt.Sprint(20+i), name, name))
	}
	// A hand-built proxy that shares a managed proxy's hostname.
	lc.hs.nodes = append(lc.hs.nodes, handBuilt("30", "nas", "nas-x7f2"))
	lc.hs.nodes = append(lc.hs.nodes, node("40", "laptop", "laptop", ""), node("41", "phone", "phone", ""))

	env := shippedSettings(t)
	lc.cfg.DryRun = env["DRY_RUN"] == "true"
	lc.cfg.PublishServices = env["PUBLISH_SERVICES"] == "true"
	roll, err := NewProxyRoll(env["PROXY_ROLL"])
	if err != nil {
		t.Fatal(err)
	}
	lc.cfg.Roll = roll
	var max int
	if _, err := fmt.Sscan(env["MAX_TEARDOWNS"], &max); err != nil {
		t.Fatalf("MAX_TEARDOWNS in the manifest: %v", err)
	}
	// As cmd/main.go builds it, with its record in the proxy namespace.
	lc.cfg.Brake = lc.persistedBrake(max, time.Now())
	_, unrecorded := env["REAP_UNRECORDED"]
	lc.reaper = &Reaper{DryRun: env["REAP_DRY_RUN"] == "true", ReapUnrecorded: unrecorded}

	lc.hs.keyLists, lc.hs.nodeLookups, lc.hs.nodeLists = 0, 0, 0
	lc.drainEvents()
	lc.states = nil
	return lc
}

// wantNothingTakenAway asserts the whole promise: the tailnet as it was,
// every proxy's credentials and pod template as they were, and nothing
// minted.
func (lc *liveCluster) wantNothingTakenAway(nodes []headscale.Node, deletes *int) {
	lc.t.Helper()
	lc.wantNoHeadscaleMutations()
	if !reflect.DeepEqual(lc.hs.nodes, nodes) {
		lc.t.Errorf("the tailnet's nodes changed:\n was %+v\n now %+v", nodes, lc.hs.nodes)
	}
	if len(lc.hs.keys) != len(lc.hosts) {
		lc.t.Errorf("%d keys exist, want the %d the proxies were enrolled with: nothing minted", len(lc.hs.keys), len(lc.hosts))
	}
	if *deletes != 0 {
		lc.t.Errorf("%d deletes were sent to the cluster", *deletes)
	}
	for i, host := range lc.hosts {
		proxy := host + "-mesh"
		if got := fmt.Sprintf("%+v", lc.deployment(proxy).Spec.Template); got != lc.templates[proxy] {
			lc.t.Errorf("%s: the pod template was rewritten, which restarts the proxy:\n was %s\n now %s", proxy, lc.templates[proxy], got)
		}
		if got := string(lc.secret(proxy + "-state").Data["_machinekey"]); got != "identity-of-"+host {
			lc.t.Errorf("%s: node identity is now %q", proxy, got)
		}
		if got := authKeyOf(lc.secret(proxy + "-authkey")); !strings.HasPrefix(got, fmt.Sprintf("hskey-auth-Live%08d-", i)) {
			lc.t.Errorf("%s: the key in its Secret was replaced", proxy)
		}
		lc.wantOwner(proxy, "HTTPRoute apps/"+host)
	}
}

func TestFirstRolloutUnderShippedSettingsTakesNothingAway(t *testing.T) {
	lc := newLiveCluster(t)
	if !lc.cfg.DryRun || lc.cfg.Roll.Mode() != RollNone || !lc.reaper.DryRun || lc.reaper.ReapUnrecorded {
		t.Fatalf("the manifest no longer ships the settings this test is about: DRY_RUN %v, PROXY_ROLL %s, REAP_DRY_RUN %v, REAP_UNRECORDED %v",
			lc.cfg.DryRun, lc.cfg.Roll.Mode(), lc.reaper.DryRun, lc.reaper.ReapUnrecorded)
	}
	// A Service that already carries the expose annotation, copied there
	// by a chart from its Ingress. Publishing Services is new in this
	// build, and ships off.
	copied := publishedService("chart-web", nil, tcpPort("http", 80))
	if err := lc.admin.Create(lc.ctx, copied); err != nil {
		t.Fatal(err)
	}
	nodes := append([]headscale.Node(nil), lc.hs.nodes...)
	deletes := lc.countDeletes()
	logs := lc.captureLogs()

	// Startup, two resyncs and two passes of the periodic cleanup.
	var reaped []string
	for pass := 0; pass < 3; pass++ {
		for _, r := range lc.routes {
			lc.mustReconcile(r)
		}
		lc.mustPublish(copied)
		lc.mustReconcile(copied)
		if pass > 0 {
			for _, line := range lc.reap(lc.reaper).lines {
				reaped = append(reaped, line.String())
			}
		}
	}

	lc.wantNothingTakenAway(nodes, deletes)
	if lc.deployment("chart-web-mesh") != nil || len(lc.live(copied).GetFinalizers()) != 0 {
		t.Errorf("a Service carrying a copied expose annotation was published")
	}

	// What it added: each proxy's node is now on record, and reported.
	for i, r := range lc.routes {
		host, proxy := lc.hosts[i], lc.hosts[i]+"-mesh"
		secret := lc.secret(proxy + "-authkey")
		wantTags := "tag:svc"
		if host == "nas" {
			wantTags = "tag:storage,tag:svc"
		}
		if secret.Labels[keyIDLabel] != lc.hs.keys[i].ID || secret.Annotations[nodeIDAnnotation] != fmt.Sprint(i+1) ||
			secret.Annotations[appliedTagsAnnotation] != wantTags {
			t.Errorf("%s: recorded key id %q, node id %q, tags %q; want %s, %d and %q, as found",
				proxy, secret.Labels[keyIDLabel], secret.Annotations[nodeIDAnnotation], secret.Annotations[appliedTagsAnnotation],
				lc.hs.keys[i].ID, i+1, wantTags)
		}
		if st := lc.status(r); len(st) != 1 || st[0].State != StateJoined || st[0].NodeID != fmt.Sprint(i+1) {
			t.Errorf("%s: status = %+v, want Joined as node %d", host, st, i+1)
		}
	}

	// Nothing was even proposed: every proxy has a live parent.
	if would := wouldLines(*logs); len(would) != 0 {
		t.Errorf("a healthy cluster produced dry-run lines:\n%s", strings.Join(would, "\n"))
	}
	for _, line := range reaped {
		if strings.Contains(line, "would ") {
			t.Errorf("the cleanup proposed removing something from a healthy cluster: %s", line)
		}
	}
	// One Warning: the node somebody tagged by hand, left as it was.
	events := lc.drainEvents()
	if len(events) != 1 || !strings.Contains(events[0], ReasonTagsDiffer) || !strings.Contains(events[0], "tag:storage") {
		t.Errorf("events = %q, want only the notice about the hand-tagged node", events)
	}
	lc.noDenials()
}

// The same rollout with a setting wrong: a GATEWAY_NAME that matches no
// route, which makes every proxy look unwanted. Nothing goes, and the log
// says what would have.
func TestFirstRolloutWithAWrongGatewayNameTakesNothingAway(t *testing.T) {
	lc := newLiveCluster(t)
	lc.cfg.GatewayName = "gateway/not-the-one"
	nodes := append([]headscale.Node(nil), lc.hs.nodes...)
	deletes := lc.countDeletes()
	logs := lc.captureLogs()

	for pass := 0; pass < 3; pass++ {
		for _, r := range lc.routes {
			lc.mustReconcile(r)
		}
		lc.reap(lc.reaper)
	}

	lc.wantNothingTakenAway(nodes, deletes)
	would := wouldLines(*logs)
	for _, host := range lc.hosts {
		said := false
		for _, line := range would {
			if strings.Contains(line, "tear down a proxy") && strings.Contains(line, `"proxy"="`+host+`-mesh"`) {
				said = true
			}
		}
		if !said {
			t.Errorf("no dry-run line says %s-mesh would be torn down:\n%s", host, strings.Join(would, "\n"))
		}
		if !controllerutilContains(lc.live(lc.routes[0]).GetFinalizers(), finalizer) {
			t.Errorf("a route was let go of although its proxy was not torn down")
		}
	}
	if events := lc.drainEvents(); len(events) != 0 {
		t.Errorf("events for things that were not done: %q", events)
	}
	lc.noDenials()
}

// The proxies that are running forward to the Service an earlier
// configuration named, and the manifest names another. containerboot
// reloads its serve configuration as soon as the file changes, so writing
// the new one would repoint every proxy at once, restart or no restart.
// Under the shipped settings none of them is rewritten, and the log says
// what would have been.
func TestFirstRolloutWithAnotherTargetServiceRepointsNoProxy(t *testing.T) {
	lc := newLiveCluster(t)
	was := map[string]string{}
	for _, h := range lc.hosts {
		was[h] = lc.serve(h + "-mesh")
		if !strings.Contains(was[h], `"443":{"TCPForward":"cilium-ingress.kube-system.svc.cluster.local:443"}`) {
			t.Fatalf("%s-mesh does not start out forwarding to kube-system/cilium-ingress: %s", h, was[h])
		}
	}
	lc.cfg.TargetService = shippedSettings(t)["TARGET_SERVICE"]
	if lc.cfg.TargetService != "gateway/cilium-gateway-lab" {
		t.Fatalf("the manifest ships TARGET_SERVICE=%q; this test is about gateway/cilium-gateway-lab", lc.cfg.TargetService)
	}
	nodes := append([]headscale.Node(nil), lc.hs.nodes...)
	deletes := lc.countDeletes()
	logs := lc.captureLogs()

	for pass := 0; pass < 3; pass++ {
		for _, r := range lc.routes {
			lc.mustReconcile(r)
		}
		lc.reap(lc.reaper)
	}

	lc.wantNothingTakenAway(nodes, deletes)
	for _, h := range lc.hosts {
		if got := lc.serve(h + "-mesh"); got != was[h] {
			t.Errorf("%s-mesh's serve config was rewritten under DRY_RUN and PROXY_ROLL=none:\n was %s\n now %s", h, was[h], got)
		}
		// Said once, not on every reconcile: a dry run left on for days
		// would otherwise fill the log with the same line per proxy.
		said := 0
		for _, line := range wouldLines(*logs) {
			if strings.Contains(line, "rewrite the serve config") && strings.Contains(line, `"proxy"="`+h+`-mesh"`) &&
				strings.Contains(line, "cilium-ingress.kube-system.svc.cluster.local:443") &&
				strings.Contains(line, "cilium-gateway-lab.gateway.svc.cluster.local:443") {
				said++
			}
		}
		if said != 1 {
			t.Errorf("%d dry-run lines say %s-mesh's serve config would be rewritten, from where to where, over three passes; want one:\n%s", said, h, strings.Join(wouldLines(*logs), "\n"))
		}
	}

	// A different change is a different line, said once in its turn.
	lc.cfg.TargetPort = 8443
	for pass := 0; pass < 2; pass++ {
		for _, r := range lc.routes {
			lc.mustReconcile(r)
		}
	}
	for _, h := range lc.hosts {
		said := 0
		for _, line := range wouldLines(*logs) {
			if strings.Contains(line, "rewrite the serve config") && strings.Contains(line, `"proxy"="`+h+`-mesh"`) &&
				strings.Contains(line, "cilium-gateway-lab.gateway.svc.cluster.local:8443") {
				said++
			}
		}
		if said != 1 {
			t.Errorf("%d dry-run lines say %s-mesh's serve config would be rewritten to port 8443 instead, over two passes; want one", said, h)
		}
	}
	lc.noDenials()
}
