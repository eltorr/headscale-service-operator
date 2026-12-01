package controller

import (
	"errors"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The egress target is written by whoever may annotate a Service, and its
// host goes onto socat's command line. Anything but a name or an address
// there is a way to give socat options, a second address, or a command.
func TestEgressTargetCannotCarryMoreThanAHost(t *testing.T) {
	for _, v := range []string{
		"[10.96.0.1:443!!EXEC:/bin/sh -c id,path=/bin]:80",
		"[nas,fork]:80",
		"[nas!!SYSTEM:id]:80",
		"[nas:5432]:80",
		"nas,sourceport=1:80",
		"nas!!EXEC:id:80",
		"nas host:80",
		"nas_1:80",
		"-nas:80",
		"nas..example.com:80",
	} {
		if host, port, err := parseEgressTarget(v); err == nil {
			t.Errorf("%q was accepted as host %q port %d", v, host, port)
		}
	}
}

// An egress proxy dials out to the tailnet. A target inside the cluster would
// make the proxy namespace a relay round the asking namespace's NetworkPolicy.
func TestEgressTargetIsADeviceOnTheTailnet(t *testing.T) {
	for _, v := range []string{
		"nas:5432", "3dprinter:80", "7700x:22", "nas.tail.example.com:443", "db-1.example.net:5432",
		"100.64.0.7:11434", "100.127.255.254:22",
	} {
		if _, _, err := parseEgressTarget(v); err != nil {
			t.Errorf("%q was refused: %v", v, err)
		}
	}
	for v, why := range map[string]string{
		"db.other-ns.svc.cluster.local:5432": "inside the cluster",
		"db.other-ns.svc:5432":               "inside the cluster",
		"localhost:1055":                     "inside the cluster",
		"proxy.localhost:1055":               "inside the cluster",
		"127.0.0.1:1055":                     "not a tailnet address",
		"10.96.0.1:443":                      "not a tailnet address",
		"169.254.169.254:80":                 "not a tailnet address",
		"100.128.0.1:80":                     "not a tailnet address",
		"[fd7a:115c:a1e0::7]:80":             "IPv6",
		"[::1]:1055":                         "IPv6",
		"10.0.0.300:80":                      "not an IPv4 address",
		"1.2.3:80":                           "not an IPv4 address",
		"0xa.0x60.0.1:443":                   "not an IPv4 address",
		"nas.0x7f000001:443":                 "not an IPv4 address",
	} {
		if _, _, err := parseEgressTarget(v); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: want a refusal saying %q, got %v", v, why, err)
		}
	}
}

// What reaches the forwarder is the host as written and nothing else, and the
// proxy's tailscale takes no connection from the tailnet: its SOCKS server
// has no authentication.
func TestEgressProxyTakesNothingFromTheTailnet(t *testing.T) {
	cfg := cleanupCfg()
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "nas", Namespace: "apps"}}
	spec := egressProxySpec(svc)
	d := buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "nas.tail.example.com", 5432)

	var ts, forward *corev1.Container
	for i := range d.Spec.Template.Spec.Containers {
		switch c := &d.Spec.Template.Spec.Containers[i]; c.Name {
		case "ts":
			ts = c
		case "forward":
			forward = c
		}
	}
	if ts == nil || forward == nil {
		t.Fatalf("want containers ts and forward, got %v", d.Spec.Template.Spec.Containers)
	}
	env := map[string]string{}
	for _, e := range ts.Env {
		env[e.Name] = e.Value
	}
	if args := strings.Fields(env["TS_EXTRA_ARGS"]); len(args) != 2 || args[0] != "--login-server="+cfg.LoginServer || args[1] != "--shields-up" {
		t.Errorf("TS_EXTRA_ARGS = %q, want the login server and --shields-up", env["TS_EXTRA_ARGS"])
	}
	if !strings.HasPrefix(env["TS_SOCKS5_SERVER"], "localhost:") {
		t.Errorf("the SOCKS server listens on %q, want loopback only", env["TS_SOCKS5_SERVER"])
	}
	if got := forward.Args[len(forward.Args)-1]; !strings.HasSuffix(got, ":nas.tail.example.com:5432") || strings.ContainsAny(got, ",! ") {
		t.Errorf("forwarder target argument is %q", got)
	}

	// A published device must stay reachable: shields are for egress only.
	for _, e := range baseProxyEnv(cfg, spec, spec.authKeySecretName()) {
		if e.Name == "TS_EXTRA_ARGS" && strings.Contains(e.Value, "shields") {
			t.Errorf("every proxy got %q; only egress proxies refuse inbound connections", e.Value)
		}
	}
}

// A name is compared as DNS compares it.
func TestEgressTargetIsReadAsDNSReadsIt(t *testing.T) {
	if host, port, err := parseEgressTarget("NAS.Tail.Example.Com.:443"); err != nil || host != "nas.tail.example.com" || port != 443 {
		t.Errorf("read as %q %d, %v", host, port, err)
	}
}

// Anything that resolves inside the cluster parses as a name. Only a device
// headscale knows is a target, by its short name, its address, or its full
// name under the tailnet's own domain.
func TestOnlyADeviceOnTheTailnetIsATarget(t *testing.T) {
	nodes := []headscale.Node{{ID: "1", GivenName: "nas", IPAddresses: []string{"fd7a:115c:a1e0::7", "100.64.0.7"}}, {ID: "2", GivenName: "3dprinter", IPAddresses: []string{"100.64.0.9"}}, {ID: "3", GivenName: "lanbox", IPAddresses: []string{"192.168.1.9"}}}
	with, without := Config{TailnetDomain: "tail.example.com"}, Config{}
	for _, host := range []string{"nas", "100.64.0.7", "3dprinter"} {
		for _, cfg := range []Config{with, without} {
			if err := egressErr(cfg, nodes, host); err != nil {
				t.Errorf("%q refused: %v", host, err)
			}
		}
	}
	if err := egressErr(with, nodes, "nas.tail.example.com"); err != nil {
		t.Errorf("the device's full name was refused: %v", err)
	}
	for _, host := range []string{"lanbox", "kubernetes", "kubernetes.default", "nas.default", "db.prod", "metadata.google.internal", "nas.example.com", "nas.evil.tail.example.com", "printer.tail.example.com", "100.64.0.8"} {
		for _, cfg := range []Config{with, without} {
			if err := egressErr(cfg, nodes, host); err == nil {
				t.Errorf("%q was accepted (TAILNET_DOMAIN=%q)", host, cfg.TailnetDomain)
			}
		}
	}
	if err := egressErr(without, nodes, "nas.tail.example.com"); err == nil || !strings.Contains(err.Error(), "TAILNET_DOMAIN") {
		t.Errorf("a full name without TAILNET_DOMAIN: want a refusal naming the setting, got %v", err)
	}
}

func TestTailnetDomainSetting(t *testing.T) {
	for in, want := range map[string]string{"": "", "tail.example.com": "tail.example.com", "Tail.Example.Com.": "tail.example.com"} {
		if got, err := TailnetDomainSetting(in); err != nil || got != want {
			t.Errorf("%q read as %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"default", "cluster.local", "svc.cluster.local", "default.svc", "-x.com", "a b.com", "tail.example.com,x"} {
		if got, err := TailnetDomainSetting(bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
}

// Through the controller: a name inside the cluster mints nothing, makes
// nothing and is reported where its author looks.
func TestEgressToAClusterNameIsRefusedAndReported(t *testing.T) {
	svc := egressParent()
	svc.Annotations[AnnEgressTarget] = "kubernetes.default:443"
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	if len(w.hs.keys) != 0 || w.deployment(proxyOf(svc)) != nil {
		t.Errorf("minted %d keys for a target inside the cluster", len(w.hs.keys))
	}
	if ev := w.drainEvents(); len(ev) != 1 || !strings.Contains(ev[0], ReasonEgressTargetRefused) {
		t.Errorf("events %q, want one %s", ev, ReasonEgressTargetRefused)
	}
}

// With headscale unreachable there is no address to dial: nothing is made and
// an existing proxy is left as it is.
func TestAnUnreachableHeadscaleChangesNoEgressProxy(t *testing.T) {
	svc := egressParent()
	w := newWorld(t, svc)
	w.hs.listErr = errors.New("headscale is down")
	if _, err := w.reconcile(svc); err == nil || len(w.hs.keys) != 0 {
		t.Fatalf("a proxy was made unchecked: %v, %d keys", err, len(w.hs.keys))
	}
	w.hs.listErr = nil
	w.mustReconcile(svc)
	before := w.deployment(proxyOf(svc)).ResourceVersion
	w.hs.listErr = errors.New("headscale is down")
	if _, err := w.reconcile(svc); err == nil || w.deployment(proxyOf(svc)).ResourceVersion != before {
		t.Errorf("the existing proxy was changed: %v", err)
	}
}

// The forwarder dials the node's address and never its name: a name the
// proxy's ACL hides is looked up in the pod's DNS.
func TestTheForwarderDialsAnAddress(t *testing.T) {
	svc := egressParent()
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	for _, c := range w.deployment(proxyOf(svc)).Spec.Template.Spec.Containers {
		if c.Name == "forward" && !strings.HasSuffix(c.Args[len(c.Args)-1], ":100.64.9.1:11434") {
			t.Errorf("dials %q", c.Args[len(c.Args)-1])
		}
	}
}

// A namespace that may not publish learns nothing about what is on the
// tailnet, and costs headscale nothing.
func TestARefusedNamespaceIsNotToldWhichDevicesExist(t *testing.T) {
	for _, target := range []string{"omni:80", "nosuchdevice:80"} {
		svc := egressParent()
		svc.Annotations[AnnEgressTarget] = target
		w := newWorld(t, svc)
		w.cfg.AllowedNamespaces = []string{"elsewhere"}
		_, _ = w.reconcile(svc)
		ev := w.drainEvents()
		if len(ev) != 1 || !strings.Contains(ev[0], ReasonNamespaceRefused) || w.hs.nodeLists != 0 {
			t.Errorf("%s: events %q, %d listings", target, ev, w.hs.nodeLists)
		}
	}
}

// EGRESS off leaves an earlier proxy alone, whatever happens to its
// annotation, and still lets its Service be deleted.
func TestEgressOffLeavesProxiesAndReleasesDeletedServices(t *testing.T) {
	svc := egressParent()
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	w.hs.keys[0].Used = true
	w.joined("7", hostOf(svc))
	w.cfg.Egress = false

	var live corev1.Service
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(svc), &live); err != nil {
		t.Fatal(err)
	}
	delete(live.Annotations, AnnEgressTarget)
	if err := w.admin.Update(w.ctx, &live); err != nil {
		t.Fatal(err)
	}
	w.mustReconcile(svc)
	w.reap(&Reaper{})
	if w.deployment(proxyOf(svc)) == nil || len(w.hs.deleted) != 0 {
		t.Fatalf("the proxy was torn down with EGRESS off: deleted %v", w.hs.deleted)
	}

	w.remove(svc)
	if !w.gone(svc) {
		t.Error("a deleted egress Service hangs on its finalizer with EGRESS off")
	}
	if w.deployment(proxyOf(svc)) != nil {
		t.Error("its proxy was left behind")
	}

	fresh := egressIn("dev", "ollama")
	w = newWorld(t, fresh)
	w.cfg.Egress = false
	w.mustReconcile(fresh)
	if len(w.hs.keys) != 0 {
		t.Error("a proxy was made with EGRESS off")
	}
}

func egressErr(cfg Config, nodes []headscale.Node, host string) error {
	_, err := egressAddress(cfg, nodes, host)
	return err
}

// Two devices of one name are not one target.
func TestAnAmbiguousDeviceNameIsRefused(t *testing.T) {
	nodes := []headscale.Node{{ID: "1", GivenName: "nas", IPAddresses: []string{"100.64.0.7"}}, {ID: "2", GivenName: "NAS", IPAddresses: []string{"100.64.0.8"}}}
	if err := egressErr(Config{}, nodes, "nas"); err == nil {
		t.Error("one of two devices was picked")
	}
	if err := egressErr(Config{}, nodes, "100.64.0.8"); err != nil {
		t.Errorf("an address is not ambiguous: %v", err)
	}
}

// A target that moved is followed even when no proxy is to be rolled, and the
// rest of the template is left as it is.
func TestAnEgressProxyFollowsItsTarget(t *testing.T) {
	svc := egressParent()
	w := newWorld(t, svc)
	w.cfg.Roll, _ = NewProxyRoll("none")
	w.mustReconcile(svc)
	image := w.deployment(proxyOf(svc)).Spec.Template.Spec.Containers[0].Image
	w.cfg.ProxyImage = "docker.io/tailscale/tailscale:v9.9.9@sha256:" + strings.Repeat("a", 64)
	w.hs.devices[0].IPAddresses = []string{"100.64.9.77"}
	w.mustReconcile(svc)
	dep := w.deployment(proxyOf(svc))
	if a := dep.Spec.Template.Spec.Containers[1].Args; !strings.HasSuffix(a[len(a)-1], ":100.64.9.77:11434") {
		t.Errorf("still dials %q", a[len(a)-1])
	}
	if dep.Spec.Template.Spec.Containers[0].Image != image {
		t.Error("the proxy was rolled onto another image under PROXY_ROLL=none")
	}
	w.cfg.DryRun = true
	w.hs.devices[0].IPAddresses = []string{"100.64.9.78"}
	_, _ = w.reconcile(svc)
	if a := w.deployment(proxyOf(svc)).Spec.Template.Spec.Containers[1].Args; !strings.HasSuffix(a[len(a)-1], ":100.64.9.77:11434") {
		t.Error("a dry run repointed a running proxy")
	}
}

// A proxy an older build made dials a name. Giving it an address is the
// upgrade and takes its turn; done here, every such proxy would restart in the
// first minute.
func TestAnOlderEgressProxyWaitsItsTurn(t *testing.T) {
	svc := egressParent()
	w := newWorld(t, svc)
	w.cfg.Roll, _ = NewProxyRoll("none")
	w.mustReconcile(svc)
	dep := w.deployment(proxyOf(svc))
	dep.Spec.Template.Spec.Containers[1].Args[1] = forwardTo("omni.example.com", 11434)
	if err := w.admin.Update(w.ctx, dep); err != nil {
		t.Fatal(err)
	}
	w.mustReconcile(svc)
	if got := w.deployment(proxyOf(svc)).Spec.Template.Spec.Containers[1].Args[1]; got != forwardTo("omni.example.com", 11434) {
		t.Errorf("rewritten to %q under PROXY_ROLL=none", got)
	}
	for target, want := range map[string]bool{forwardTo("100.64.0.7", 80): true, forwardTo("nas", 80): false, "": false, "SOCKS5-CONNECT:100.64.0.7": false} {
		if dialsAddress(target) != want {
			t.Errorf("dialsAddress(%q) = %v", target, !want)
		}
	}
}
