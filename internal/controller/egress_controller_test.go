package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func egressService(ann map[string]string) *corev1.Service {
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Name:        "ollama",
		Namespace:   "apps",
		Annotations: ann,
		UID:         "svc-uid",
	}}
}

func egressCfg() Config {
	return Config{
		Namespace:      "headscale-system",
		LoginServer:    "https://headscale.example.com",
		Tags:           []string{"tag:svc"},
		ProxyImage:     "docker.io/tailscale/tailscale:v1.90.9",
		ForwarderImage: "docker.io/alpine/socat:1.8.1.3",
	}
}

func TestParseEgressTarget(t *testing.T) {
	cases := []struct {
		in      string
		host    string
		port    int32
		wantErr bool
	}{
		{"omni.example.com:11434", "omni.example.com", 11434, false},
		{"omni:8080", "omni", 8080, false},
		{"no-port", "", 0, true},
		{"host:notaport", "", 0, true},
		{"host:0", "", 0, true},
		{":11434", "", 0, true},
	}
	for _, tc := range cases {
		host, port, err := parseEgressTarget(tc.in)
		if tc.wantErr != (err != nil) {
			t.Errorf("%q: err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (host != tc.host || port != tc.port) {
			t.Errorf("%q: got %s:%d, want %s:%d", tc.in, host, port, tc.host, tc.port)
		}
	}
}

// The egress pod's whole design rests on two facts: userspace tailscaled
// serves SOCKS5 (TS_SOCKS5_SERVER) whose CONNECT resolves MagicDNS names
// inside the tailnet, and socat's SOCKS5-CONNECT passes a non-IP target as a
// domain for the server to resolve. This test pins the generated spec to that
// shape so a refactor cannot silently degrade it to something that needs
// kernel networking (TS_DEST_IP) or cluster DNS.
func TestEgressDeploymentSpec(t *testing.T) {
	cfg := egressCfg()
	svc := egressService(map[string]string{AnnEgressTarget: "omni.example.com:11434"})
	spec := egressProxySpec(svc)
	dep := buildEgressDeployment(cfg, spec, "egress-apps-ollama-authkey", "omni.example.com", 11434)

	if dep.Namespace != "headscale-system" || dep.Name != "egress-apps-ollama" {
		t.Fatalf("deployment %s/%s, want headscale-system/egress-apps-ollama", dep.Namespace, dep.Name)
	}
	if len(dep.OwnerReferences) != 0 {
		t.Errorf("cross-namespace parent must not be an ownerRef")
	}
	l := dep.Labels
	if l[LabelParentKind] != "Service" || l[LabelParentName] != "ollama" || l[LabelParentNamespace] != "apps" {
		t.Errorf("parent labels = %v", l)
	}

	cs := dep.Spec.Template.Spec.Containers
	if len(cs) != 2 {
		t.Fatalf("containers = %d, want ts + forward", len(cs))
	}

	env := map[string]string{}
	for _, e := range cs[0].Env {
		env[e.Name] = e.Value
	}
	if env["TS_USERSPACE"] != "true" {
		t.Errorf("egress proxy must run userspace")
	}
	if env["TS_SOCKS5_SERVER"] != "localhost:1055" {
		t.Errorf("TS_SOCKS5_SERVER = %q", env["TS_SOCKS5_SERVER"])
	}
	if env["TS_HOSTNAME"] != "egress-apps-ollama" {
		t.Errorf("TS_HOSTNAME = %q, want egress-prefixed name distinct from ingress hosts", env["TS_HOSTNAME"])
	}
	if env["TS_KUBE_SECRET"] != "egress-apps-ollama-state" {
		t.Errorf("TS_KUBE_SECRET = %q", env["TS_KUBE_SECRET"])
	}

	fw := cs[1]
	if fw.Image != cfg.ForwarderImage {
		t.Errorf("forwarder image = %q", fw.Image)
	}
	if len(fw.Args) != 2 ||
		fw.Args[0] != "TCP-LISTEN:11434,fork,reuseaddr" ||
		fw.Args[1] != "SOCKS5-CONNECT:localhost:1055:omni.example.com:11434" {
		t.Errorf("forwarder args = %v", fw.Args)
	}
	if len(fw.Ports) != 1 || fw.Ports[0].ContainerPort != 11434 {
		t.Errorf("forwarder ports = %v", fw.Ports)
	}
}

// Workloads dial <name>-mesh.<ns>.svc:<port>; that Service lives next to the
// annotated one and aliases into the proxy namespace.
func TestEgressServiceGeneration(t *testing.T) {
	cfg := egressCfg()
	svc := egressService(map[string]string{AnnEgressTarget: "omni.example.com:11434"})
	spec := egressProxySpec(svc)

	proxy := buildEgressProxyService(cfg, spec, 11434)
	if proxy.Namespace != "headscale-system" || proxy.Name != "egress-apps-ollama" {
		t.Errorf("proxy service %s/%s", proxy.Namespace, proxy.Name)
	}
	if proxy.Spec.Selector["app"] != "egress-apps-ollama" {
		t.Errorf("proxy service selector = %v", proxy.Spec.Selector)
	}
	if len(proxy.Spec.Ports) != 1 || proxy.Spec.Ports[0].Port != 11434 {
		t.Errorf("proxy service ports = %v", proxy.Spec.Ports)
	}
	if len(proxy.OwnerReferences) != 0 {
		t.Errorf("proxy service must rely on labels, not cross-namespace ownerRefs")
	}

	mesh := buildMeshService(cfg, svc, spec)
	if mesh.Namespace != "apps" || mesh.Name != "ollama-mesh" {
		t.Errorf("mesh service %s/%s, want apps/ollama-mesh", mesh.Namespace, mesh.Name)
	}
	if mesh.Spec.Type != corev1.ServiceTypeExternalName {
		t.Errorf("mesh service type = %q", mesh.Spec.Type)
	}
	if mesh.Spec.ExternalName != "egress-apps-ollama.headscale-system.svc.cluster.local" {
		t.Errorf("mesh service externalName = %q", mesh.Spec.ExternalName)
	}
	// Same-namespace parent: an ownerRef is valid here and covers deletion
	// of the annotated Service itself.
	if len(mesh.OwnerReferences) != 1 || mesh.OwnerReferences[0].Name != "ollama" {
		t.Errorf("mesh service ownerRefs = %v", mesh.OwnerReferences)
	}
}

// Egress hostnames must be distinct from anything hostsOf can produce, or an
// Ingress host named "egress-x" and an egress Service "x" would collide.
func TestEgressHostnamePrefix(t *testing.T) {
	spec := egressProxySpec(egressService(nil))
	if !strings.HasPrefix(spec.hostname, "egress-") {
		t.Errorf("hostname %q lacks the egress- prefix", spec.hostname)
	}
}
