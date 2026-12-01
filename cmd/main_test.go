package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/yaml"

	"github.com/eltorr/headscale-service-operator/internal/controller"
	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// Readiness reports a rejected API key; liveness must not look at headscale
// at all. A liveness check that did would have the kubelet restart the
// operator for as long as headscale was down or the key was bad, and a
// restart fixes neither.
func TestLivenessDoesNotDependOnHeadscale(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	hs := headscale.New(srv.URL, "test-key")
	live, ready := probes(hs)
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	if err := ready(req); err == nil {
		t.Errorf("ready although headscale rejects the key")
	}
	before := calls.Load()
	if err := live(req); err != nil {
		t.Errorf("not live while headscale rejects the key: %v", err)
	}
	srv.Close()
	if err := live(req); err != nil {
		t.Errorf("not live while headscale is down: %v", err)
	}
	if got := calls.Load(); got != before {
		t.Errorf("the liveness check made %d calls to headscale, want none", got-before)
	}
}

// The shipped manifest must give the operator its key in the way that can be
// rotated: a file under a mounted Secret. A subPath mount would look the
// same and never be refreshed.
//
// It must also, for now, give it as HEADSCALE_APIKEY, from the same Secret
// and key. The build before this one reads only that variable, so a
// rollback that restores its image under this manifest's environment would
// crash-loop with no key. The file is preferred whenever both are set.
func TestManifestMountsTheAPIKeyAsAFile(t *testing.T) {
	f, err := os.Open("../config/deploy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var dep appsv1.Deployment
	dec := yaml.NewYAMLOrJSONDecoder(f, 4096)
	for dep.Kind != "Deployment" {
		dep = appsv1.Deployment{}
		if err := dec.Decode(&dep); errors.Is(err, io.EOF) {
			t.Fatal("no Deployment in the manifest")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	pod := dep.Spec.Template.Spec
	c := pod.Containers[0]

	keyFile := ""
	var envRef *corev1.SecretKeySelector
	for _, e := range c.Env {
		switch e.Name {
		case "HEADSCALE_APIKEY":
			if e.Value != "" {
				t.Errorf("the manifest writes the API key itself into HEADSCALE_APIKEY")
			}
			if e.ValueFrom != nil {
				envRef = e.ValueFrom.SecretKeyRef
			}
		case "HEADSCALE_APIKEY_FILE":
			keyFile = e.Value
		}
	}
	if keyFile == "" {
		t.Fatal("the manifest does not set HEADSCALE_APIKEY_FILE")
	}
	if envRef == nil {
		t.Fatal("the manifest does not set HEADSCALE_APIKEY from a Secret; a rollback to the build that reads only that variable would start with no key")
	}
	for _, m := range c.VolumeMounts {
		if m.MountPath != path.Dir(keyFile) {
			continue
		}
		if m.SubPath != "" {
			t.Errorf("the API key is mounted with subPath, which is never refreshed")
		}
		for _, v := range pod.Volumes {
			if v.Name != m.Name || v.Secret == nil {
				continue
			}
			if v.Secret.SecretName != envRef.Name {
				t.Errorf("HEADSCALE_APIKEY comes from Secret %s and the file from %s; they must be the same key", envRef.Name, v.Secret.SecretName)
			}
			for _, item := range v.Secret.Items {
				if item.Path == path.Base(keyFile) {
					if item.Key != envRef.Key {
						t.Errorf("HEADSCALE_APIKEY is the Secret's %q and the file its %q; they must be the same key", envRef.Key, item.Key)
					}
					return
				}
			}
			if len(v.Secret.Items) == 0 && envRef.Key == path.Base(keyFile) {
				return
			}
		}
	}
	t.Errorf("HEADSCALE_APIKEY_FILE=%s is not a file of the mounted Secret HEADSCALE_APIKEY is read from", keyFile)
}

// With both set, which they are while a rollback must stay possible, the
// startup line says the file is the one in use.
func TestStartupSaysWhichKeySourceIsUsed(t *testing.T) {
	msg := keySourceMessage(true, "/etc/headscale-operator/apikey")
	if !strings.Contains(msg, "both set") || !strings.Contains(msg, "using the file") {
		t.Errorf("with both set the startup line says %q", msg)
	}
	if msg := keySourceMessage(false, "/etc/headscale-operator/apikey"); !strings.Contains(msg, "from a file") {
		t.Errorf("with the file alone the startup line says %q", msg)
	}
	if msg := keySourceMessage(false, ""); !strings.Contains(msg, "HEADSCALE_APIKEY") {
		t.Errorf("with the variable alone the startup line says %q", msg)
	}
}

// TARGET_SERVICE is split on its slash to build the address every ingress
// proxy forwards to. Without one the namespace came out as the whole value
// and the name empty, and each proxy was given "<nothing>.<value>.svc" to
// forward to: pods healthy, every connection hanging.
func TestTargetServiceMustBeNamespaceSlashName(t *testing.T) {
	for _, ok := range []string{"kube-system/cilium-ingress", "gateway/cilium-gateway-lab", "a/b"} {
		if err := checkTargetService(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "cilium-ingress", "/cilium-ingress", "kube-system/", "/", "a/b/c",
		"kube-system/cilium-ingress:443", "kube-system/cilium-ingress.kube-system.svc",
		" kube-system/cilium-ingress", "Kube-System/cilium-ingress",
	} {
		err := checkTargetService(bad)
		if err == nil {
			t.Errorf("%q accepted", bad)
			continue
		}
		if !strings.Contains(err.Error(), "TARGET_SERVICE") || !strings.Contains(err.Error(), "namespace/name") {
			t.Errorf("%q: the message does not say what is wanted: %v", bad, err)
		}
	}
}

// What the shipped manifest sets must be what the operator accepts, and its
// safety defaults must be the safe ones.
func TestManifestSettings(t *testing.T) {
	raw, err := os.ReadFile("../config/deploy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var dep appsv1.Deployment
	dec := yaml.NewYAMLOrJSONDecoder(strings.NewReader(string(raw)), 4096)
	for dep.Kind != "Deployment" {
		dep = appsv1.Deployment{}
		if err := dec.Decode(&dep); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{}
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if err := checkTargetService(env["TARGET_SERVICE"]); err != nil {
		t.Errorf("the manifest's TARGET_SERVICE would stop the operator at startup: %v", err)
	}
	if env["REAP_DRY_RUN"] != "true" {
		t.Errorf("REAP_DRY_RUN = %q in the manifest; deleting must be opt-in", env["REAP_DRY_RUN"])
	}
	if env["DRY_RUN"] != "true" {
		t.Errorf("DRY_RUN = %q in the manifest; the first rollout must change nothing", env["DRY_RUN"])
	}
	if env["MAX_TEARDOWNS"] != "1" {
		t.Errorf("MAX_TEARDOWNS = %q in the manifest, want 1", env["MAX_TEARDOWNS"])
	}
	if env["PROXY_ROLL"] != "none" {
		t.Errorf("PROXY_ROLL = %q in the manifest; the first rollout must restart no proxy", env["PROXY_ROLL"])
	}
	if v, set := env["REAP_UNRECORDED"]; set {
		t.Errorf("REAP_UNRECORDED = %q is set in the manifest; it must be left for the operator's owner to turn on", v)
	}
	if env["DEFAULT_EXPOSE"] != "false" {
		t.Errorf("DEFAULT_EXPOSE = %q in the manifest; exposure must be opt-in", env["DEFAULT_EXPOSE"])
	}
	if env["PUBLISH_SERVICES"] != "false" {
		t.Errorf("PUBLISH_SERVICES = %q in the manifest; a Service already carrying the expose annotation must not become a device on the first rollout", env["PUBLISH_SERVICES"])
	}
	// Settings a person has to know exist are in the file, commented out,
	// with what they mean.
	for _, name := range []string{"GATEWAY_NAME", "ALLOWED_TAGS", "REAP_UNRECORDED"} {
		if !strings.Contains(string(raw), "# - name: "+name+"\n") {
			t.Errorf("the manifest has no commented example for %s", name)
		}
	}
	// One call that could remove every Service in any namespace.
	var role struct {
		Kind  string `json:"kind"`
		Rules []struct {
			Resources []string `json:"resources"`
			Verbs     []string `json:"verbs"`
		} `json:"rules"`
	}
	dec = yaml.NewYAMLOrJSONDecoder(strings.NewReader(string(raw)), 4096)
	for role.Kind != "ClusterRole" {
		role.Kind, role.Rules = "", nil
		if err := dec.Decode(&role); err != nil {
			t.Fatal(err)
		}
	}
	for _, rule := range role.Rules {
		for _, res := range rule.Resources {
			for _, verb := range rule.Verbs {
				if res == "services" && verb == "deletecollection" {
					t.Errorf("the ClusterRole grants deletecollection on services, which no code path uses")
				}
				// Needed only to set blockOwnerDeletion on an owner reference
				// to that kind, which the operator never does
				// (TestOperatorSetsNoOwnerReferenceThatNeedsAFinalizersGrant).
				if strings.HasSuffix(res, "/finalizers") {
					t.Errorf("the ClusterRole grants %s on %s, which no code path uses", verb, res)
				}
			}
		}
	}
}

// A setting that guards deletion must not be decided by a typo. Read as
// `== "true"`, DRY_RUN=True was off and REAP_DRY_RUN=1 was off.
func TestSafetySettingsAreStrict(t *testing.T) {
	for _, name := range []string{"DRY_RUN", "REAP_DRY_RUN", "REAP_UNRECORDED", "MAX_TEARDOWNS", "PROXY_ROLL", "PUBLISH_SERVICES", "PUBLISH_VMS"} {
		t.Setenv(name, "")
	}
	s, err := safetySettings()
	if err != nil {
		t.Fatalf("defaults refused: %v", err)
	}
	if s.publishServices {
		t.Errorf("PUBLISH_SERVICES is on by default; publishing Services must be asked for")
	}
	if s.publishVMs {
		t.Errorf("PUBLISH_VMS is on by default; publishing VMs must be asked for")
	}
	if s.dryRun || !s.reapDryRun || s.reapUnrecorded || s.maxTeardowns != 1 || s.proxyRoll.Mode() != "one" {
		t.Errorf("defaults = %+v; want DRY_RUN off, REAP_DRY_RUN on, REAP_UNRECORDED off, MAX_TEARDOWNS 1, PROXY_ROLL one", s)
	}

	t.Setenv("DRY_RUN", "true")
	t.Setenv("REAP_DRY_RUN", "false")
	t.Setenv("MAX_TEARDOWNS", "0")
	if s, err = safetySettings(); err != nil || !s.dryRun || s.reapDryRun || s.maxTeardowns != 0 {
		t.Errorf("explicit values read as %+v, %v", s, err)
	}

	for name, bad := range map[string][]string{
		"DRY_RUN":          {"True", "1", "yes", "on", " true"},
		"REAP_DRY_RUN":     {"False", "0", "no"},
		"REAP_UNRECORDED":  {"TRUE"},
		"PUBLISH_SERVICES": {"True", "1", "yes"},
		// "true" is refused too: PUBLISH_SERVICES is off here.
		"PUBLISH_VMS":   {"True", "1", "true"},
		"MAX_TEARDOWNS": {"-1", "two", "2.5"},
		"PROXY_ROLL":    {"None", "1", "each"},
	} {
		for _, v := range bad {
			t.Setenv(name, v)
			if _, err := safetySettings(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%q: accepted, or refused without naming the setting: %v", name, v, err)
			}
		}
		t.Setenv(name, "")
	}
}

// A VM is published through a Service, so the one setting needs the other.
func TestPublishingVMsNeedsPublishingServices(t *testing.T) {
	t.Setenv("PUBLISH_VMS", "true")
	if _, err := safetySettings(); err == nil || !strings.Contains(err.Error(), "PUBLISH_SERVICES") {
		t.Errorf("accepted without PUBLISH_SERVICES: %v", err)
	}
	t.Setenv("PUBLISH_SERVICES", "true")
	if s, err := safetySettings(); err != nil || !s.publishVMs || !s.publishServices {
		t.Errorf("%+v, %v", s, err)
	}
}

// The startup line must name every setting that decides what is managed and
// what may be removed, and nothing secret.
func TestEffectiveSettingsNameWhatDecidesWhatIsManaged(t *testing.T) {
	cfg := controller.Config{
		GatewayName: "gateway/lab", IngressClass: "cilium", Namespace: "headscale-system",
		Tags: []string{"tag:svc"}, AllowedTags: []string{"tag:web"}, DryRun: true,
		User: "owner@example.com", LoginServer: "https://headscale.example.com",
	}
	roll, err := controller.NewProxyRoll("none")
	if err != nil {
		t.Fatal(err)
	}
	kv := effectiveSettings(cfg, safety{dryRun: true, reapDryRun: true, maxTeardowns: 2, proxyRoll: roll})
	got := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		got[kv[i].(string)] = kv[i+1]
	}
	for _, name := range []string{
		"GATEWAY_NAME", "INGRESS_CLASS", "DEFAULT_EXPOSE", "NODE_TAGS", "ALLOWED_TAGS",
		"WATCH_HTTPROUTES", "DRY_RUN", "REAP_DRY_RUN", "REAP_UNRECORDED", "MAX_TEARDOWNS", "PROXY_ROLL",
		"ALLOWED_NAMESPACES", "NAMESPACE_TAGS", "PUBLISH_SERVICES", "PUBLISH_VMS", "VM_TAGS", "PROXY_IMAGE", "FORWARDER_IMAGE",
	} {
		if _, ok := got[name]; !ok {
			t.Errorf("the startup settings line does not say %s", name)
		}
	}
	if got["GATEWAY_NAME"] != "gateway/lab" || got["DRY_RUN"] != true || got["WATCH_HTTPROUTES"] != true || got["MAX_TEARDOWNS"] != 2 || got["PROXY_ROLL"] != "none" {
		t.Errorf("settings reported as %v", got)
	}
	for name := range got {
		if strings.Contains(strings.ToUpper(name), "KEY") {
			t.Errorf("the startup settings line carries %s", name)
		}
	}
}
