package controller

import (
	"fmt"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// docs/DESIGN.md says userspace tailscale was chosen so that proxies can run
// under the Kubernetes "restricted" Pod Security profile. The pods set no
// security context at all, so they ran as root with the runtime's default
// capabilities, and a namespace that enforced the profile would have
// refused them. These tests hold the built pod specs to the profile, field
// by field, as the Pod Security Standards define it.

func proxyDeployments() map[string]*appsv1.Deployment {
	cfg := egressCfg()
	cfg.TargetService, cfg.TargetPort = "kube-system/cilium-ingress", 443
	ing := exposedIngress("nas", nil, "nas.example.com")
	svc := egressService(map[string]string{AnnEgressTarget: "omni.example.com:11434"})
	spec := egressProxySpec(svc)
	published := cobalt(nil)
	forwards, _, _ := publishedPorts(published)
	return map[string]*appsv1.Deployment{
		"ingress proxy":                 buildIngressDeployment(cfg, ingressProxySpec(ing, "nas"), "nas-mesh-authkey"),
		"published Service proxy":       buildIngressDeployment(cfg, publishedProxySpec(published, "cobalt", forwards), "cobalt-mesh-authkey"),
		"egress proxy":                  buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "omni.example.com", 11434),
		"egress proxy, privileged port": buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "omni.example.com", 443),
	}
}

func TestProxyPodsMeetTheRestrictedProfile(t *testing.T) {
	for name, dep := range proxyDeployments() {
		t.Run(name, func(t *testing.T) {
			pod := dep.Spec.Template.Spec

			// Host namespaces and host paths (baseline).
			if pod.HostNetwork || pod.HostPID || pod.HostIPC {
				t.Errorf("pod uses a host namespace")
			}
			for _, v := range pod.Volumes {
				// The volume types restricted permits.
				s := v.VolumeSource
				if s.ConfigMap == nil && s.Secret == nil && s.EmptyDir == nil && s.Projected == nil &&
					s.DownwardAPI == nil && s.PersistentVolumeClaim == nil && s.Ephemeral == nil && s.CSI == nil {
					t.Errorf("volume %s is of a type the restricted profile does not allow", v.Name)
				}
			}

			psc := pod.SecurityContext
			if psc == nil {
				t.Fatalf("pod has no security context")
			}
			if psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot {
				t.Errorf("pod runAsNonRoot is not true")
			}
			// Explicit, because neither image declares a non-root user: with
			// runAsNonRoot alone the kubelet would refuse to start them.
			if psc.RunAsUser == nil || *psc.RunAsUser == 0 {
				t.Errorf("pod runAsUser = %v, want an explicit non-root UID", psc.RunAsUser)
			}
			if psc.SeccompProfile == nil || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
				t.Errorf("pod seccompProfile = %+v, want RuntimeDefault", psc.SeccompProfile)
			}
			if len(psc.Sysctls) != 0 {
				t.Errorf("pod sets sysctls %v", psc.Sysctls)
			}

			containers := append(append([]corev1.Container{}, pod.InitContainers...), pod.Containers...)
			for _, c := range containers {
				sc := c.SecurityContext
				if sc == nil {
					t.Errorf("container %s has no security context", c.Name)
					continue
				}
				if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
					t.Errorf("container %s: allowPrivilegeEscalation is not false", c.Name)
				}
				if sc.Privileged != nil && *sc.Privileged {
					t.Errorf("container %s is privileged", c.Name)
				}
				if sc.Capabilities == nil || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
					t.Errorf("container %s: capabilities = %+v, want drop ALL", c.Name, sc.Capabilities)
				} else if len(sc.Capabilities.Add) != 0 {
					// Userspace networking is the whole reason none is needed.
					t.Errorf("container %s adds capabilities %v", c.Name, sc.Capabilities.Add)
				}
				// A container may not undo what the pod sets.
				if sc.RunAsNonRoot != nil && !*sc.RunAsNonRoot {
					t.Errorf("container %s sets runAsNonRoot false", c.Name)
				}
				if sc.RunAsUser != nil && *sc.RunAsUser == 0 {
					t.Errorf("container %s runs as root", c.Name)
				}
				if sc.SeccompProfile != nil && sc.SeccompProfile.Type == corev1.SeccompProfileTypeUnconfined {
					t.Errorf("container %s is seccomp-unconfined", c.Name)
				}
				if sc.ProcMount != nil && *sc.ProcMount != corev1.DefaultProcMount {
					t.Errorf("container %s: procMount = %v", c.Name, *sc.ProcMount)
				}
				for _, p := range c.Ports {
					if p.HostPort != 0 {
						t.Errorf("container %s uses host port %d", c.Name, p.HostPort)
					}
				}

				// Not part of the profile, but what lets the scheduler place
				// the pod honestly. No CPU limit: a throttled proxy is a slow
				// service, and the request already reserves its share.
				req := c.Resources.Requests
				if req.Cpu().IsZero() || req.Memory().IsZero() {
					t.Errorf("container %s: requests = %v, want cpu and memory", c.Name, req)
				}
				if _, ok := c.Resources.Limits[corev1.ResourceCPU]; ok {
					t.Errorf("container %s has a CPU limit", c.Name)
				}
			}
		})
	}
}

// The profile is only met because tailscale runs in userspace; kernel mode
// would need NET_ADMIN. And node state must still be the per-proxy Secret:
// it is what makes the restart this change causes come back as the same
// tailnet node rather than a new one.
func TestHardenedProxiesStillRunUserspaceWithSecretState(t *testing.T) {
	for name, dep := range proxyDeployments() {
		env := map[string]string{}
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
		if env["TS_USERSPACE"] != "true" {
			t.Errorf("%s: TS_USERSPACE = %q", name, env["TS_USERSPACE"])
		}
		if env["TS_KUBE_SECRET"] != dep.Name+"-state" {
			t.Errorf("%s: TS_KUBE_SECRET = %q, want the per-proxy state Secret", name, env["TS_KUBE_SECRET"])
		}
		for _, v := range dep.Spec.Template.Spec.Volumes {
			if v.PersistentVolumeClaim != nil {
				t.Errorf("%s: node state is on a volume again", name)
			}
		}
	}
}

// socat writes nothing: it holds two sockets. Its root filesystem can be
// read-only without any writable mount.
func TestForwarderHasAReadOnlyRootFilesystem(t *testing.T) {
	fw := proxyDeployments()["egress proxy"].Spec.Template.Spec.Containers[1]
	if fw.Name != "forward" {
		t.Fatalf("second container is %q", fw.Name)
	}
	if sc := fw.SecurityContext; sc == nil || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Errorf("forwarder readOnlyRootFilesystem is not true")
	}
	if len(fw.VolumeMounts) != 0 {
		t.Errorf("forwarder mounts %v; it should need nothing writable", fw.VolumeMounts)
	}
}

// Without root and without NET_BIND_SERVICE a process cannot be relied on
// to bind a port below 1024, and egress targets on 443 or 80 are ordinary.
// The forwarder listens on a high port instead and the proxy Service maps
// the real one onto it, so workloads still dial the target's own port.
func TestEgressToAPrivilegedPortListensOnAnUnprivilegedOne(t *testing.T) {
	cfg := egressCfg()
	spec := egressProxySpec(egressService(map[string]string{AnnEgressTarget: "omni.example.com:443"}))
	fw := buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "omni.example.com", 443).Spec.Template.Spec.Containers[1]
	svc := buildEgressProxyService(cfg, spec, 443)

	listen := fw.Ports[0].ContainerPort
	if listen < 1024 {
		t.Fatalf("forwarder listens on %d, which a non-root process may not bind", listen)
	}
	if fw.Args[0] != fmt.Sprintf("TCP-LISTEN:%d,fork,reuseaddr", listen) {
		t.Errorf("forwarder args[0] = %q, want it to listen on its container port %d", fw.Args[0], listen)
	}
	if fw.Args[1] != "SOCKS5-CONNECT:localhost:1055:omni.example.com:443" {
		t.Errorf("forwarder args[1] = %q; the mesh target's port must not change", fw.Args[1])
	}
	p := svc.Spec.Ports[0]
	if p.Port != 443 || p.TargetPort.IntVal != listen {
		t.Errorf("proxy Service maps %d to %s, want 443 to %d", p.Port, p.TargetPort.String(), listen)
	}

	// A port that needs no help is left exactly as it was.
	fw = buildEgressDeployment(cfg, spec, spec.authKeySecretName(), "omni.example.com", 11434).Spec.Template.Spec.Containers[1]
	if fw.Ports[0].ContainerPort != 11434 || buildEgressProxyService(cfg, spec, 11434).Spec.Ports[0].TargetPort.IntVal != 11434 {
		t.Errorf("an unprivileged target port was remapped")
	}
}

// proxyService is the egress proxy's Service in the proxy namespace, nil
// when there is none.
func (w *world) proxyService(name string) *corev1.Service {
	w.t.Helper()
	return w.meshService(w.cfg.Namespace, name)
}

// liveEgressOn443 is an egress proxy to a privileged port as the build
// before this one left it: its forwarder listens on 443 itself, with no
// security context, and its Service sends 443 to 443.
func liveEgressOn443(t *testing.T) (*world, *corev1.Service, string) {
	t.Helper()
	parent := egressIn("apps", "ollama")
	parent.Annotations[AnnEgressTarget] = "omni.example.com:443"
	parent.Spec.Ports = []corev1.ServicePort{{Port: 443}}
	w := newWorld(t, parent)
	w.mustReconcile(parent)
	proxy := egressProxyName("apps", "ollama")
	w.joined("1", proxy)

	ps := w.proxyService(proxy)
	ps.Spec.Ports[0].TargetPort = intstr.FromInt32(443)
	if err := w.admin.Update(w.ctx, ps); err != nil {
		t.Fatal(err)
	}
	dep := w.deployment(proxy)
	dep.Spec.Template.Spec.SecurityContext = nil
	for i := range dep.Spec.Template.Spec.Containers {
		dep.Spec.Template.Spec.Containers[i].SecurityContext = nil
	}
	fw := &dep.Spec.Template.Spec.Containers[1]
	fw.Args[0] = "TCP-LISTEN:443,fork,reuseaddr"
	fw.Ports[0].ContainerPort = 443
	if err := w.admin.Update(w.ctx, dep); err != nil {
		t.Fatal(err)
	}
	return w, parent, proxy
}

func (w *world) egressPorts(proxy string) (listen string, servicePort, targetPort int) {
	w.t.Helper()
	listen = w.deployment(proxy).Spec.Template.Spec.Containers[1].Args[0]
	p := w.proxyService(proxy).Spec.Ports[0]
	return listen, int(p.Port), p.TargetPort.IntValue()
}

// The proxy Service must send connections to the port the running pod
// listens on. A proxy held on its old template by PROXY_ROLL still listens
// on 443, and pointing its Service at 10443 would break every connection
// through it while the pod looks perfectly healthy.
func TestEgressServiceFollowsTheTemplateThatIsRunning(t *testing.T) {
	for _, dry := range []bool{true, false} {
		t.Run(fmt.Sprintf("DRY_RUN=%v, PROXY_ROLL=none", dry), func(t *testing.T) {
			w, parent, proxy := liveEgressOn443(t)
			w.cfg.DryRun = dry
			roll, _ := NewProxyRoll(RollNone)
			w.cfg.Roll = roll

			for i := 0; i < 3; i++ {
				w.mustReconcile(parent)
			}
			listen, port, target := w.egressPorts(proxy)
			if listen != "TCP-LISTEN:443,fork,reuseaddr" {
				t.Fatalf("the held template was rewritten: %q", listen)
			}
			if port != 443 || target != 443 {
				t.Errorf("proxy Service sends %d to %d while the pod listens on 443", port, target)
			}
			w.noDenials()
		})
	}

	t.Run("PROXY_ROLL=one switches the Service in the reconcile that rolls", func(t *testing.T) {
		w, parent, proxy := liveEgressOn443(t)
		now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
		w.cfg.Clock = func() time.Time { return now }
		roll, _ := NewProxyRoll(RollOne)
		w.cfg.Roll = roll

		w.mustReconcile(parent)
		if listen, _, target := w.egressPorts(proxy); listen != "TCP-LISTEN:443,fork,reuseaddr" || target != 443 {
			t.Fatalf("while waiting its turn: pod %q, Service targets %d; want both still on 443", listen, target)
		}
		now = now.Add(rollSettle)
		w.mustReconcile(parent)
		listen, port, target := w.egressPorts(proxy)
		if listen != "TCP-LISTEN:10443,fork,reuseaddr" || port != 443 || target != 10443 {
			t.Errorf("after the roll: pod %q, Service sends %d to %d; want the pod on 10443 and the Service sending 443 there", listen, port, target)
		}
		w.noDenials()
	})
}

// The proxy Service has the proxy's own name in the proxy namespace. One of
// that name that is not labelled as this Service's proxy is not the
// operator's to overwrite.
func TestEgressProxyServiceOfAnotherOwnerIsNotOverwritten(t *testing.T) {
	parent := egressIn("apps", "ollama")
	proxy := egressProxyName("apps", "ollama")
	for name, labels := range map[string]map[string]string{
		"no labels":                    {"app": "someone-elses"},
		"parent labels, no managed-by": parentLabels("Service", "apps", "ollama"),
		"managed, for another Service": childLabels(parentRef{kind: "Service", namespace: "apps", name: "other"}, proxy),
	} {
		t.Run(name, func(t *testing.T) {
			theirs := foreignMesh("headscale-system", proxy)
			theirs.Labels = labels
			w := newWorld(t, parent, theirs)
			if _, err := w.reconcile(parent); err == nil {
				t.Errorf("the reconcile went ahead over a Service that is not this proxy's")
			}
			wantUntouched(t, w.proxyService(proxy), theirs)
			if len(w.hs.keys) != 0 || w.deployment(proxy) != nil {
				t.Errorf("%d keys minted and a Deployment made for a proxy whose Service name is taken", len(w.hs.keys))
			}
			w.noDenials()
		})
	}
}

// The write path checks on its own, so a Service of the proxy's name that
// appears after the check before minting is still not overwritten.
func TestUpsertProxyServiceNeverOverwritesAnotherService(t *testing.T) {
	parent := egressIn("apps", "ollama")
	spec := egressProxySpec(parent)
	theirs := foreignMesh("headscale-system", spec.name)
	w := newWorld(t, parent, theirs)
	r := &EgressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}

	if err := r.upsertService(w.ctx, parent, spec, buildEgressProxyService(w.cfg, spec, 11434), false); err == nil {
		t.Fatal("the write went ahead over another Service")
	}
	wantUntouched(t, w.proxyService(spec.name), theirs)
	w.noDenials()
}
