// What a proxy pod is allowed to be.
//
// Userspace tailscale was chosen so that proxies need no capability and can
// run under the Kubernetes "restricted" Pod Security profile. Choosing it
// was not enough: with no security context the pods still ran as root with
// the container runtime's default capabilities, and a namespace enforcing
// the profile would have refused them.
package controller

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// proxyUID is the user and group both proxy containers run as. Neither image
// declares a non-root user, so runAsNonRoot alone would have the kubelet
// refuse to start them; the UID has to be given. 1000 is the one Tailscale's
// own userspace examples (docs/k8s in their repository) run containerboot
// as. socat has no opinion: it needs no file and no account.
const proxyUID int64 = 1000

// unprivilegedPortStart is the first port a process without root or
// NET_BIND_SERVICE can be counted on to bind. Newer container runtimes
// lower the limit to zero, but not all of them do, and a forwarder that
// cannot bind is an egress path that is silently dead.
const unprivilegedPortStart = 1024

// proxyPodSecurityContext is the pod-level half of the restricted profile.
func proxyPodSecurityContext() *corev1.PodSecurityContext {
	nonRoot := true
	uid := proxyUID
	return &corev1.PodSecurityContext{
		RunAsNonRoot:   &nonRoot,
		RunAsUser:      &uid,
		RunAsGroup:     &uid,
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

// proxyContainerSecurityContext is the container-level half: no way to gain
// privileges and no capabilities at all, which userspace networking makes
// possible.
//
// readOnlyRoot is not part of the profile and is set per container, only
// where it is known to be safe. It is on for the forwarder, which writes
// nothing. It is off for tailscale: containerboot puts tailscaled's socket
// in /tmp and tailscaled looks for somewhere to keep its log configuration,
// and which paths that touches cannot be established from this repository
// or checked without running the image. A wrong guess would stop every
// proxy at once, for a setting the profile does not ask for. Running as a
// non-root UID already leaves it able to write only where the image is
// world-writable.
func proxyContainerSecurityContext(readOnlyRoot bool) *corev1.SecurityContext {
	no := false
	sc := &corev1.SecurityContext{
		AllowPrivilegeEscalation: &no,
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
	if readOnlyRoot {
		sc.ReadOnlyRootFilesystem = &readOnlyRoot
	}
	return sc
}

// proxyResources are requests only. They let the scheduler account for the
// pod and take it out of the BestEffort class, which is evicted first.
// There is no CPU limit because throttling a proxy slows the service behind
// it, and no memory limit because nothing here establishes a ceiling that
// would not kill a busy proxy.
func proxyResources(cpu, memory string) corev1.ResourceRequirements {
	return corev1.ResourceRequirements{Requests: corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse(cpu),
		corev1.ResourceMemory: resource.MustParse(memory),
	}}
}

// tailscaleResources and forwarderResources are deliberately small: an idle
// userspace tailscaled holds a few tens of megabytes, and socat next to
// nothing.
func tailscaleResources() corev1.ResourceRequirements { return proxyResources("10m", "64Mi") }
func forwarderResources() corev1.ResourceRequirements { return proxyResources("5m", "16Mi") }

// egressListenPort is the port the forwarder listens on inside the pod for
// a mesh target on targetPort. It is the same port unless that is one a
// non-root process cannot bind, in which case it is moved up out of the
// privileged range. The proxy Service maps the target's own port onto it,
// so what workloads dial does not change.
func egressListenPort(targetPort int32) int32 {
	if targetPort >= unprivilegedPortStart {
		return targetPort
	}
	return targetPort + 10000
}
