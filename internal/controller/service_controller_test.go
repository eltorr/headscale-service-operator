package controller

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover publishing a Service directly: one tailnet device for
// one Service, forwarding its TCP ports to it and to nothing else. It is the
// path for what does not go through the Gateway -- a database, a second
// port, a service that terminates its own TLS.
//
// Everything runs through the client that enforces config/deploy.yaml, and
// through the same ownership, key, tag and teardown code the other parents
// use, so most of what is asserted here is that a Service gets no special
// treatment.

// The annotation names are spelled out so they are pinned: they are written
// by people into manifests, and a rename would unpublish every Service.
var (
	hostnameAnnotation = Domain() + "/hostname"
	portsAnnotation    = Domain() + "/ports"
	statusAnnotation   = Domain() + "/status"
)

func tcpPort(name string, port int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: port, Protocol: corev1.ProtocolTCP}
}

func udpPort(name string, port int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: port, Protocol: corev1.ProtocolUDP}
}

// publishedService is a Service asking to be put on the tailnet, as a person
// writes it: no finalizer, no status.
func publishedService(name string, ann map[string]string, ports ...corev1.ServicePort) *corev1.Service {
	a := map[string]string{AnnExpose: "true"}
	for k, v := range ann {
		a[k] = v
	}
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", Annotations: a},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": name}, Ports: ports},
	}
}

// cobalt is the example from the docs: two TCP ports, 443 and 9000.
func cobalt(ann map[string]string) *corev1.Service {
	return publishedService("cobalt", ann, tcpPort("https", 443), tcpPort("api", 9000))
}

// publish runs the Service-publishing controller on svc, once.
func (w *world) publish(svc *corev1.Service) (ctrl.Result, error) {
	w.t.Helper()
	r := &ServiceReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}
	return r.Reconcile(w.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(svc)})
}

func (w *world) mustPublish(svc *corev1.Service) ctrl.Result {
	w.t.Helper()
	res, err := w.publish(svc)
	if err != nil {
		w.t.Fatalf("publish %s: %v (denied: %v)", svc.Name, err, *w.denied)
	}
	return res
}

// edit changes a Service the way a person would.
func (w *world) edit(svc *corev1.Service, change func(*corev1.Service)) {
	w.t.Helper()
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(svc), svc); err != nil {
		w.t.Fatal(err)
	}
	change(svc)
	if err := w.admin.Update(w.ctx, svc); err != nil {
		w.t.Fatal(err)
	}
}

// live reads obj back from the cluster.
func (w *world) live(obj client.Object) client.Object {
	w.t.Helper()
	got := obj.DeepCopyObject().(client.Object)
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), got); err != nil {
		w.t.Fatalf("get %T %s: %v", obj, obj.GetName(), err)
	}
	return got
}

// serve is the serve configuration a proxy's pod reads.
func (w *world) serve(proxy string) string {
	w.t.Helper()
	var cm corev1.ConfigMap
	if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: proxy + "-serve"}, &cm); err != nil {
		w.t.Fatalf("get serve config of %s: %v", proxy, err)
	}
	return cm.Data["serve.json"]
}

// forwards is a proxy's serve configuration as port -> target.
func (w *world) forwards(proxy string) map[string]string {
	w.t.Helper()
	var cfg struct {
		TCP map[string]struct{ TCPForward string }
	}
	if err := json.Unmarshal([]byte(w.serve(proxy)), &cfg); err != nil {
		w.t.Fatalf("serve config of %s is not JSON: %v", proxy, err)
	}
	out := map[string]string{}
	for port, h := range cfg.TCP {
		out[port] = h.TCPForward
	}
	return out
}

// status is what the operator reported on a parent.
func (w *world) status(obj client.Object) []deviceStatus {
	w.t.Helper()
	v := w.live(obj).GetAnnotations()[statusAnnotation]
	if v == "" {
		return nil
	}
	var out []deviceStatus
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		w.t.Fatalf("status annotation %q is not a JSON list: %v", v, err)
	}
	return out
}

func env(c corev1.Container, name string) string {
	for _, e := range c.Env {
		if e.Name == name {
			return e.Value
		}
	}
	return ""
}

func TestServiceWithTwoPortsGetsOneDeviceForwardingBoth(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)

	w.mustPublish(svc)

	if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.hs.keys[0].ACLTags, []string{"tag:svc"}) {
		t.Fatalf("minted %+v, want one key tagged tag:svc", w.hs.keys)
	}
	dep := w.deployment("cobalt-mesh")
	if dep == nil {
		t.Fatalf("no proxy cobalt-mesh was created")
	}
	want := map[string]string{
		"443":  "cobalt.apps.svc.cluster.local:443",
		"9000": "cobalt.apps.svc.cluster.local:9000",
	}
	if got := w.forwards("cobalt-mesh"); !reflect.DeepEqual(got, want) {
		t.Errorf("forwards = %v, want each TCP port passed to the Service by its cluster DNS name: %v", got, want)
	}
	// Byte for byte: the pod reads this file, and a second reconcile must
	// not find something to rewrite.
	if got, want := w.serve("cobalt-mesh"), `{"TCP":{"443":{"TCPForward":"cobalt.apps.svc.cluster.local:443"},"9000":{"TCPForward":"cobalt.apps.svc.cluster.local:9000"}}}`+"\n"; got != want {
		t.Errorf("serve.json = %s, want %s", got, want)
	}

	// One device, of its own, under the Service's name.
	ts := dep.Spec.Template.Spec.Containers[0]
	if got := env(ts, "TS_HOSTNAME"); got != "cobalt" {
		t.Errorf("TS_HOSTNAME = %q, want the Service's name", got)
	}
	if env(ts, "TS_USERSPACE") != "true" || env(ts, "TS_SERVE_CONFIG") == "" || env(ts, "TS_KUBE_SECRET") != "cobalt-mesh-state" {
		t.Errorf("the proxy is not a userspace, serve-configured, Secret-backed one: %+v", ts.Env)
	}
	if len(dep.Spec.Template.Spec.Containers) != 1 {
		t.Errorf("%d containers; nothing but tailscale should sit between the tailnet and the Service", len(dep.Spec.Template.Spec.Containers))
	}
	// The same pod the restricted profile was checked against.
	if !reflect.DeepEqual(dep.Spec.Template.Spec.SecurityContext, proxyPodSecurityContext()) ||
		!reflect.DeepEqual(ts.SecurityContext, proxyContainerSecurityContext(false)) {
		t.Errorf("the proxy pod does not carry the restricted security context")
	}

	w.wantOwner("cobalt-mesh", "PublishedService apps/cobalt")
	if got := w.secret("cobalt-mesh-authkey").Labels[keyIDLabel]; got != w.hs.keys[0].ID {
		t.Errorf("recorded key id = %q, want the minted key's %q", got, w.hs.keys[0].ID)
	}
	if got := w.live(svc).GetFinalizers(); len(got) != 1 {
		t.Errorf("finalizers = %v, want the one that removes the node", got)
	}
	// Nothing was put next to the Service, and the Service still does what it did.
	var services corev1.ServiceList
	if err := w.admin.List(w.ctx, &services); err != nil {
		t.Fatal(err)
	}
	if len(services.Items) != 1 || !reflect.DeepEqual(services.Items[0].Spec, svc.Spec) {
		t.Errorf("Services after publishing = %d, or the Service's spec was changed", len(services.Items))
	}

	// Unchanged, a second reconcile mints nothing and restarts nothing.
	template := dep.Spec.Template
	w.mustPublish(svc)
	if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.deployment("cobalt-mesh").Spec.Template, template) {
		t.Errorf("a second reconcile minted (%d keys) or changed the pod template", len(w.hs.keys))
	}
	w.noDenials()
}

func TestPortsAnnotationNarrowsWhatIsPublished(t *testing.T) {
	for name, tc := range map[string]struct {
		annotation string
		want       []string
	}{
		"a number":            {"9000", []string{"9000"}},
		"a name":              {"https", []string{"443"}},
		"both, padded":        {" api , 443 ", []string{"443", "9000"}},
		"named twice":         {"9000,api", []string{"9000"}},
		"blank means default": {" ", []string{"443", "9000"}},
	} {
		t.Run(name, func(t *testing.T) {
			svc := cobalt(map[string]string{portsAnnotation: tc.annotation})
			w := newWorld(t, svc)
			w.mustPublish(svc)

			var got []string
			for port, target := range w.forwards("cobalt-mesh") {
				got = append(got, port)
				if target != "cobalt.apps.svc.cluster.local:"+port {
					t.Errorf("port %s forwards to %s, want the same port on the Service", port, target)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("published ports %v, want %v", got, tc.want)
			}
			for _, p := range tc.want {
				if _, ok := w.forwards("cobalt-mesh")[p]; !ok {
					t.Errorf("published ports %v, want %v", got, tc.want)
				}
			}
			w.noDenials()
		})
	}
}

func TestUDPPortsAreSkippedWithAnEvent(t *testing.T) {
	svc := publishedService("dns", nil, tcpPort("dns-tcp", 53), udpPort("dns", 53), udpPort("quic", 853))
	w := newWorld(t, svc)

	w.mustPublish(svc)

	if got := w.forwards("dns-mesh"); !reflect.DeepEqual(got, map[string]string{"53": "dns.apps.svc.cluster.local:53"}) {
		t.Errorf("forwards = %v, want only the TCP port", got)
	}
	w.wantOneEvent("Warning", ReasonPortsSkipped, "53/UDP", "853/UDP")
	if st := w.status(svc); len(st) != 1 || !reflect.DeepEqual(st[0].SkippedPorts, []string{"53/UDP", "853/UDP"}) || !reflect.DeepEqual(st[0].Ports, []int32{53}) {
		t.Errorf("status = %+v, want port 53 published and the two UDP ports listed as skipped", st)
	}

	// Said once, not on every resync.
	w.mustPublish(svc)
	w.mustPublish(svc)
	if ev := w.drainEvents(); len(ev) != 0 {
		t.Errorf("the skipped ports were announced again: %q", ev)
	}

	// Asking for a UDP port by name gets the same answer, not a silent drop.
	t.Run("named in the ports annotation", func(t *testing.T) {
		svc := publishedService("dns", map[string]string{portsAnnotation: "dns-tcp,quic"}, tcpPort("dns-tcp", 53), udpPort("quic", 853))
		w := newWorld(t, svc)
		w.mustPublish(svc)
		if got := w.forwards("dns-mesh"); len(got) != 1 || got["53"] == "" {
			t.Errorf("forwards = %v, want only 53", got)
		}
		w.wantOneEvent("Warning", ReasonPortsSkipped, "853/UDP")
	})
	w.noDenials()
}

// A request that cannot be met as written gets nothing at all, and says so
// on the Service: no key, no objects, no finalizer.
func TestUnusableServiceRequestIsRefused(t *testing.T) {
	long := strings.Repeat("a", 60)
	for name, tc := range map[string]struct {
		svc  *corev1.Service
		says string
	}{
		"hostname with a dot":         {cobalt(map[string]string{hostnameAnnotation: "cobalt.lab"}), "cobalt.lab"},
		"hostname in capitals":        {cobalt(map[string]string{hostnameAnnotation: "Cobalt"}), "Cobalt"},
		"hostname with an underscore": {cobalt(map[string]string{hostnameAnnotation: "co_balt"}), "co_balt"},
		"hostname too long":           {cobalt(map[string]string{hostnameAnnotation: long}), "characters"},
		"Service name too long":       {publishedService(long, nil, tcpPort("https", 443)), hostnameAnnotation},
		"a port it does not have":     {cobalt(map[string]string{portsAnnotation: "443,8443"}), "8443"},
		"a port name it does not have": {
			cobalt(map[string]string{portsAnnotation: "metrics"}), "metrics"},
		"not a port at all": {cobalt(map[string]string{portsAnnotation: "70000"}), "70000"},
		"only UDP ports":    {publishedService("dns", nil, udpPort("dns", 53)), "TCP"},
		"only UDP ports asked for": {
			publishedService("dns", map[string]string{portsAnnotation: "dns"}, tcpPort("dns-tcp", 53), udpPort("dns", 53)), "TCP"},
		"no ports": {publishedService("headless", nil), "TCP"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, tc.svc)

			// Not an error: nothing changes until the Service is edited, and
			// the edit wakes the reconcile.
			res := w.mustPublish(tc.svc)
			if res.RequeueAfter != 0 {
				t.Errorf("requeued after %v; an annotation that cannot be used is not retried", res.RequeueAfter)
			}
			w.noHeadscaleWrites()
			w.nothingInProxyNamespace()
			w.wantOneEvent("Warning", ReasonNotPublished, tc.says)
			if got := w.live(tc.svc).GetFinalizers(); len(got) != 0 {
				t.Errorf("a refused Service was given a finalizer: %v", got)
			}
			st := w.status(tc.svc)
			if len(st) != 1 || st[0].State != StateRefused || !strings.Contains(st[0].Reason, tc.says) {
				t.Errorf("status = %+v, want Refused with the reason", st)
			}
			w.noDenials()
		})
	}
}

func TestHostnameAnnotationNamesTheDevice(t *testing.T) {
	svc := cobalt(map[string]string{hostnameAnnotation: "cobalt-lab"})
	w := newWorld(t, svc)

	w.mustPublish(svc)

	dep := w.deployment("cobalt-lab-mesh")
	if dep == nil || w.deployment("cobalt-mesh") != nil {
		t.Fatalf("want the proxy named for the hostname asked for, and none for the Service name")
	}
	if got := env(dep.Spec.Template.Spec.Containers[0], "TS_HOSTNAME"); got != "cobalt-lab" {
		t.Errorf("TS_HOSTNAME = %q, want cobalt-lab", got)
	}
	// The destination is still the Service, whatever the device is called.
	if got := w.forwards("cobalt-lab-mesh")["9000"]; got != "cobalt.apps.svc.cluster.local:9000" {
		t.Errorf("9000 forwards to %q", got)
	}
	if st := w.status(svc); len(st) != 1 || st[0].Hostname != "cobalt-lab" {
		t.Errorf("status = %+v, want the device reported as cobalt-lab", st)
	}
	w.noDenials()
}

// A tailnet name has one device. A Service asking for a name an HTTPRoute's
// proxy already has is refused, and so is the route when the Service was
// there first: a device that fronts one Service cannot be shared.
func TestServiceCollidingWithAnotherParentsProxyIsRefused(t *testing.T) {
	t.Run("an HTTPRoute owns the name", func(t *testing.T) {
		route := exposedRoute("cobalt", nil, "cobalt.example.com")
		svc := cobalt(nil)
		w := newWorld(t, route, svc)
		w.mustReconcile(route)
		w.joined("2", "cobalt")
		before := w.deployment("cobalt-mesh").ResourceVersion
		serve := w.serve("cobalt-mesh")
		w.drainEvents()

		_, err := w.publish(svc)
		if !errors.Is(err, errProxyConflict) {
			t.Fatalf("publish error = %v, want the name conflict so the workqueue backs off", err)
		}
		if len(w.hs.keys) != 1 {
			t.Errorf("minted %d keys, want 1: a refused Service must not mint", len(w.hs.keys))
		}
		if w.deployment("cobalt-mesh").ResourceVersion != before || w.serve("cobalt-mesh") != serve {
			t.Errorf("the refused Service wrote to the route's proxy")
		}
		w.wantOwner("cobalt-mesh", "HTTPRoute apps/cobalt")
		w.wantOneEvent("Warning", ReasonProxyConflict, "cobalt-mesh", "HTTPRoute apps/cobalt")
		if st := w.status(svc); len(st) != 1 || st[0].State != StateRefused || !strings.Contains(st[0].Reason, "HTTPRoute apps/cobalt") {
			t.Errorf("status = %+v, want Refused naming the owner", st)
		}

		// Giving it a name of its own is the way out.
		w.edit(svc, func(s *corev1.Service) { s.Annotations[hostnameAnnotation] = "cobalt-direct" })
		w.mustPublish(svc)
		if w.deployment("cobalt-direct-mesh") == nil || len(w.hs.keys) != 2 {
			t.Errorf("the renamed Service was not published under its own name")
		}

		// And un-publishing it never reaches the route's proxy or node.
		w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })
		w.mustPublish(svc)
		if len(w.hs.deleted) != 0 || w.deployment("cobalt-mesh") == nil {
			t.Errorf("un-publishing the Service touched the route's proxy (deleted nodes %v)", w.hs.deleted)
		}
		w.wantOwner("cobalt-mesh", "HTTPRoute apps/cobalt")
		w.noDenials()
	})

	t.Run("the Service owns the name", func(t *testing.T) {
		svc := cobalt(nil)
		route := exposedRoute("cobalt", nil, "cobalt.example.com")
		w := newWorld(t, svc, route)
		w.mustPublish(svc)
		w.joined("2", "cobalt")
		serve := w.serve("cobalt-mesh")
		w.drainEvents()

		if _, err := w.reconcile(route); !errors.Is(err, errProxyConflict) {
			t.Fatalf("route reconcile error = %v, want the name conflict; it must not ride along on a device that fronts one Service", err)
		}
		if w.serve("cobalt-mesh") != serve || len(w.hs.keys) != 1 {
			t.Errorf("the refused route changed the Service's proxy")
		}
		w.wantOwner("cobalt-mesh", "PublishedService apps/cobalt")
		w.wantOneEvent("Warning", ReasonProxyConflict, "cobalt.example.com")

		// The route going away must not hand the device to anyone or remove it.
		w.remove(route)
		if len(w.hs.deleted) != 0 || w.deployment("cobalt-mesh") == nil {
			t.Errorf("deleting the refused route touched the Service's proxy")
		}
		w.noDenials()
	})

	// A hostname proxy passes to another parent publishing the same
	// hostname when its owner goes. A Service's device must not: it was
	// minted with the Service's tags and forwards to the Service.
	t.Run("a Service's device is never handed to a waiting route", func(t *testing.T) {
		svc := cobalt(map[string]string{AnnTags: "tag:db"})
		route := exposedRoute("cobalt", nil, "cobalt.example.com")
		w := newWorld(t, svc, route)
		w.cfg.AllowedTags = []string{"tag:db"}
		w.mustPublish(svc)
		w.joined("2", "cobalt")
		if _, err := w.reconcile(route); !errors.Is(err, errProxyConflict) {
			t.Fatalf("route reconcile error = %v, want the name conflict", err)
		}

		w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })
		w.mustPublish(svc)

		if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) || !w.proxyGone("cobalt-mesh") {
			t.Fatalf("the Service's device was kept for the route (deleted nodes %v)", w.hs.deleted)
		}
		w.mustReconcile(route)
		if len(w.hs.keys) != 2 || !reflect.DeepEqual(w.hs.keys[1].ACLTags, []string{"tag:svc"}) {
			t.Errorf("the route did not enrol a device of its own with its own tags: %+v", w.hs.keys)
		}
		w.wantOwner("cobalt-mesh", "HTTPRoute apps/cobalt")
		w.noDenials()
	})

	t.Run("two Services of one name", func(t *testing.T) {
		first := cobalt(nil)
		second := cobalt(nil)
		second.Namespace = "staging"
		w := newWorld(t, first, second)
		w.mustPublish(first)
		w.drainEvents()
		if _, err := w.publish(second); !errors.Is(err, errProxyConflict) {
			t.Fatalf("publish error = %v, want the name conflict", err)
		}
		w.wantOwner("cobalt-mesh", "PublishedService apps/cobalt")
		w.wantOneEvent("Warning", ReasonProxyConflict, "apps/cobalt")
		if got := w.forwards("cobalt-mesh")["443"]; got != "cobalt.apps.svc.cluster.local:443" {
			t.Errorf("443 now forwards to %q", got)
		}
		w.noDenials()
	})
}

func TestServiceAskingForTagsOutsideTheAllowListIsRefused(t *testing.T) {
	svc := cobalt(map[string]string{AnnTags: "tag:admin"})
	w := newWorld(t, svc)
	w.cfg.AllowedTags = []string{"tag:db"}

	if _, err := w.publish(svc); !errors.Is(err, errTagsRefused) {
		t.Fatalf("publish error = %v, want the tag refusal", err)
	}
	w.noHeadscaleWrites()
	w.nothingInProxyNamespace()
	w.wantOneEvent("Warning", ReasonTagsRefused, "tag:admin", "tag:svc", "tag:db")
	if got := w.live(svc).GetFinalizers(); len(got) != 0 {
		t.Errorf("a refused Service was given a finalizer: %v", got)
	}
	if st := w.status(svc); len(st) != 1 || st[0].State != StateRefused || !strings.Contains(st[0].Reason, "tag:admin") {
		t.Errorf("status = %+v, want Refused naming the tag", st)
	}

	// An allowed override is minted with, recorded, and followed when edited.
	w.edit(svc, func(s *corev1.Service) { s.Annotations[AnnTags] = "tag:db" })
	w.mustPublish(svc)
	if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.hs.keys[0].ACLTags, []string{"tag:db"}) {
		t.Fatalf("minted %+v, want one key tagged tag:db", w.hs.keys)
	}
	w.hs.keys[0].Used = true
	w.hs.nodes = []headscale.Node{node("7", "cobalt", "cobalt", w.hs.keys[0].ID, "tag:db")}
	w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnTags) })
	w.mustPublish(svc)
	if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:svc"}) {
		t.Errorf("tag changes applied = %v, want node 7 set back to the default", w.hs.tagged)
	}
	w.noDenials()
}

// Adding or dropping a port is a change to what the device serves, not to
// what it is: same key, same node, same pod.
func TestPortChangeUpdatesTheProxyWithoutANewKey(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	w.hs.keys[0].Used = true
	w.joined("7", "cobalt")
	w.mustPublish(svc)
	template := w.deployment("cobalt-mesh").Spec.Template
	authKey := w.secret("cobalt-mesh-authkey").ResourceVersion

	w.edit(svc, func(s *corev1.Service) {
		s.Spec.Ports = []corev1.ServicePort{tcpPort("https", 443), tcpPort("grpc", 9001)}
	})
	w.mustPublish(svc)

	want := map[string]string{"443": "cobalt.apps.svc.cluster.local:443", "9001": "cobalt.apps.svc.cluster.local:9001"}
	if got := w.forwards("cobalt-mesh"); !reflect.DeepEqual(got, want) {
		t.Errorf("forwards = %v, want %v", got, want)
	}
	if len(w.hs.keys) != 1 || len(w.hs.deleted) != 0 || len(w.hs.expired) != 0 {
		t.Errorf("a port change minted (%d keys), deleted %v or expired %v", len(w.hs.keys), w.hs.deleted, w.hs.expired)
	}
	if got := w.secret("cobalt-mesh-authkey").ResourceVersion; got != authKey {
		t.Errorf("a port change rewrote the auth-key Secret")
	}
	if !reflect.DeepEqual(w.deployment("cobalt-mesh").Spec.Template, template) {
		t.Errorf("a port change altered the pod template, which restarts the proxy")
	}
	w.cfg.Clock = func() time.Time { return time.Now().Add(portSettle + time.Second) }
	w.mustPublish(svc)
	if st := w.status(svc); len(st) != 1 || !reflect.DeepEqual(st[0].Ports, []int32{443, 9001}) || st[0].NodeID != "7" {
		t.Errorf("status = %+v, want the new ports on the same node", st)
	}

	// The ports annotation is the other way to change them.
	w.edit(svc, func(s *corev1.Service) { s.Annotations[portsAnnotation] = "grpc" })
	w.mustPublish(svc)
	if got := w.forwards("cobalt-mesh"); !reflect.DeepEqual(got, map[string]string{"9001": "cobalt.apps.svc.cluster.local:9001"}) {
		t.Errorf("forwards = %v, want only 9001", got)
	}
	if len(w.hs.keys) != 1 {
		t.Errorf("narrowing the ports minted a key")
	}
	w.noDenials()
}

// A new hostname is a new device: the old one comes off the tailnet by the
// key it joined with, and a fresh key enrols the new one.
func TestHostnameChangeReplacesTheDevice(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	w.joined("7", "cobalt")
	// Headscale renamed it; teardown goes by the recorded key, not the name.
	w.hs.nodes[0].GivenName = "cobalt-1"
	w.hs.nodes = append(w.hs.nodes, node("8", "cobalt", "cobalt", ""))

	w.edit(svc, func(s *corev1.Service) { s.Annotations[hostnameAnnotation] = "cobalt-lab" })
	w.mustPublish(svc)

	if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) {
		t.Errorf("deleted nodes = %v, want only the old device's node 7", w.hs.deleted)
	}
	if !w.proxyGone("cobalt-mesh") || w.exists(&corev1.ConfigMap{}, "cobalt-mesh-serve") {
		t.Errorf("the old device's proxy was left behind")
	}
	if w.deployment("cobalt-lab-mesh") == nil || len(w.hs.keys) != 2 {
		t.Errorf("the new device was not enrolled with a key of its own (%d keys)", len(w.hs.keys))
	}
	if st := w.status(svc); len(st) != 1 || st[0].Hostname != "cobalt-lab" || st[0].State != StatePending {
		t.Errorf("status = %+v, want the new device, Pending", st)
	}
	w.noDenials()
}

// A key must not outlive what it was minted for. A device taken down before
// anything joined with its key leaves a key that still enrols a device, with
// its tags, for a day, for whoever read it while its Secret was there.
func TestTearingDownADeviceThatNeverJoinedWithdrawsItsKey(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	keyID := w.hs.keys[0].ID

	if err := w.admin.Delete(w.ctx, svc); err != nil {
		t.Fatal(err)
	}
	w.mustPublish(svc)

	if !reflect.DeepEqual(w.hs.expired, []string{keyID}) {
		t.Errorf("expired keys = %v, want [%s], the key nothing joined with", w.hs.expired, keyID)
	}
	if len(w.hs.deleted) != 0 {
		t.Errorf("deleted nodes = %v, want none: none had joined", w.hs.deleted)
	}
	if !w.proxyGone("cobalt-mesh") || !w.gone(svc) {
		t.Errorf("the teardown did not finish")
	}
	w.noDenials()

	t.Run("a key that was used, lapsed or deleted is left alone", func(t *testing.T) {
		for name, spend := range map[string]func(w *world){
			"used":    func(w *world) { w.hs.keys[0].Used = true },
			"lapsed":  func(w *world) { w.hs.keys[0].Expiration = w.hs.now().Add(-time.Minute) },
			"deleted": func(w *world) { w.hs.keys = nil },
		} {
			svc := cobalt(nil)
			w := newWorld(t, svc)
			w.mustPublish(svc)
			spend(w)
			if err := w.admin.Delete(w.ctx, svc); err != nil {
				t.Fatal(err)
			}
			w.mustPublish(svc)
			if len(w.hs.expired) != 0 {
				t.Errorf("%s: expired keys = %v, want none", name, w.hs.expired)
			}
			if !w.gone(svc) {
				t.Errorf("%s: the teardown did not finish", name)
			}
		}
	})

	t.Run("headscale refusing to withdraw it holds the teardown for a retry", func(t *testing.T) {
		svc := cobalt(nil)
		w := newWorld(t, svc)
		w.mustPublish(svc)
		w.hs.expireErr = &headscale.APIError{Status: 500, Method: "POST", Path: "/api/v1/preauthkey/expire"}
		if err := w.admin.Delete(w.ctx, svc); err != nil {
			t.Fatal(err)
		}
		// A finalizer never blocks: it asks to be run again.
		if res := w.mustPublish(svc); res.RequeueAfter == 0 {
			t.Errorf("the teardown went on with its key still live")
		}
		if w.gone(svc) || w.proxyGone("cobalt-mesh") {
			t.Errorf("the record of the key went with it still live")
		}
		w.hs.expireErr = nil
		w.mustPublish(svc)
		if !w.gone(svc) {
			t.Errorf("the retry did not finish the teardown")
		}
	})
}

func TestUnpublishingAServiceTearsItsDeviceDown(t *testing.T) {
	for name, unpublish := range map[string]func(w *world, svc *corev1.Service){
		"annotation removed": func(w *world, svc *corev1.Service) {
			w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })
		},
		"annotation set to false": func(w *world, svc *corev1.Service) {
			w.edit(svc, func(s *corev1.Service) { s.Annotations[AnnExpose] = "false" })
		},
		"Service deleted": func(w *world, svc *corev1.Service) {
			if err := w.admin.Delete(w.ctx, svc); err != nil {
				w.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc := cobalt(nil)
			// Somebody else's Service that happens to be called cobalt-mesh.
			bystander := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "cobalt-mesh", Namespace: "apps"}}
			w := newWorld(t, svc, bystander)
			w.mustPublish(svc)
			keyID := w.joined("7", "cobalt")
			w.hs.nodes[0].GivenName = "cobalt-1"
			// A person's device with the name the proxy asked for.
			w.hs.nodes = append(w.hs.nodes, node("8", "cobalt", "cobalt", ""))
			w.mustPublish(svc)

			unpublish(w, svc)
			res := w.mustPublish(svc)

			if res.RequeueAfter != 0 {
				t.Errorf("teardown requeued instead of finishing")
			}
			if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) {
				t.Errorf("deleted nodes = %v, want [7], the node that joined with key %s", w.hs.deleted, keyID)
			}
			if !w.proxyGone("cobalt-mesh") || w.exists(&corev1.ConfigMap{}, "cobalt-mesh-serve") ||
				w.exists(&rbacv1.Role{}, "cobalt-mesh") || w.exists(&rbacv1.RoleBinding{}, "cobalt-mesh") {
				t.Errorf("proxy objects were left behind")
			}
			if name == "Service deleted" {
				if !w.gone(svc) {
					t.Errorf("the Service is still held by its finalizer")
				}
			} else {
				got := w.live(svc)
				if len(got.GetFinalizers()) != 0 {
					t.Errorf("finalizers left on an unpublished Service: %v", got.GetFinalizers())
				}
				if _, ok := got.GetAnnotations()[statusAnnotation]; ok {
					t.Errorf("an unpublished Service still reports a device: %s", got.GetAnnotations()[statusAnnotation])
				}
			}
			if w.gone(bystander) {
				t.Errorf("teardown deleted a Service that merely shares the proxy's name")
			}
			w.noDenials()
		})
	}
}

// The finalizer invariant holds here as everywhere: headscale failing means
// wait and retry, never let go and never block.
func TestServiceTeardownWaitsForHeadscale(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	w.joined("7", "cobalt")
	w.hs.deleteErr = &headscale.APIError{Status: 503, Method: "DELETE", Path: "/api/v1/node/7"}

	if err := w.admin.Delete(w.ctx, svc); err != nil {
		t.Fatal(err)
	}
	res := w.mustPublish(svc)
	if res.RequeueAfter == 0 || w.gone(svc) {
		t.Fatalf("the Service was let go, or not requeued, while its node could not be removed")
	}
	if w.secret("cobalt-mesh-authkey") == nil {
		t.Errorf("the record of which node is the proxy's was deleted before the node")
	}

	w.hs.deleteErr = nil
	w.mustPublish(svc)
	if !w.gone(svc) || !w.proxyGone("cobalt-mesh") {
		t.Errorf("teardown did not finish once headscale answered")
	}
}

// Key renewal and the backfill are the shared code, so they hold for a
// published Service without anything written for it.
func TestPublishedServiceKeyIsRenewedLikeAnyOther(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	old := w.hs.keys[0].ID
	// The node was deleted in headscale: the key is used up and has no node.
	// The rest of the tailnet is still there, which is what makes a listing
	// without this proxy's node one to believe.
	w.hs.keys[0].Used = true
	w.hs.nodes = []headscale.Node{handBuilt("91", "elsewhere", "elsewhere")}

	w.mustPublish(svc)

	if len(w.hs.keys) != 2 {
		t.Fatalf("minted %d keys, want a replacement for the dead one", len(w.hs.keys))
	}
	if got := w.secret("cobalt-mesh-authkey").Labels[keyIDLabel]; got != w.hs.keys[1].ID || got == old {
		t.Errorf("recorded key id = %q, want the replacement's", got)
	}
	if got := w.deployment("cobalt-mesh").Spec.Template.Annotations[restartAnnotation]; got != w.hs.keys[1].ID {
		t.Errorf("the pod was not told to restart onto the new key")
	}
	w.noDenials()
}

// The two meanings a Service annotation can have stay apart. The egress
// controller does nothing to a published Service, the publishing controller
// does nothing to an egress one, and a Service carrying both gets both, each
// torn down by its own annotation.
func TestPublishingAndEgressDoNotMeet(t *testing.T) {
	t.Run("a published Service is nothing to the egress controller", func(t *testing.T) {
		svc := cobalt(nil)
		bystander := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "cobalt-mesh", Namespace: "apps"}}
		w := newWorld(t, svc, bystander)
		w.mustPublish(svc)
		before := w.live(svc).GetResourceVersion()

		w.mustReconcile(svc) // the egress controller

		if got := w.live(svc).GetResourceVersion(); got != before {
			t.Errorf("the egress controller wrote to a published Service")
		}
		if w.gone(bystander) || w.deployment("cobalt-mesh") == nil || w.deployment("egress-apps-cobalt") != nil {
			t.Errorf("the egress controller acted on a published Service")
		}
		if len(w.hs.keys) != 1 {
			t.Errorf("minted %d keys, want 1", len(w.hs.keys))
		}
		w.noDenials()
	})

	t.Run("an egress Service is nothing to the publishing controller", func(t *testing.T) {
		svc := egressIn("apps", "ollama")
		w := newWorld(t, svc)
		w.mustReconcile(svc)
		before := w.live(svc).GetResourceVersion()

		res := w.mustPublish(svc)

		if got := w.live(svc).GetResourceVersion(); got != before || res.RequeueAfter != 0 {
			t.Errorf("the publishing controller wrote to, or requeued, an egress Service")
		}
		if w.deployment("egress-apps-ollama") == nil || w.deployment("ollama-mesh") != nil || len(w.hs.keys) != 1 {
			t.Errorf("the publishing controller acted on an egress Service")
		}
		w.wantOwner("egress-apps-ollama", "Service apps/ollama")
		w.noDenials()
	})

	t.Run("expose is not read off DEFAULT_EXPOSE for a Service", func(t *testing.T) {
		svc := cobalt(nil)
		delete(svc.Annotations, AnnExpose)
		w := newWorld(t, svc)
		w.cfg.DefaultExpose = true
		w.mustPublish(svc)
		w.noHeadscaleWrites()
		w.nothingInProxyNamespace()
		if got := w.live(svc); len(got.GetFinalizers()) != 0 || len(got.GetAnnotations()) != 0 {
			t.Errorf("a Service nobody annotated was touched: %v %v", got.GetFinalizers(), got.GetAnnotations())
		}
	})

	t.Run("a Service carrying both gets both", func(t *testing.T) {
		svc := egressIn("apps", "ollama")
		svc.Annotations[AnnExpose] = "true"
		svc.Spec.Ports = []corev1.ServicePort{tcpPort("http", 11434)}
		w := newWorld(t, svc)
		w.mustReconcile(svc)
		w.mustPublish(svc)
		w.mustReconcile(svc)
		w.mustPublish(svc)

		if len(w.hs.keys) != 2 {
			t.Fatalf("minted %d keys, want one for each direction", len(w.hs.keys))
		}
		w.wantOwner("egress-apps-ollama", "Service apps/ollama")
		w.wantOwner("ollama-mesh", "PublishedService apps/ollama")
		w.hs.nodes = []headscale.Node{
			node("1", "egress-apps-ollama", "egress-apps-ollama", w.hs.keys[0].ID, "tag:svc"),
			node("2", "ollama", "ollama", w.hs.keys[1].ID, "tag:svc"),
		}

		// Taking one annotation off removes that direction and leaves the other.
		w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })
		w.mustPublish(svc)
		w.mustReconcile(svc)
		if !reflect.DeepEqual(w.hs.deleted, []string{"2"}) {
			t.Errorf("deleted nodes = %v, want only the published device's node 2", w.hs.deleted)
		}
		if !w.proxyGone("ollama-mesh") || w.deployment("egress-apps-ollama") == nil {
			t.Errorf("un-publishing removed the wrong proxy")
		}
		// "ollama-mesh" is also the name of the egress alias next to the
		// Service; it is the egress controller's and must still be there.
		var alias corev1.Service
		if err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: "apps", Name: "ollama-mesh"}, &alias); err != nil {
			t.Errorf("the egress alias Service was removed: %v", err)
		}

		w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnEgressTarget) })
		w.mustReconcile(svc)
		if !reflect.DeepEqual(w.hs.deleted, []string{"2", "1"}) || w.deployment("egress-apps-ollama") != nil {
			t.Errorf("removing the egress annotation did not remove the egress proxy (deleted %v)", w.hs.deleted)
		}
		if got := w.live(svc).GetFinalizers(); len(got) != 0 {
			t.Errorf("finalizers left behind: %v", got)
		}
		w.noDenials()
	})
}

// The reaper counts a published Service as a live claim on its proxy, and
// releases the proxy of one that went away without its finalizer running.
func TestReaperAndPublishedServices(t *testing.T) {
	t.Run("a live published Service's proxy is left alone", func(t *testing.T) {
		svc := cobalt(nil)
		w := newWorld(t, svc)
		w.mustPublish(svc)
		w.joined("7", "cobalt")
		w.hs.nodes[0].GivenName = "cobalt-1"

		// It is the only thing exposed, so this also shows it counts as
		// something being exposed: otherwise the pass is skipped and says so.
		l := w.reap(&Reaper{ReapUnrecorded: true})

		if len(w.hs.deleted) != 0 || w.deployment("cobalt-mesh") == nil || w.secret("cobalt-mesh-authkey") == nil {
			t.Errorf("a live published proxy was touched (deleted %v)", w.hs.deleted)
		}
		if len(l.lines) != 0 {
			t.Errorf("a pass with nothing to do logged:%s", l.dump())
		}
		w.noDenials()
	})

	t.Run("a vanished Service's proxy is removed", func(t *testing.T) {
		live := cobalt(nil)
		gone := publishedService("ledger", nil, tcpPort("pg", 5432))
		w := newWorld(t, live, gone)
		w.mustPublish(live)
		w.joined("7", "cobalt")
		w.mustPublish(gone)
		orphanKey := w.joined("8", "ledger")
		w.hs.nodes[1].GivenName = "ledger-1"
		w.vanish(gone)

		l := w.reap(&Reaper{})

		if !reflect.DeepEqual(w.hs.deleted, []string{"8"}) {
			t.Errorf("deleted nodes %v, want the vanished Service's node 8 and nothing else", w.hs.deleted)
		}
		if !w.proxyGone("ledger-mesh") || w.exists(&corev1.ConfigMap{}, "ledger-mesh-serve") {
			t.Errorf("the orphaned proxy's objects were left behind")
		}
		if w.deployment("cobalt-mesh") == nil {
			t.Errorf("the live proxy was torn down")
		}
		if got := l.matching("removed headscale node", "keyID="+orphanKey); len(got) != 1 {
			t.Errorf("want one line for the node removed, got:%s", l.dump())
		}
		w.noDenials()
	})

	t.Run("a Service that stopped asking is released too", func(t *testing.T) {
		live := cobalt(nil)
		stopped := publishedService("ledger", nil, tcpPort("pg", 5432))
		w := newWorld(t, live, stopped)
		w.mustPublish(live)
		w.mustPublish(stopped)
		w.joined("8", "ledger")
		// The annotation came off while the operator was not running.
		w.edit(stopped, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })

		w.reap(&Reaper{})

		if !reflect.DeepEqual(w.hs.deleted, []string{"8"}) || !w.proxyGone("ledger-mesh") {
			t.Errorf("the proxy of a Service no longer published was left (deleted %v)", w.hs.deleted)
		}
	})

	t.Run("an HTTPRoute arriving at a vanished Service's name enrols afresh", func(t *testing.T) {
		svc := cobalt(map[string]string{AnnTags: "tag:db"})
		route := exposedRoute("cobalt", nil, "cobalt.example.com")
		w := newWorld(t, svc, route)
		w.cfg.AllowedTags = []string{"tag:db"}
		w.mustPublish(svc)
		w.joined("7", "cobalt")
		w.vanish(svc)

		w.mustReconcile(route)

		if !reflect.DeepEqual(w.hs.deleted, []string{"7"}) || len(w.hs.keys) != 2 {
			t.Errorf("the route inherited the vanished Service's node (deleted %v, %d keys)", w.hs.deleted, len(w.hs.keys))
		}
		if got := w.hs.keys[1].ACLTags; !reflect.DeepEqual(got, []string{"tag:svc"}) {
			t.Errorf("the route's key carries %v, want its own tags", got)
		}
		w.wantOwner("cobalt-mesh", "HTTPRoute apps/cobalt")
		if got := w.forwards("cobalt-mesh"); !reflect.DeepEqual(got, map[string]string{"443": "cilium-ingress.kube-system.svc.cluster.local:443"}) {
			t.Errorf("forwards = %v, want the route's proxy forwarding to the Gateway", got)
		}
		w.noDenials()
	})
}

// What was published is written on the parent once, and left alone until it
// changes.
func TestStatusIsWrittenOnceAndStable(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)

	w.mustPublish(svc)

	want := []deviceStatus{{Hostname: "cobalt", State: StatePending, Tags: []string{"tag:svc"}, Ports: []int32{443, 9000}}}
	if got := w.status(svc); !reflect.DeepEqual(got, want) {
		t.Fatalf("status = %+v, want %+v", got, want)
	}
	w.drainEvents()
	if len(w.states) != 1 || !strings.Contains(w.states[0], "Normal "+ReasonDevicePending) || !strings.Contains(w.states[0], "cobalt") {
		t.Errorf("state events = %q, want one saying the device is pending", w.states)
	}

	// Stable: reconciles that find nothing new write nothing to the Service.
	rv := w.live(svc).GetResourceVersion()
	w.mustPublish(svc)
	w.mustPublish(svc)
	if got := w.live(svc).GetResourceVersion(); got != rv {
		t.Errorf("unchanged reconciles rewrote the Service (resourceVersion %s -> %s)", rv, got)
	}

	// The proxy joins: node id, addresses and state follow, once.
	w.hs.keys[0].Used = true
	n := node("7", "cobalt", "cobalt", w.hs.keys[0].ID, "tag:svc")
	n.IPAddresses = []string{"100.64.0.7", "fd7a:115c:a1e0::7"}
	w.hs.nodes = []headscale.Node{n}
	w.mustPublish(svc)

	want[0].State, want[0].NodeID, want[0].Addresses = StateJoined, "7", n.IPAddresses
	if got := w.status(svc); !reflect.DeepEqual(got, want) {
		t.Fatalf("status = %+v, want %+v", got, want)
	}
	w.drainEvents()
	if len(w.states) != 2 || !strings.Contains(w.states[1], "Normal "+ReasonDeviceJoined) || !strings.Contains(w.states[1], "100.64.0.7") {
		t.Errorf("state events = %q, want a second one saying the device joined, with its address", w.states)
	}
	rv = w.live(svc).GetResourceVersion()
	lookups := w.hs.nodeLookups
	w.mustPublish(svc)
	w.mustPublish(svc)
	if got := w.live(svc).GetResourceVersion(); got != rv {
		t.Errorf("unchanged reconciles rewrote the Service after it joined")
	}
	// Reporting costs headscale nothing: still the one lookup per reconcile.
	if got := w.hs.nodeLookups - lookups; got != 2 || w.hs.nodeLists != 0 {
		t.Errorf("%d node lookups and %d node listings over two unchanged reconciles, want 2 and 0", got, w.hs.nodeLists)
	}
	w.drainEvents()
	if len(w.states) != 2 {
		t.Errorf("unchanged reconciles raised state events: %q", w.states[2:])
	}

	// Headscale going away for a moment is not a change of state.
	w.hs.listErr = &headscale.APIError{Status: 503, Method: "GET", Path: "/api/v1/node"}
	w.mustPublish(svc)
	if got := w.status(svc); !reflect.DeepEqual(got, want) {
		t.Errorf("status while headscale could not be asked = %+v, want it left as %+v", got, want)
	}
	w.noDenials()
}

// Headscale gives a node another name when the one asked for is taken on the
// tailnet, and MagicDNS answers for the name it gave. "Joined" alone would
// have the owner look for a name that does not resolve.
func TestStatusSaysWhenHeadscaleGaveTheDeviceAnotherName(t *testing.T) {
	svc := cobalt(nil)
	w := newWorld(t, svc)
	w.mustPublish(svc)
	w.hs.keys[0].Used = true
	n := node("7", "cobalt", "cobalt-x7k2", w.hs.keys[0].ID, "tag:svc")
	n.IPAddresses = []string{"100.64.0.7"}
	w.hs.nodes = []headscale.Node{n}
	w.mustPublish(svc)

	got := w.status(svc)
	if len(got) != 1 || got[0].State != StateJoined || got[0].Hostname != "cobalt" || got[0].Name != "cobalt-x7k2" {
		t.Fatalf("status = %+v, want cobalt Joined under the name cobalt-x7k2", got)
	}
	for _, s := range []string{`"cobalt-x7k2"`, `"cobalt"`, "MagicDNS"} {
		if !strings.Contains(got[0].Reason, s) {
			t.Errorf("reason = %q, want it to say %s", got[0].Reason, s)
		}
	}
	var warned int
	events := w.drainEvents()
	for _, e := range events {
		if strings.Contains(e, "Warning "+ReasonDeviceRenamed) && strings.Contains(e, "cobalt-x7k2") {
			warned++
		}
	}
	if warned != 1 {
		t.Errorf("events = %q, want one warning that the device has another name", events)
	}

	// Said once: unchanged reconciles neither rewrite the parent nor warn again.
	rv := w.live(svc).GetResourceVersion()
	w.mustPublish(svc)
	if w.live(svc).GetResourceVersion() != rv {
		t.Errorf("an unchanged reconcile rewrote the Service")
	}
	// A status that changes for another reason does not warn about the name again.
	w.hs.nodes[0].IPAddresses = []string{"100.64.0.8"}
	w.mustPublish(svc)
	if got := w.status(svc); len(got) != 1 || !reflect.DeepEqual(got[0].Addresses, []string{"100.64.0.8"}) {
		t.Fatalf("status = %+v, want the new address", got)
	}
	for _, e := range w.drainEvents() {
		if strings.Contains(e, ReasonDeviceRenamed) {
			t.Errorf("warned about the name again on an unrelated change: %q", e)
		}
	}
	// Headscale out of reach keeps the name that was reported.
	w.hs.listErr = &headscale.APIError{Status: 503, Method: "GET", Path: "/api/v1/node"}
	w.mustPublish(svc)
	if got := w.status(svc); len(got) != 1 || got[0].Name != "cobalt-x7k2" {
		t.Errorf("status while headscale could not be asked = %+v, want the name kept", got)
	}
	w.hs.listErr = nil

	// Renamed in headscale to what was asked for: the note goes.
	w.hs.nodes[0].GivenName = "cobalt"
	w.mustPublish(svc)
	if got := w.status(svc); len(got) != 1 || got[0].Name != "" || got[0].Reason != "" {
		t.Errorf("status after the rename = %+v, want no other name and no reason", got)
	}
	for _, e := range w.drainEvents() {
		if strings.Contains(e, ReasonDeviceRenamed) {
			t.Errorf("a second warning about the name: %q", e)
		}
	}
	w.noDenials()
}

// The same report on the parents that were there before, by the same helper.
func TestStatusOnIngressAndHTTPRouteParents(t *testing.T) {
	for kind, p := range tagParents("", false) {
		if kind == "Service" {
			continue // an egress Service publishes nothing on the tailnet
		}
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.mustReconcile(p)
			if got := w.status(p); len(got) != 1 || got[0].Hostname != "nas" || got[0].State != StatePending || got[0].Ports != nil {
				t.Fatalf("status = %+v, want nas, Pending", got)
			}
			w.hs.keys[0].Used = true
			w.joined("7", "nas")
			w.mustReconcile(p)
			got := w.status(p)
			if len(got) != 1 || got[0].State != StateJoined || got[0].NodeID != "7" || !reflect.DeepEqual(got[0].Tags, []string{"tag:svc"}) {
				t.Fatalf("status = %+v, want nas, Joined as node 7 with tag:svc", got)
			}
			rv := w.live(p).GetResourceVersion()
			w.mustReconcile(p)
			if w.live(p).GetResourceVersion() != rv {
				t.Errorf("an unchanged reconcile rewrote the parent")
			}

			// Un-exposed, it stops saying what was published.
			ann := w.live(p)
			a := ann.GetAnnotations()
			a[AnnExpose] = "false"
			ann.SetAnnotations(a)
			if err := w.admin.Update(w.ctx, ann); err != nil {
				t.Fatal(err)
			}
			w.mustReconcile(p)
			if _, ok := w.live(p).GetAnnotations()[statusAnnotation]; ok {
				t.Errorf("an un-exposed parent still reports a device")
			}
			w.noDenials()
		})
	}

	t.Run("a second parent for the hostname reports it as shared", func(t *testing.T) {
		first := exposedRoute("app", nil, "app.example.com")
		second := exposedRoute("app-admin", nil, "app.example.com", "other.example.com")
		w := newWorld(t, first, second)
		w.mustReconcile(first)
		w.mustReconcile(second)
		got := w.status(second)
		if len(got) != 2 || got[0].Hostname != "app" || got[0].State != StateShared || !strings.Contains(got[0].Reason, "HTTPRoute apps/app") ||
			got[1].Hostname != "other" || got[1].State != StatePending {
			t.Errorf("status = %+v, want app Shared (owned by HTTPRoute apps/app) and other Pending", got)
		}
		w.noDenials()
	})
}

// The operator's own status write must not wake the reconcile that made it.
func TestStatusWriteIsNotAnEventToReconcile(t *testing.T) {
	base := cobalt(nil)
	base.ResourceVersion = "10"
	withStatus := base.DeepCopy()
	withStatus.ResourceVersion = "11"
	withStatus.Annotations[statusAnnotation] = `[{"hostname":"cobalt","state":"Pending"}]`
	joined := withStatus.DeepCopy()
	joined.ResourceVersion = "12"
	joined.Annotations[statusAnnotation] = `[{"hostname":"cobalt","state":"Joined","nodeId":"7"}]`
	edited := joined.DeepCopy()
	edited.ResourceVersion = "13"
	edited.Annotations[portsAnnotation] = "9000"
	both := edited.DeepCopy()
	both.ResourceVersion = "14"
	both.Annotations[statusAnnotation] = "[]"
	both.Spec.Ports = both.Spec.Ports[:1]
	deleting := joined.DeepCopy()
	deleting.ResourceVersion = "15"
	now := metav1.Now()
	deleting.DeletionTimestamp = &now

	route := exposedRoute("nas", nil, "nas.example.com")
	routeWithStatus := route.DeepCopy()
	routeWithStatus.SetResourceVersion("2")
	routeWithStatus.SetAnnotations(map[string]string{AnnExpose: "true", statusAnnotation: `[{"hostname":"nas","state":"Pending"}]`})

	p := ignoreOwnStatus()
	for name, tc := range map[string]struct {
		old, updated client.Object
		reconcile    bool
	}{
		"status written":                       {base, withStatus, false},
		"status changed":                       {withStatus, joined, false},
		"status removed":                       {joined, base, false},
		"status written on an HTTPRoute":       {route, routeWithStatus, false},
		"another annotation edited":            {joined, edited, true},
		"status and spec changed together":     {edited, both, true},
		"deletion began":                       {joined, deleting, true},
		"nothing but the resourceVersion":      {base, func() client.Object { c := base.DeepCopy(); c.ResourceVersion = "99"; return c }(), true},
		"status removed with the finalizer on": {func() client.Object { c := joined.DeepCopy(); c.Finalizers = []string{"x"}; return c }(), base, true},
	} {
		if got := p.Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.updated}); got != tc.reconcile {
			t.Errorf("%s: reconcile = %v, want %v", name, got, tc.reconcile)
		}
	}
	if !p.Create(event.CreateEvent{Object: withStatus}) || !p.Delete(event.DeleteEvent{Object: withStatus}) {
		t.Errorf("creates and deletes must always be reconciled")
	}
}

// A Service found again by the reaper's listing, the ownership lookup and
// the reconcile must be the same Service to all three.
func TestPublishedClaim(t *testing.T) {
	svc := cobalt(nil)
	if publishedClaim(svc, "cobalt") == nil || publishedClaim(svc, "other") != nil {
		t.Errorf("a published Service claims its own hostname and no other")
	}
	named := cobalt(map[string]string{hostnameAnnotation: "cobalt-lab"})
	if publishedClaim(named, "cobalt-lab") == nil || publishedClaim(named, "cobalt") != nil {
		t.Errorf("a hostname annotation moves the claim to the name it gives")
	}
	// A hostname that cannot be used refuses the reconcile and leaves the
	// device the Service already has running; the claim must say the same,
	// or the reaper would remove what the reconcile left.
	broken := cobalt(map[string]string{hostnameAnnotation: "Not A Name"})
	if publishedClaim(broken, "cobalt") == nil {
		t.Errorf("a Service whose hostname annotation is unusable gave up the device it has")
	}
	off := cobalt(map[string]string{AnnExpose: "false"})
	now := metav1.Now()
	deleting := cobalt(nil)
	deleting.DeletionTimestamp = &now
	if publishedClaim(off, "cobalt") != nil || publishedClaim(deleting, "cobalt") != nil {
		t.Errorf("a Service that is not published, or is being deleted, claims nothing")
	}
}

// Publishing Services is a new kind of parent, and a Service may already
// carry headscale.local/expose: "true" -- copied from an Ingress by a
// chart, say -- that nobody meant for this operator. With PUBLISH_SERVICES
// off, which is how the manifest ships, no Service is published, and no
// Service counts as a published parent anywhere.
func TestPublishingServicesIsOffUnlessAskedFor(t *testing.T) {
	t.Run("an exposed Service is not published", func(t *testing.T) {
		svc := cobalt(nil)
		w := newWorld(t, svc)
		w.cfg.PublishServices = false
		w.mustPublish(svc)
		w.mustReconcile(svc)
		if len(w.hs.keys) != 0 || w.deployment("cobalt-mesh") != nil {
			t.Errorf("%d keys minted, proxy present %v; want nothing published", len(w.hs.keys), w.deployment("cobalt-mesh") != nil)
		}
		if got := w.live(svc).GetFinalizers(); controllerutilContains(got, publishFinalizer) {
			t.Errorf("finalizers %v; nothing was published, so nothing needs cleaning up", got)
		}
		if st := w.status(svc); len(st) != 0 {
			t.Errorf("status %+v written on a Service that is not published", st)
		}
		w.noDenials()
	})

	// A device published while it was on is left as it is: neither its
	// Service nor its absence is taken as a reason to remove it.
	t.Run("a device published earlier is left alone", func(t *testing.T) {
		svc := cobalt(nil)
		route := exposedRoute("live", nil, "live.example.com")
		w := newWorld(t, svc, route)
		w.mustPublish(svc)
		w.joined("1", "cobalt")
		w.mustReconcile(route)
		w.cfg.PublishServices = false
		w.edit(svc, func(s *corev1.Service) { delete(s.Annotations, AnnExpose) })
		rival := exposedRoute("cobalt", nil, "cobalt.example.com")
		if err := w.admin.Create(w.ctx, rival); err != nil {
			t.Fatal(err)
		}
		deletes := w.countDeletes()

		w.reconcile(rival)
		l := w.reap(&Reaper{ReapUnrecorded: true})

		w.wantNothingDeleted()
		if *deletes != 0 || w.deployment("cobalt-mesh") == nil {
			t.Errorf("%d deletes; the device published earlier was taken down", *deletes)
		}
		w.wantOwner("cobalt-mesh", "PublishedService apps/cobalt")
		if len(l.matching("left alone")) == 0 {
			t.Errorf("the cleanup does not say it left the device alone:%s", l.dump())
		}
	})

	// The reaper's "nothing exposed at all" guard counts only what is on.
	t.Run("an exposed Service is not something exposed", func(t *testing.T) {
		svc := cobalt(nil)
		w := newWorld(t, svc)
		w.cfg.PublishServices = false
		l := w.reap(&Reaper{})
		if len(l.matching("skipping reap")) == 0 {
			t.Errorf("an exposed Service was counted as something exposed:%s", l.dump())
		}
	})
}
