package controller

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// Found on a live cluster: closing a VM's SSH and opening it again took ten
// minutes, because the first change had used up the roll's turn, while the
// status already listed the port.

func portWorld(t *testing.T, mode string) (*rollWorld, *corev1.Service) {
	rw := newRollWorld(t, mode)
	rw.cfg.PublishServices, rw.cfg.ResyncInterval = true, lookLater
	svc := cobalt(nil)
	svc.Spec.Ports = []corev1.ServicePort{tcpPort("https", 443)}
	if err := rw.admin.Create(rw.ctx, svc); err != nil {
		t.Fatal(err)
	}
	rw.mustPublish(svc)
	rw.hs.keys[len(rw.hs.keys)-1].Used = true
	rw.joined("9", "cobalt")
	rw.well("cobalt-mesh", true)
	rw.mustPublish(svc)
	return rw, svc
}

func (rw *rollWorld) ask(svc *corev1.Service, ports ...corev1.ServicePort) {
	rw.t.Helper()
	rw.edit(svc, func(s *corev1.Service) { s.Spec.Ports = ports })
}

func (rw *rollWorld) wantPorts(when, want string) {
	rw.t.Helper()
	var got []string
	for p := range rw.forwards("cobalt-mesh") {
		got = append(got, p)
	}
	if len(got) == 2 && got[0] > got[1] {
		got[0], got[1] = got[1], got[0]
	}
	if strings.Join(got, ",") != want {
		rw.t.Errorf("%s: the device serves %v, want %s", when, got, want)
	}
}

func TestAnOwnersPortChangesWaitForNoTurn(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	before := rw.deployment("cobalt-mesh")
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	wantLook(t, "the pod has yet to read it", rw.mustPublish(svc), lookSoon)
	rw.wantPorts("opened", "22,443")
	rw.ask(svc, tcpPort("https", 443))
	rw.mustPublish(svc)
	rw.wantPorts("closed again at once", "443")
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantPorts("and opened again at once", "22,443")
	rw.edit(svc, func(s *corev1.Service) { s.Annotations[portsAnnotation] = "ssh" })
	rw.mustPublish(svc)
	rw.wantPorts("narrowed by the annotation", "22")

	after := rw.deployment("cobalt-mesh")
	if after.Annotations[AnnRolledAt] != "" || !reflect.DeepEqual(after.Spec.Template, before.Spec.Template) {
		t.Errorf("a port change counted as a roll (%q) or touched the pod template", after.Annotations[AnnRolledAt])
	}
	rw.now = rw.now.Add(portSettle)
	wantLook(t, "nothing is waiting", rw.mustPublish(svc), lookLater)
	if st := rw.status(svc)[0]; !reflect.DeepEqual(st.Ports, []int32{22}) || st.Reason != "" {
		t.Errorf("status %+v, want port 22 and nothing waiting", st)
	}
	rw.noDenials()
}

// What an operator setting or an upgrade changes is paced as before, for a
// published Service like any other, and takes the owner's change with it no
// sooner than the owner asks.
func TestWhatTheOwnerDidNotAskForStillWaitsItsTurn(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	cm := rw.serveConfigMap("cobalt-mesh")
	cm.Data["serve.json"] = strings.ReplaceAll(cm.Data["serve.json"], "cluster.local", "cluster.example")
	if err := rw.admin.Update(rw.ctx, cm); err != nil {
		t.Fatal(err)
	}
	wantLook(t, "its turn", rw.mustPublish(svc), lookSoon)
	if !strings.Contains(rw.serve("cobalt-mesh"), "cluster.example") {
		t.Fatal("a difference the owner did not ask for was written without a turn")
	}
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantPorts("the owner asks", "22,443")
	if _, waiting := rw.cfg.Roll.asked["cobalt-mesh"]; waiting {
		t.Error("it is still in line for a turn it no longer needs")
	}
}

// The pod template is not part of it: an owner who opens a port does not
// restart their proxy onto an upgrade early.
func TestAnOwnersPortChangeLeavesTheTemplateToItsTurn(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.upgrade()
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	wantLook(t, "the template still waits", rw.mustPublish(svc), lookSoon)
	rw.wantPorts("opened during an upgrade", "22,443")
	if rw.image("cobalt-mesh") != oldImage {
		t.Error("the proxy was given the new template out of turn")
	}
	if _, waiting := rw.cfg.Roll.asked["cobalt-mesh"]; !waiting {
		t.Error("its template's place in line was lost")
	}
}

// Without a record of what was asked, nobody can tell whose change it is.
func TestAServeConfigWithoutARecordIsPacedAndThenRecorded(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	strip := func() {
		cm := rw.serveConfigMap("cobalt-mesh")
		cm.Annotations = nil
		if err := rw.admin.Update(rw.ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
	strip()
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantPorts("no record", "443")
	if rw.serveConfigMap("cobalt-mesh").Annotations[AnnAskedPorts] != "" {
		t.Error("what was asked is recorded ahead of the ports being served")
	}
	rw.ask(svc, tcpPort("https", 443))
	rw.mustPublish(svc)
	if rw.serveConfigMap("cobalt-mesh").Annotations[AnnAskedPorts] == "" {
		t.Fatal("an unchanged serve config was not given its record")
	}
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantPorts("recorded", "22,443")
}

func TestAPortChangeHeldBackIsSaidAndNotClaimed(t *testing.T) {
	for name, hold := range map[string]func(*Config){
		"PROXY_ROLL=none": func(*Config) {},
		"DRY_RUN":         func(c *Config) { c.DryRun = true },
	} {
		t.Run(name, func(t *testing.T) {
			mode := RollNone
			if name == "DRY_RUN" {
				mode = RollOne
			}
			rw, svc := portWorld(t, mode)
			hold(&rw.cfg)
			rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
			rw.mustPublish(svc)
			rw.wantPorts("held", "443")
			st := rw.status(svc)[0]
			if !reflect.DeepEqual(st.Ports, []int32{443}) || !strings.Contains(st.Reason, "22, 443") || st.State != StateJoined {
				t.Errorf("status %+v, want port 443 served and 22, 443 said to be waiting", st)
			}
		})
	}

	t.Run("then let go", func(t *testing.T) {
		rw, svc := portWorld(t, RollOne)
		rw.cfg.DryRun = true
		rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
		rw.mustPublish(svc)
		rw.cfg.DryRun = false
		rw.mustPublish(svc)
		rw.wantPorts("let go", "22,443")
	})

	t.Run("its serve config gone", func(t *testing.T) {
		rw, svc := portWorld(t, RollNone)
		if err := rw.admin.Delete(rw.ctx, rw.serveConfigMap("cobalt-mesh")); err != nil {
			t.Fatal(err)
		}
		rw.mustPublish(svc)
		if st := rw.status(svc)[0]; len(st.Ports) != 0 || !strings.Contains(st.Reason, "443") {
			t.Errorf("status %+v, want no port claimed", st)
		}
	})
}

// A held tag change and a held port change are both said.
func TestAHeldPortChangeDoesNotHideAHeldTagChange(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.cfg.AllowedTags = append(rw.cfg.AllowedTags, "tag:web")
	rw.cfg.DryRun = true
	rw.edit(svc, func(s *corev1.Service) {
		s.Annotations[AnnTags] = "tag:web"
		s.Spec.Ports = []corev1.ServicePort{tcpPort("ssh", 22)}
	})
	rw.mustPublish(svc)
	if r := rw.status(svc)[0].Reason; !strings.Contains(r, "tag:web") || !strings.Contains(r, "(22)") {
		t.Errorf("reason %q, want both the tags and the ports", r)
	}
}

func TestWhatAnOwnerAsksForIsReadFromTheirWordsAlone(t *testing.T) {
	a := cobalt(nil)
	a.Spec.Ports = []corev1.ServicePort{tcpPort("https", 443), tcpPort("ssh", 22)}
	b := a.DeepCopy()
	b.Spec.Ports = []corev1.ServicePort{tcpPort("ssh", 22), tcpPort("https", 443)}
	b.Spec.Ports[0].Protocol = ""
	if askedPorts(a) != askedPorts(b) {
		t.Errorf("order or a spelled-out default reads as a change: %q, %q", askedPorts(a), askedPorts(b))
	}
	for name, change := range map[string]func(*corev1.Service){
		"a port":       func(s *corev1.Service) { s.Spec.Ports[0].Port = 8443 },
		"a name":       func(s *corev1.Service) { s.Spec.Ports[0].Name = "web" },
		"a protocol":   func(s *corev1.Service) { s.Spec.Ports[0].Protocol = corev1.ProtocolUDP },
		"one fewer":    func(s *corev1.Service) { s.Spec.Ports = s.Spec.Ports[:1] },
		"the ports it": func(s *corev1.Service) { s.Annotations = map[string]string{portsAnnotation: "ssh"} },
	} {
		c := a.DeepCopy()
		change(c)
		if askedPorts(c) == askedPorts(a) {
			t.Errorf("changing %s does not read as a change", name)
		}
	}
}

// A route's proxy has no ports of its own choosing: TARGET_SERVICE stays paced.
func TestARouteHasNoPortsToAskFor(t *testing.T) {
	rw := newRollWorld(t, RollOne)
	if a, ok := rw.serveConfigMap("a-mesh").Annotations[AnnAskedPorts]; ok {
		t.Errorf("a route's serve config records %q", a)
	}
}

// A device that passes from a Service to a route, or the other way, is served
// by what the operator is set to, which no owner's ports were the cause of.
func TestOnlyTwoRecordsThatDifferAreAnOwnersChange(t *testing.T) {
	for _, tc := range []struct {
		was, is string
		want    bool
	}{{"a", "b", true}, {"a", "a", false}, {"", "a", false}, {"a", "", false}, {"", "", false}} {
		cm := func(v string) *corev1.ConfigMap {
			c := &corev1.ConfigMap{}
			if v != "" {
				c.Annotations = map[string]string{AnnAskedPorts: v}
			}
			return c
		}
		if got := askedOtherPorts(cm(tc.was), cm(tc.is)); got != tc.want {
			t.Errorf("%q, then %q: %t, want %t", tc.was, tc.is, got, tc.want)
		}
	}
}

// DRY_RUN holds an owner's change too, also while an upgrade waits its turn.
func TestDryRunHoldsAnOwnersPortChangeDuringAnUpgrade(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.cfg.DryRun = true
	rw.upgrade()
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantPorts("dry run", "443")
}
