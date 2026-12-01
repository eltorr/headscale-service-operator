package controller

import (
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Found on a live cluster: the status listed a reopened port as soon as the
// serve ConfigMap was written, 65 seconds before the proxy answered on it.

func (rw *rollWorld) wantStatus(svc *corev1.Service, when string, ports []int32, says ...string) {
	rw.t.Helper()
	st := rw.status(svc)[0]
	if !reflect.DeepEqual(st.Ports, ports) {
		rw.t.Errorf("%s: ports %v, want %v", when, st.Ports, ports)
	}
	for _, s := range says {
		if !strings.Contains(st.Reason, s) {
			rw.t.Errorf("%s: reason %q does not say %q", when, st.Reason, s)
		}
	}
	if len(says) == 0 && st.Reason != "" {
		rw.t.Errorf("%s: reason %q, want none", when, st.Reason)
	}
}

func (rw *rollWorld) later(svc *corev1.Service, d time.Duration) time.Duration {
	rw.t.Helper()
	rw.now = rw.now.Add(d)
	return rw.mustPublish(svc).RequeueAfter
}

func TestAPortIsNotClaimedBeforeTheProxyHasReadIt(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.wantStatus(svc, "a new device has nothing to wait for", []int32{443})

	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	wantLook(t, "opening", rw.mustPublish(svc), lookSoon)
	rw.wantStatus(svc, "just opened", []int32{443}, "opening 22")
	if strings.Contains(rw.status(svc)[0].Reason, "held back") {
		t.Errorf("reason %q says a change already made is held back", rw.status(svc)[0].Reason)
	}
	if got := rw.later(svc, portSettle-time.Second); got != lookSoon {
		t.Errorf("still opening: looked at again after %v", got)
	}
	rw.wantStatus(svc, "a second short of two minutes", []int32{443}, "opening 22")
	if got := rw.later(svc, time.Second); got != lookLater {
		t.Errorf("settled: looked at again after %v", got)
	}
	rw.wantStatus(svc, "two minutes on", []int32{22, 443})
	rw.noDenials()
}

func TestAPortBeingTakenOffIsSaidToBeClosing(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.later(svc, portSettle)
	rw.edit(svc, func(s *corev1.Service) { s.Annotations[portsAnnotation] = "https" })
	wantLook(t, "closing", rw.mustPublish(svc), lookSoon)
	rw.wantStatus(svc, "just closed", []int32{443}, "closing 22")
	rw.later(svc, portSettle)
	rw.wantStatus(svc, "two minutes on", []int32{443})
}

// Each port settles by its own change.
func TestASecondPortChangeDoesNotSettleOrUnsettleTheFirst(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.later(svc, 90*time.Second)
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22), tcpPort("web", 80), tcpPort("alt", 81))
	rw.mustPublish(svc)
	rw.wantStatus(svc, "both opening", []int32{443}, "opening 22, 80, 81")
	rw.later(svc, 30*time.Second)
	rw.wantStatus(svc, "the first is open", []int32{22, 443}, "opening 80, 81")

	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	rw.wantStatus(svc, "opened and closed again", []int32{22, 443}, "closing 80, 81")
	if strings.Contains(rw.status(svc)[0].Reason, "opening") {
		t.Errorf("reason %q still says a port is opening", rw.status(svc)[0].Reason)
	}
	rw.later(svc, portSettle)
	rw.wantStatus(svc, "all of it over", []int32{22, 443})
}

// Headscale not answering hides neither what is opening nor what is held.
func TestAnUnreachableHeadscaleDoesNotHideAPortChange(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	st := deviceStatusOf(proxySpec{hostname: "cobalt", forwards: []tcpForward{{listen: 22}, {listen: 443}}},
		enrolment{secret: rw.secret("cobalt-mesh-authkey"), serving: []int32{22, 443}, opening: []int32{22}}, rw.live(svc))
	if st.State != StateJoined || st.NodeID != "9" || !strings.Contains(st.Reason, "opening 22") || !reflect.DeepEqual(st.Ports, []int32{443}) {
		t.Errorf("status %+v, want what was last reported, with 22 opening", st)
	}
}

// A record that cannot be right keeps nothing unsettled for good.
func TestAPortChangeRecordThatCannotBeRightIsIgnored(t *testing.T) {
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	for name, v := range map[string]string{
		"not JSON":          "soon",
		"years ahead":       `{"22":"2036-01-01T00:00:00Z"}`,
		"two minutes ago":   `{"22":"2026-11-29T08:58:00Z"}`,
		"two minutes ahead": `{"22":"2026-11-29T09:02:00Z"}`,
	} {
		cm := &corev1.ConfigMap{Data: map[string]string{"serve.json": `{"TCP":{"22":{}}}`}}
		cm.Annotations = map[string]string{AnnPortChanges: v}
		if o, c := settlingPorts(cm, now); len(o)+len(c) != 0 {
			t.Errorf("%s: opening %v, closing %v, want neither", name, o, c)
		}
		// And it is replaced by the next change, not added to.
		recordPortChanges(cm, nil, []int32{80}, now)
		if got := cm.Annotations[AnnPortChanges]; got != `{"80":"2026-11-29T09:00:00Z"}` {
			t.Errorf("%s: recorded %s", name, got)
		}
	}
}

// A proxy created over a leftover serve config starts on what is written,
// and has nothing to follow.
func TestANewProxyOverALeftoverServeConfigHasNothingToFollow(t *testing.T) {
	rw, svc := portWorld(t, RollOne)
	rw.ask(svc, tcpPort("https", 443), tcpPort("ssh", 22))
	rw.mustPublish(svc)
	if err := rw.admin.Delete(rw.ctx, rw.deployment("cobalt-mesh")); err != nil {
		t.Fatal(err)
	}
	rw.ask(svc, tcpPort("https", 443), tcpPort("web", 80))
	rw.mustPublish(svc)
	rw.wantStatus(svc, "a new pod", []int32{80, 443})
	if v := rw.serveConfigMap("cobalt-mesh").Annotations[AnnPortChanges]; v != "" {
		t.Errorf("the old pod's changes are still recorded: %s", v)
	}
}
