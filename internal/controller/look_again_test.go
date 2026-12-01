package controller

import (
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// Found on a live cluster: a device that joined within seconds was reported
// as Pending until the resync ten minutes later, and a tag change the brake
// held was neither reported nor looked at again before it.

const (
	lookSoon  = time.Minute
	lookLater = 10 * time.Minute
)

func wantLook(t *testing.T, when string, res ctrl.Result, want time.Duration) {
	t.Helper()
	if res.RequeueAfter != want {
		t.Errorf("%s: looked at again after %v, want %v", when, res.RequeueAfter, want)
	}
}

func TestADeviceThatHasNotJoinedIsLookedAtAgainSoon(t *testing.T) {
	for kind, p := range tagParents("", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.cfg.ResyncInterval = lookLater
			wantLook(t, "just enrolled", w.mustReconcile(p), lookSoon)
			wantLook(t, "still not there", w.mustReconcile(p), lookSoon)
			w.hs.keys[0].Used = true
			w.joined("7", hostOf(p))
			wantLook(t, "joined", w.mustReconcile(p), lookLater)
		})
	}
	t.Run("published Service", func(t *testing.T) {
		svc := cobalt(nil)
		w := newWorld(t, svc)
		w.cfg.PublishServices, w.cfg.ResyncInterval = true, lookLater
		wantLook(t, "just enrolled", w.mustPublish(svc), lookSoon)
		w.hs.keys[0].Used = true
		w.joined("7", "cobalt")
		wantLook(t, "joined", w.mustPublish(svc), lookLater)
	})
}

func TestAHeldTagChangeIsReportedAndLookedAtAgainSoon(t *testing.T) {
	for kind, p := range tagParents("", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			now := time.Date(2026, 11, 29, 4, 0, 0, 0, time.UTC)
			w.cfg.Clock = func() time.Time { return now }
			w.hs.clock = w.cfg.Clock
			w.cfg.AllowedTags, w.cfg.ResyncInterval = []string{"tag:web"}, lookLater
			w.mustReconcile(p)
			w.hs.keys[0].Used = true
			w.joined("7", hostOf(p))
			w.mustReconcile(p)
			reason := func() string {
				if len(w.status(p)) == 0 { // egress reports none
					return ""
				}
				return w.status(p)[0].Reason
			}
			reports := len(w.status(p)) > 0

			w.cfg.Brake = NewTeardownBrake(1)
			if !w.cfg.Brake.allow(w.ctx, brakeRetags, "another-mesh", now).ok {
				t.Fatal("the brake should have room for one")
			}
			w.setTagsAnnotation(p, "tag:web")
			wantLook(t, "held by the brake", w.mustReconcile(p), lookSoon)
			if r := reason(); reports && !strings.Contains(r, "tag:web") {
				t.Errorf("reason %q does not say tag:web is outstanding", r)
			}

			// A dry run is ended by a person, so there is nothing to hurry for.
			w.cfg.DryRun = true
			wantLook(t, "held by DRY_RUN", w.mustReconcile(p), lookLater)
			if r := reason(); reports && !strings.Contains(r, "tag:web") {
				t.Errorf("reason %q does not say tag:web is outstanding", r)
			}

			w.cfg.DryRun = false
			now = now.Add(teardownWindow)
			wantLook(t, "applied", w.mustReconcile(p), lookLater)
			if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:web"}) {
				t.Errorf("SetTags calls %v", w.hs.tagged)
			}
			if r := reason(); r != "" {
				t.Errorf("reason %q is left over", r)
			}
			w.noDenials()
		})
	}
}

// A node found with other tags is left so on purpose; that is not a change
// on its way.
func TestANodeFoundWithOtherTagsIsNotWaitingForAny(t *testing.T) {
	r := exposedRoute("wiki", nil, "wiki.example.com")
	w := newWorld(t, r)
	w.cfg.ResyncInterval = lookLater
	w.mustReconcile(r)
	w.hs.keys[0].Used = true
	w.joined("7", "wiki")
	w.hs.nodes[0].Tags = []string{"tag:other"}
	s := w.secret("wiki-mesh-authkey")
	delete(s.Annotations, AnnAppliedTags)
	delete(s.Annotations, AnnRequestedTags)
	if err := w.admin.Update(w.ctx, s); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		wantLook(t, "found otherwise", w.mustReconcile(r), lookLater)
		if st := w.status(r); len(st) != 1 || st[0].Reason != "" || st[0].State != StateJoined {
			t.Errorf("status %+v, want Joined and no reason", st)
		}
	}
	if len(w.hs.tagged) != 0 {
		t.Errorf("retagged: %v", w.hs.tagged)
	}
}

// What cannot be told, or cannot change by itself, is not worth a look a
// minute: headscale not answering, and a proxy whose node nobody can name.
func TestLookAgainSoon(t *testing.T) {
	withKey := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelKeyID: "7"}}}
	joined := &headscale.Node{ID: "7"}
	for _, tc := range []struct {
		name string
		e    enrolment
		dry  bool
		want bool
	}{
		{"nothing outstanding", enrolment{secret: withKey, nodeKnown: true, node: joined}, false, false},
		{"not joined yet", enrolment{secret: withKey, nodeKnown: true}, false, true},
		{"not joined yet, in a dry run", enrolment{secret: withKey, nodeKnown: true}, true, true},
		{"headscale did not say", enrolment{secret: withKey}, false, false},
		{"no key id to find its node by", enrolment{secret: &corev1.Secret{}, nodeKnown: true}, false, false},
		{"waiting to be rolled", enrolment{secret: withKey, nodeKnown: true, node: joined, rollWaiting: true}, true, true},
		{"tags held by the brake", enrolment{secret: withKey, nodeKnown: true, node: joined, tagsWaiting: []string{"tag:a"}}, false, true},
		{"tags held by a dry run", enrolment{secret: withKey, nodeKnown: true, node: joined, tagsWaiting: []string{"tag:a"}}, true, false},
	} {
		if got := tc.e.lookAgainSoon(Config{DryRun: tc.dry}); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
