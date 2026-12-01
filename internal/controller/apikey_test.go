package controller

import (
	"strings"
	"testing"
	"time"
)

// These tests cover a headscale API key that has expired or been revoked.
// Every call then returns 401, so nothing can be minted and no finalizer
// can remove its node. That used to show only as the same error repeated
// in the log for every object, with nothing on the objects themselves.

// wantKeyRejectedEvent asserts a reconcile put exactly one Warning on the
// parent saying the key was rejected and how to replace it.
func (w *world) wantKeyRejectedEvent() {
	w.t.Helper()
	var got []string
	for _, e := range w.drainEvents() {
		if strings.Contains(e, ReasonAPIKeyRejected) {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		w.t.Fatalf("API-key events = %q, want exactly one", got)
	}
	for _, s := range []string{"Warning", "API key", "apikeys create", "HEADSCALE_APIKEY_FILE"} {
		if !strings.Contains(got[0], s) {
			w.t.Errorf("event %q does not mention %q", got[0], s)
		}
	}
}

func TestRejectedAPIKeyIsReportedOnTheParent(t *testing.T) {
	for _, status := range []int{401, 403} {
		for kind, p := range tagParents("", false) {
			t.Run(kind, func(t *testing.T) {
				w := newWorld(t, p)
				w.hs.rejectKey = status

				// Enrolment cannot mint: an error, so the workqueue backs off.
				if _, err := w.reconcile(p); err == nil {
					t.Fatalf("reconcile succeeded although nothing could be minted")
				}
				w.wantKeyRejectedEvent()
				if w.deployment(proxyOf(p)) != nil {
					t.Errorf("a proxy was created with no key to join with")
				}

				// The owner replaces the key; the retry enrols and says nothing.
				w.hs.rejectKey = 0
				w.mustReconcile(p)
				if w.deployment(proxyOf(p)) == nil {
					t.Errorf("no proxy after the key was replaced")
				}
				if ev := w.drainEvents(); len(ev) != 0 {
					t.Errorf("events with a good key: %q", ev)
				}
				w.noDenials()
			})
		}
	}
}

// The finalizer invariant is untouched: a parent being deleted while the key
// is dead is requeued, never failed and never released with its node left
// behind, and goes as soon as the key works again.
func TestFinalizerRequeuesWhileTheAPIKeyIsRejected(t *testing.T) {
	for kind, p := range tagParents("", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.mustReconcile(p)
			w.hs.keys[0].Used = true
			w.joined("7", hostOf(p))

			w.hs.rejectKey = 401
			if err := w.admin.Delete(w.ctx, p); err != nil {
				t.Fatal(err)
			}
			res, err := w.reconcile(p)
			if err != nil {
				t.Fatalf("finalizer returned an error instead of requeueing: %v", err)
			}
			if res.RequeueAfter != time.Minute {
				t.Errorf("RequeueAfter = %v, want a retry in a minute", res.RequeueAfter)
			}
			if w.gone(p) {
				t.Fatalf("the parent was released although its node could not be removed")
			}
			if w.secret(proxyOf(p)+"-authkey") == nil {
				t.Errorf("the record of which node is the proxy's was deleted before the node")
			}
			w.wantKeyRejectedEvent()

			w.hs.rejectKey = 0
			w.mustReconcile(p)
			if !w.gone(p) || w.hs.hasNode("7") || !w.proxyGone(proxyOf(p)) {
				t.Errorf("after the key was replaced: parent gone %v, node left %v", w.gone(p), w.hs.hasNode("7"))
			}
			w.noDenials()
		})
	}
}

// A healthy proxy's reconcile asks headscale one thing (is its node there),
// and a failure of that question is logged and passed over so the proxy is
// still kept up to date. A rejected key must be reported all the same.
func TestRejectedAPIKeyIsReportedEvenWhenTheReconcileCarriesOn(t *testing.T) {
	p := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, p)
	w.mustReconcile(p)
	w.hs.keys[0].Used = true
	w.joined("7", "nas")

	w.hs.rejectKey = 401
	w.mustReconcile(p)
	w.wantKeyRejectedEvent()
}

// Every parent hits the same dead key, so the log line is for the operator
// as a whole and is not repeated per object.
func TestRejectedAPIKeyLogLineIsRateLimited(t *testing.T) {
	var lim rejectedKeyLimiter
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	if !lim.due(now) {
		t.Fatalf("the first rejection was not logged")
	}
	for i := 1; i < 10; i++ {
		if lim.due(now.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("logged again %ds after the first line", i)
		}
	}
	if !lim.due(now.Add(rejectedKeyLogInterval)) {
		t.Errorf("not logged again once the interval had passed; a key left dead would go quiet")
	}
}
