package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The teardown brake is what stands between one wrong setting and every
// proxy the operator manages. A GATEWAY_NAME that matches no route makes
// each route look un-exposed, and each route's own reconcile then tears its
// proxy down, correctly by every other rule.

// braked is a world with a clock and a brake allowing max teardowns.
func braked(t *testing.T, max int, objs ...client.Object) (*world, *time.Time) {
	t.Helper()
	w := newWorld(t, objs...)
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	w.cfg.Clock = func() time.Time { return now }
	w.hs.clock = w.cfg.Clock
	w.cfg.Brake = NewTeardownBrake(max)
	return w, &now
}

// fourRoutes enrols four routes, each with a proxy and a node on the
// tailnet, the way the live cluster stands.
func fourRoutes(t *testing.T, max int) (*world, *time.Time, []client.Object) {
	t.Helper()
	var routes []client.Object
	for _, name := range []string{"gitlab", "grafana", "nas", "wiki"} {
		routes = append(routes, exposedRoute(name, nil, name+".example.com"))
	}
	w, now := braked(t, max, routes...)
	for i, r := range routes {
		w.mustReconcile(r)
		w.joined(fmt.Sprint(i+1), r.GetName())
	}
	w.drainEvents()
	return w, now, routes
}

func (w *world) proxiesLeft(names ...string) []string {
	w.t.Helper()
	var out []string
	for _, n := range names {
		if w.deployment(n+"-mesh") != nil {
			out = append(out, n)
		}
	}
	return out
}

func TestWrongGatewayNameCannotRemoveEveryProxy(t *testing.T) {
	w, now, routes := fourRoutes(t, 2)
	logs := w.captureLogs()

	// The setting changes under the operator; every route stops matching.
	w.cfg.GatewayName = "gateway/not-the-one"
	requeued := 0
	for _, r := range routes {
		if res := w.mustReconcile(r); res.RequeueAfter > 0 {
			requeued++
		}
	}

	if got := w.proxiesLeft("gitlab", "grafana", "nas", "wiki"); len(got) != 2 {
		t.Errorf("proxies left = %v, want two of the four held back", got)
	}
	if len(w.hs.deleted) != 2 || len(w.hs.nodes) != 2 {
		t.Errorf("deleted nodes %v, %d left; want two deleted and two left", w.hs.deleted, len(w.hs.nodes))
	}
	if requeued != 2 {
		t.Errorf("%d routes asked to be looked at again, want the two that were held", requeued)
	}
	held := 0
	for _, r := range routes {
		if controllerutilContains(w.live(r).GetFinalizers(), finalizer) {
			held++
		}
	}
	if held != 2 {
		t.Errorf("%d routes still hold their finalizer, want the two whose proxies remain", held)
	}
	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "teardown limit reached") && strings.Contains(line, "MAX_TEARDOWNS") {
			said++
		}
	}
	if said != 2 {
		t.Errorf("%d error lines name MAX_TEARDOWNS, want one for each proxy held:\n%s", said, strings.Join(*logs, "\n"))
	}
	events := w.drainEvents()
	if len(events) != 2 || !strings.Contains(events[0], "Warning "+ReasonTeardownsHeld) || !strings.Contains(events[0], "MAX_TEARDOWNS") {
		t.Errorf("events = %q, want a Warning on each route held", events)
	}

	// Asked again inside the window: still held, and not said again.
	*now = now.Add(5 * time.Minute)
	for _, r := range routes {
		w.mustReconcile(r)
	}
	if got := w.proxiesLeft("gitlab", "grafana", "nas", "wiki"); len(got) != 2 {
		t.Errorf("proxies left = %v after asking again inside the window, want still two", got)
	}
	if events := w.drainEvents(); len(events) != 0 {
		t.Errorf("the refusal was repeated: %q", events)
	}

	// The setting is put right before the window ends: nothing more goes.
	w.cfg.GatewayName = ""
	*now = now.Add(time.Hour)
	for _, r := range routes {
		w.mustReconcile(r)
	}
	if len(w.hs.deleted) != 2 {
		t.Errorf("deleted nodes %v after the setting was corrected, want no more than the first two", w.hs.deleted)
	}
	w.noDenials()
}

// A parent with more hosts than the limit is torn down over several
// windows, and comes out of Terminating at the end.
func TestTeardownOverTheLimitFinishesLater(t *testing.T) {
	ing := exposedIngress("many", nil, "a.example.com", "b.example.com", "c.example.com")
	w, now := braked(t, 2, ing)
	w.mustReconcile(ing)

	if err := w.admin.Delete(w.ctx, ing); err != nil {
		t.Fatal(err)
	}
	res := w.mustReconcile(ing)
	if got := w.proxiesLeft("a", "b", "c"); len(got) != 1 || w.gone(ing) || res.RequeueAfter == 0 {
		t.Fatalf("proxies left %v, Ingress gone %v, requeue %v; want one proxy held and the finalizer kept", got, w.gone(ing), res.RequeueAfter)
	}

	*now = now.Add(teardownWindow)
	w.mustReconcile(ing)
	if got := w.proxiesLeft("a", "b", "c"); len(got) != 0 || !w.gone(ing) {
		t.Errorf("after the window: proxies left %v, Ingress gone %v; want the teardown finished", got, w.gone(ing))
	}
	w.noDenials()
}

// A teardown that fails half-way and is retried is one teardown, not two.
func TestRetriedTeardownIsCountedOnce(t *testing.T) {
	b := NewTeardownBrake(2)
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	allow := func(name string, at time.Time) (bool, bool) {
		v := b.allow(ctx, brakeTeardowns, name, at)
		return v.ok, v.first
	}
	for i := 0; i < 5; i++ {
		if ok, _ := allow("nas-mesh", now.Add(time.Duration(i)*time.Minute)); !ok {
			t.Fatalf("retry %d of the same proxy's teardown was refused", i)
		}
	}
	if ok, _ := allow("wiki-mesh", now); !ok {
		t.Errorf("a second proxy was refused although the limit is two")
	}
	ok, first := allow("gitlab-mesh", now)
	if ok || !first {
		t.Errorf("a third proxy: allowed %v, first refusal %v; want refused, and said", ok, first)
	}
	if ok, first := allow("gitlab-mesh", now.Add(time.Minute)); ok || first {
		t.Errorf("asked again: allowed %v, first %v; want refused quietly", ok, first)
	}
	if ok, _ := allow("gitlab-mesh", now.Add(teardownWindow)); !ok {
		t.Errorf("still refused once the window has passed")
	}
}

func TestBrakeLimits(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	var none *TeardownBrake
	for i := 0; i < 50; i++ {
		for _, kind := range []brakeKind{brakeTeardowns, brakeRenewals, brakeRetags} {
			if !none.allow(ctx, kind, fmt.Sprint(i), now).ok {
				t.Fatalf("no brake configured, and %s %d was refused", kind, i)
			}
		}
	}
	zero := NewTeardownBrake(0)
	for _, kind := range []brakeKind{brakeTeardowns, brakeRenewals, brakeRetags} {
		if zero.allow(ctx, kind, "nas-mesh", now).ok {
			t.Errorf("a limit of zero allowed a %s", kind)
		}
	}
	// Each is counted on its own: renewing a key uses up no teardown.
	b := NewTeardownBrake(1)
	if !b.allow(ctx, brakeTeardowns, "a-mesh", now).ok || !b.allow(ctx, brakeRenewals, "b-mesh", now).ok || !b.allow(ctx, brakeRetags, "c-mesh", now).ok {
		t.Errorf("one of each was refused under MAX_TEARDOWNS=1; they are counted apart")
	}
	if b.allow(ctx, brakeRenewals, "d-mesh", now).ok || b.allow(ctx, brakeRetags, "d-mesh", now).ok {
		t.Errorf("a second renewal or retag in the window was allowed")
	}
	// A retag is one node in any ten minutes, however many teardowns are allowed.
	many := NewTeardownBrake(5)
	if !many.allow(ctx, brakeRetags, "a-mesh", now).ok || many.allow(ctx, brakeRetags, "b-mesh", now).ok {
		t.Errorf("MAX_TEARDOWNS=5 let a second node be retagged in one window")
	}
}

// persistedBrake is the brake as cmd/main.go builds it, its record kept in
// the proxy namespace through the operator's own client.
func (w *world) persistedBrake(max int, now time.Time) *TeardownBrake {
	w.t.Helper()
	return NewPersistentTeardownBrake(w.ctx, max, w.c, w.c, w.cfg.Namespace, now)
}

func (w *world) brakeRecord() *corev1.ConfigMap {
	w.t.Helper()
	var cm corev1.ConfigMap
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: w.cfg.Namespace, Name: BrakeRecordName}, &cm)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return &cm
}

// The brake used to live in memory, so every restart of the operator, a
// crash loop included, allowed MAX_TEARDOWNS more at once. Its record is
// kept in the cluster and read back at startup.
func TestTeardownBrakeRemembersAcrossARestart(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	t0 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

	first := w.persistedBrake(1, t0)
	at := t0.Add(teardownWindow)
	if !first.allow(ctx, brakeTeardowns, "a-mesh", at).ok {
		t.Fatalf("the first teardown was refused")
	}
	if w.brakeRecord() == nil {
		t.Fatalf("an allowed teardown left no record")
	}

	restarted := w.persistedBrake(1, at.Add(time.Minute))
	if restarted.allow(ctx, brakeTeardowns, "b-mesh", at.Add(time.Minute)).ok {
		t.Errorf("a restarted operator allowed a second teardown within the window")
	}
	if !restarted.allow(ctx, brakeTeardowns, "a-mesh", at.Add(2*time.Minute)).ok {
		t.Errorf("the teardown already allowed was refused when retried after the restart")
	}
	if !restarted.allow(ctx, brakeTeardowns, "b-mesh", at.Add(teardownWindow)).ok {
		t.Errorf("still refused once the window had passed")
	}
	// Renewals and retags are remembered the same way.
	if !restarted.allow(ctx, brakeRenewals, "c-mesh", at.Add(teardownWindow)).ok {
		t.Fatalf("the first renewal was refused")
	}
	again := w.persistedBrake(1, at.Add(teardownWindow+time.Minute))
	if again.allow(ctx, brakeRenewals, "d-mesh", at.Add(teardownWindow+time.Minute)).ok {
		t.Errorf("a restarted operator allowed a second renewal within the window")
	}
	w.noDenials()
}

// A record that cannot be read or written is no record of how many were
// allowed, so nothing is allowed.
func TestTeardownBrakeFailsClosedWithoutItsRecord(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	isRecord := func(key client.ObjectKey, _ client.Object) bool { return key.Name == BrakeRecordName }

	t.Run("no record at startup counts the first ten minutes as full", func(t *testing.T) {
		w := newWorld(t)
		logs := w.captureLogs()
		b := w.persistedBrake(3, t0)
		if b.allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow-time.Second)).ok {
			t.Errorf("a teardown was allowed in the first ten minutes with no record of the ones before")
		}
		if !b.allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow)).ok {
			t.Errorf("still refused after the first ten minutes")
		}
		if !strings.Contains(strings.Join(*logs, "\n"), BrakeRecordName) {
			t.Errorf("nothing in the log names the record:\n%s", strings.Join(*logs, "\n"))
		}
	})

	// Unreadable at startup is no better than absent: the record may hold a
	// full window that nothing here knows of. Once it can be read again,
	// what is left of the first ten minutes still counts as full.
	t.Run("a record unreadable at startup counts the first ten minutes as full", func(t *testing.T) {
		w := newWorld(t)
		healthy := w.c
		w.failing(isRecord, nil)
		logs := w.captureLogs()
		b := w.persistedBrake(3, t0)
		b.reader, b.writer = healthy, healthy
		if b.allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow-time.Second)).ok {
			t.Errorf("a teardown was allowed in the first ten minutes after a start at which the record could not be read")
		}
		if !b.allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow)).ok {
			t.Errorf("still refused after the first ten minutes, with the record readable")
		}
		if !strings.Contains(strings.Join(*logs, "\n"), "could not read the teardown brake's record") {
			t.Errorf("nothing in the log says the record could not be read at startup:\n%s", strings.Join(*logs, "\n"))
		}
	})

	t.Run("a record read at startup is used at once", func(t *testing.T) {
		w := newWorld(t)
		w.persistedBrake(3, t0).allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow))
		b := w.persistedBrake(3, t0.Add(time.Hour))
		if !b.allow(w.ctx, brakeTeardowns, "b-mesh", t0.Add(time.Hour)).ok {
			t.Errorf("with its record read at startup, the brake still refused for the first ten minutes")
		}
	})

	t.Run("the record cannot be read", func(t *testing.T) {
		w := newWorld(t)
		w.persistedBrake(3, t0).allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow))
		b := w.persistedBrake(3, t0.Add(time.Hour))
		w.failing(isRecord, nil)
		b.reader, b.writer = w.c, w.c
		logs := w.captureLogs()
		v := b.allow(w.ctx, brakeTeardowns, "b-mesh", t0.Add(time.Hour))
		if v.ok {
			t.Errorf("a teardown was allowed although the brake's record could not be read")
		}
		if v.err == nil || !strings.Contains(strings.Join(*logs, "\n"), "refusing") {
			t.Errorf("the refusal does not say the record could not be read: %v\n%s", v.err, strings.Join(*logs, "\n"))
		}
	})

	// Unreadable is not absent: a record that may be there, and full, is
	// not to be written over as though it were not.
	t.Run("the record cannot be read, and there may be none", func(t *testing.T) {
		w := newWorld(t)
		b := w.persistedBrake(3, t0)
		w.failing(isRecord, nil)
		b.reader, b.writer = w.c, w.c
		if b.allow(w.ctx, brakeTeardowns, "b-mesh", t0.Add(time.Hour)).ok {
			t.Errorf("a teardown was allowed although the brake's record could not be read")
		}
		if w.brakeRecord() != nil {
			t.Errorf("a record was written although the one there could not be read")
		}
	})

	t.Run("the record cannot be written", func(t *testing.T) {
		w := newWorld(t)
		w.persistedBrake(3, t0).allow(w.ctx, brakeTeardowns, "a-mesh", t0.Add(teardownWindow))
		b := w.persistedBrake(3, t0.Add(time.Hour))
		w.c = interceptor.NewClient(w.c, interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if obj.GetName() == BrakeRecordName {
					return errAPIServer
				}
				return c.Update(ctx, obj, opts...)
			},
		})
		b.writer = w.c
		if b.allow(w.ctx, brakeTeardowns, "b-mesh", t0.Add(time.Hour)).ok {
			t.Errorf("a teardown was allowed although it could not be recorded")
		}
		// Nor is it counted as allowed: once the record can be written it goes.
		b.writer = w.admin
		if !b.allow(w.ctx, brakeTeardowns, "b-mesh", t0.Add(time.Hour+time.Minute)).ok {
			t.Errorf("refused once the record could be written again")
		}
	})
}

// writeBrakeRecord puts a record in the cluster as a person or another
// operator might have left it.
func (w *world) writeBrakeRecord(kind brakeKind, entries map[string]time.Time) {
	w.t.Helper()
	raw, err := json.Marshal(entries)
	if err != nil {
		w.t.Fatal(err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: BrakeRecordName, Namespace: w.cfg.Namespace},
		Data:       map[string]string{string(kind): string(raw)},
	}
	if err := w.admin.Create(w.ctx, cm); err != nil {
		w.t.Fatal(err)
	}
}

// An entry dated after now is not something the brake allowed: its clock
// was not this one, or a person wrote it. Counted, it was never pruned, and
// it held every teardown until its date came, with a log blaming the limit.
// One more than two minutes ahead is dropped, said, and left out of the
// record when it is next written; one a little ahead is clock skew between
// replicas and still counts.
func TestTeardownBrakeIgnoresEntriesFromTheFuture(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

	t.Run("far ahead", func(t *testing.T) {
		w := newWorld(t)
		w.writeBrakeRecord(brakeTeardowns, map[string]time.Time{"x-mesh": t0.Add(365 * 24 * time.Hour)})
		logs := w.captureLogs()
		b := w.persistedBrake(1, t0)
		for i, d := range []time.Duration{time.Minute, time.Hour} {
			name := fmt.Sprintf("y%d-mesh", i)
			if v := b.allow(w.ctx, brakeTeardowns, name, t0.Add(d)); !v.ok {
				t.Errorf("%v later, %s was refused because of an entry dated a year ahead: %s", d, name, v.why)
			}
		}
		said := 0
		for _, line := range *logs {
			if strings.Contains(line, "x-mesh") && strings.Contains(line, BrakeRecordName) && strings.Contains(line, `"error"`) {
				said++
			}
		}
		if said != 1 {
			t.Errorf("%d error lines name the record and the entry, want one:\n%s", said, strings.Join(*logs, "\n"))
		}
		var kept map[string]time.Time
		if err := json.Unmarshal([]byte(w.brakeRecord().Data[string(brakeTeardowns)]), &kept); err != nil {
			t.Fatal(err)
		}
		if _, ok := kept["x-mesh"]; ok {
			t.Errorf("the record was written with the future entry still in it: %v", kept)
		}
	})

	t.Run("a little ahead", func(t *testing.T) {
		w := newWorld(t)
		w.writeBrakeRecord(brakeTeardowns, map[string]time.Time{"x-mesh": t0.Add(time.Minute)})
		b := w.persistedBrake(1, t0)
		if b.allow(w.ctx, brakeTeardowns, "y-mesh", t0).ok {
			t.Errorf("an entry a minute ahead, as another replica's clock may be, was not counted")
		}
	})
}

// A wrong NODE_TAGS would retag every node at once and change what each
// may reach on the tailnet. One node is retagged in any ten minutes, and
// the rest wait their turn, said in the log.
func TestRetagsAreBrakedToOneNodeAWindow(t *testing.T) {
	w, now, routes := fourRoutes(t, 2)
	for _, r := range routes {
		w.mustReconcile(r)
	}
	logs := w.captureLogs()
	w.cfg.Tags = []string{"tag:web"}

	for _, r := range routes {
		w.mustReconcile(r)
	}
	if len(w.hs.tagged) != 1 {
		t.Fatalf("retagged %v in one pass, want one node", w.hs.tagged)
	}
	held := 0
	for _, line := range *logs {
		if strings.Contains(line, "retag held") {
			held++
		}
	}
	if held != 3 {
		t.Errorf("%d lines say a retag was held, want one for each of the three:\n%s", held, strings.Join(*logs, "\n"))
	}
	*now = now.Add(5 * time.Minute)
	for _, r := range routes {
		w.mustReconcile(r)
	}
	if len(w.hs.tagged) != 1 {
		t.Errorf("retagged %v within the window, want still one", w.hs.tagged)
	}
	for i := 0; i < 3; i++ {
		*now = now.Add(teardownWindow)
		for _, r := range routes {
			w.mustReconcile(r)
		}
	}
	if len(w.hs.tagged) != 4 {
		t.Errorf("retagged %v after four windows, want each node once", w.hs.tagged)
	}
	w.noDenials()
}

// A listing that is wrong about every proxy at once would have every key
// replaced at once. At most MAX_TEARDOWNS keys are replaced in a window.
func TestKeyRenewalsAreBraked(t *testing.T) {
	a := exposedIngress("a", nil, "a.example.com")
	b := exposedIngress("b", nil, "b.example.com")
	w, now := braked(t, 1, a, b)
	w.mustReconcile(a)
	w.mustReconcile(b)
	for i := range w.hs.keys {
		w.hs.keys[i].Used = true
	}
	w.hs.nodes = []headscale.Node{handBuilt("9", "other", "other")}
	logs := w.captureLogs()

	w.mustReconcile(a)
	w.mustReconcile(b)
	if len(w.hs.keys) != 3 {
		t.Fatalf("%d keys in all after one pass, want one replacement", len(w.hs.keys))
	}
	if !strings.Contains(strings.Join(*logs, "\n"), "renewal held") {
		t.Errorf("nothing says the second renewal was held:\n%s", strings.Join(*logs, "\n"))
	}
	*now = now.Add(teardownWindow)
	w.mustReconcile(a)
	w.mustReconcile(b)
	if len(w.hs.keys) != 4 {
		t.Errorf("%d keys in all after the window, want both proxies renewed", len(w.hs.keys))
	}
	w.noDenials()
}

// The reaper is one pass over everything, which is exactly where a wrong
// conclusion would otherwise act on every proxy at once.
func TestReaperPassIsBraked(t *testing.T) {
	w, _, routes := fourRoutes(t, 2)
	keeper := exposedIngress("keeper", nil, "keeper.example.com")
	if err := w.admin.Create(w.ctx, keeper); err != nil {
		t.Fatal(err)
	}
	w.mustReconcile(keeper)
	for _, r := range routes {
		w.vanish(r)
	}
	// And a node nothing records, which REAP_UNRECORDED would remove.
	w.hs.nodes = append(w.hs.nodes, keyed("9", "stray", "77", false, "tag:svc"))
	logs := w.captureLogs()

	l := w.reap(&Reaper{ReapUnrecorded: true})

	if got := w.proxiesLeft("gitlab", "grafana", "nas", "wiki"); len(got) != 2 {
		t.Errorf("proxies left = %v, want two of the four orphans held back", got)
	}
	if len(w.hs.deleted) != 2 || !w.hs.hasNode("9") {
		t.Errorf("deleted nodes %v; want two orphans' nodes and nothing else in this window", w.hs.deleted)
	}
	if len(l.matching("left for a later pass", "MAX_TEARDOWNS")) != 3 {
		t.Errorf("want each of the two proxies and the node held to be reported:%s", l.dump())
	}
	said := 0
	for _, line := range *logs {
		if strings.Contains(line, "teardown limit reached") {
			said++
		}
	}
	if said == 0 {
		t.Errorf("no error naming the limit was logged")
	}
	w.noDenials()
}
