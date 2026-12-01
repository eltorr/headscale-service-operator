// Holding back what cannot be taken back.
//
// The operator's API key can delete or retag any node on the tailnet, and a
// wrong setting -- a GATEWAY_NAME that matches nothing, say -- makes every
// proxy look unwanted at once. Two things stand between a mistake like that
// and the tailnet.
//
// DRY_RUN: nothing destructive or identity-changing happens anywhere. No
// node is deleted or retagged, no pre-auth key expired, no proxy object
// deleted, no node state wiped, no key replaced, no proxy relabelled for
// another parent. Each such decision is logged in one line beginning
// "dry run: would ", with what and why, so a person can read what a real
// run would do before allowing it. What only adds is still done, because
// without it there would be nothing to observe: a newly exposed parent gets
// its key and its proxy, a key id found by backfill is recorded, a node's
// tags are recorded as found, and the status annotation is written.
//
// MAX_TEARDOWNS: the teardown brake. However the decision was reached, no
// more than that many proxies are torn down in ten minutes, and no more than
// that many keys replaced; no more than one node is retagged. The rest wait,
// loudly, which turns "all four proxies gone" into "one gone, and an error
// in the log naming the setting". What it allowed is kept in the cluster,
// so a restart does not start the count again.
//
// The checks sit where the decisions are made (releaseProxies,
// renewDeadAuthKey, syncTags, standingOf, the reaper), because only there
// is the reason known. Underneath them every headscale call goes through
// guardAPI, which refuses the three calls that change the tailnet while
// DRY_RUN is on, so a path that forgot to ask fails safe instead of acting.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// ReasonTeardownsHeld is the Event reason on a parent whose proxy was not
// torn down because the limit on teardowns was reached.
const ReasonTeardownsHeld = "TeardownsHeld"

// heldError is returned in place of doing something that DRY_RUN or the
// teardown brake holds back. It is an error so that every caller already
// does the right thing with it: a finalizer keeps its finalizer and asks
// again later. It is its own type so that they can say so calmly rather
// than log a failure.
type heldError struct {
	why string
	// dryRun tells the two apart: a dry run ends when a person turns it off,
	// the brake when its window has passed.
	dryRun bool
}

func (e *heldError) Error() string { return e.why }

func heldByDryRun(format string, args ...any) error {
	return &heldError{why: "dry run: " + fmt.Sprintf(format, args...), dryRun: true}
}

// isHeld reports whether err says something was held back rather than
// attempted and failed.
func isHeld(err error) bool {
	var h *heldError
	return errors.As(err, &h)
}

func isDryRunHeld(err error) bool {
	var h *heldError
	return errors.As(err, &h) && h.dryRun
}

// wouldDo logs one decision a dry run did not carry out. Every such line
// begins "dry run: would ", so they can be read off a log with one filter.
func wouldDo(ctx context.Context, what string, kv ...any) {
	log.FromContext(ctx).Info("dry run: would "+what, kv...)
}

// cleanupRetry is what a parent's teardown returns when releasing its
// proxies did not complete: the finalizer stays and the parent is looked at
// again. A stuck finalizer strands the object in Terminating, so this never
// blocks and never returns the error.
func cleanupRetry(l logr.Logger, cfg Config, err error) ctrl.Result {
	switch {
	case isDryRunHeld(err):
		// Already said, in "dry run: would" lines. It stays this way until
		// DRY_RUN is turned off, so there is no hurry to look again.
		l.Info("teardown not carried out because DRY_RUN is on; the object keeps its finalizer until it is turned off", "held", err.Error())
		return ctrl.Result{RequeueAfter: heldRetry(cfg)}
	case isHeld(err):
		l.Info("teardown held; the object keeps its finalizer and is looked at again shortly", "held", err.Error())
	default:
		l.Error(err, "cleaning up; will retry")
	}
	return ctrl.Result{RequeueAfter: time.Minute}
}

// heldRetry is when to look again at something held back: a dry run lasts
// until a person ends it, the brake a few minutes.
func heldRetry(cfg Config) time.Duration {
	if cfg.DryRun && cfg.ResyncInterval > 0 {
		return cfg.ResyncInterval
	}
	return time.Minute
}

// releaseFailed reports a release that a live parent's reconcile could not
// complete, and whether to look again soon. A dry run is not looked at
// again early: nothing changes until a person turns it off.
func releaseFailed(l logr.Logger, err error, what string) (retrySoon bool) {
	switch {
	case isDryRunHeld(err):
		return false
	case isHeld(err):
		l.Info(what+": held; will look again shortly", "held", err.Error())
	default:
		l.Error(err, what+"; will retry")
	}
	return true
}

// guardAPI is the headscale API as the operator may use it under cfg. With
// DRY_RUN on, the three calls that change the tailnet are refused here,
// whoever makes them.
func guardAPI(cfg Config, hs headscale.API) headscale.API {
	if !cfg.DryRun {
		return hs
	}
	return dryRunAPI{hs}
}

type dryRunAPI struct{ headscale.API }

func (d dryRunAPI) DeleteNode(ctx context.Context, id string) error {
	wouldDo(ctx, "delete a headscale node; DRY_RUN is on, so the request was not sent", "nodeID", id)
	return heldByDryRun("node %s was not deleted", id)
}

func (d dryRunAPI) SetTags(ctx context.Context, id string, tags []string) error {
	wouldDo(ctx, "set a headscale node's tags; DRY_RUN is on, so the request was not sent", "nodeID", id, "tags", tags)
	return heldByDryRun("the tags of node %s were not set", id)
}

func (d dryRunAPI) ExpirePreAuthKey(ctx context.Context, id string) error {
	wouldDo(ctx, "expire a pre-auth key; DRY_RUN is on, so the request was not sent", "keyID", id)
	return heldByDryRun("pre-auth key %s was not expired", id)
}

// withdrawMinted expires a key this process minted a moment ago and will
// not use. A dry run holds back what would change the tailnet as it stands;
// a key minted in the same call was never part of that, and leaving it valid
// for a day is the change. Minting for a new proxy stays open to a dry run,
// so taking the key back has to as well.
func (d dryRunAPI) withdrawMinted(ctx context.Context, id string) error {
	return d.API.ExpirePreAuthKey(ctx, id)
}

// wipeNodeState empties a proxy's state Secret, its node identity, for a
// key replacement. It is the one place that does, and it refuses under
// DRY_RUN whoever asks. A key that lapsed unused is replaced without any
// call guardAPI refuses (there is nothing to expire), so without this the
// check in renewDeadAuthKey would be all that kept a dry run from wiping
// the proxy and re-keying it.
//
// The Secret is emptied rather than deleted: the proxy's Role names it, and
// the proxy may not create it.
func wipeNodeState(ctx context.Context, c client.Client, cfg Config, spec proxySpec) error {
	if cfg.DryRun {
		wouldDo(ctx, "empty a proxy's node state for a replacement key; DRY_RUN is on, so it was left as it is", "proxy", spec.name, "secret", spec.stateSecretName())
		return heldByDryRun("the node state of proxy %s was not emptied", spec.name)
	}
	var state corev1.Secret
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: spec.stateSecretName()}, &state)
	switch {
	case apierrors.IsNotFound(err):
		// ensureProxyIdentity puts an empty one back.
		return nil
	case err != nil:
		return err
	case len(state.Data) == 0:
		return nil
	}
	if err := refuseForeign(&state); err != nil {
		return err
	}
	state.Data = nil
	if err := c.Update(ctx, &state); err != nil {
		return fmt.Errorf("clearing state secret: %w", err)
	}
	return nil
}

// mintReplacementKey mints the key that replaces a dead one in an existing
// proxy's Secret, and refuses under DRY_RUN whoever asks. Minting stays open
// to a dry run for a proxy that is new, which has nothing to replace.
func mintReplacementKey(ctx context.Context, hs headscale.API, cfg Config, spec proxySpec, tags []string) (*headscale.PreAuthKey, error) {
	if cfg.DryRun {
		wouldDo(ctx, "mint a pre-auth key to replace a running proxy's; DRY_RUN is on, so none was minted", "proxy", spec.name, "tags", tags)
		return nil, heldByDryRun("no replacement key was minted for proxy %s", spec.name)
	}
	return mintKey(ctx, hs, cfg, tags)
}

// teardownWindow is the stretch of time MAX_TEARDOWNS counts over.
const teardownWindow = 10 * time.Minute

// brakeKind is one of the things the brake counts, each on its own.
type brakeKind string

const (
	// brakeTeardowns is proxies torn down and nodes removed: MAX_TEARDOWNS.
	brakeTeardowns brakeKind = "teardowns"
	// brakeRenewals is proxies whose pre-auth key is replaced, which empties
	// their node state and restarts them: MAX_TEARDOWNS too, counted apart.
	// The evidence a key is dead is a set of answers from headscale, and an
	// answer that is wrong about one proxy is likely wrong about them all.
	brakeRenewals brakeKind = "renewals"
	// brakeRetags is nodes whose tags are set, at most one in a window. A
	// node's tags are what the policy grants by, so a wrong NODE_TAGS would
	// otherwise change every node's place in the ACLs in one pass.
	brakeRetags brakeKind = "retags"
)

// BrakeRecordName is the ConfigMap, in the proxy namespace, where the brake
// keeps what it has allowed, so that a restart does not forget it.
const BrakeRecordName = "headscale-operator-teardowns"

// TeardownBrake limits how many proxies are torn down in teardownWindow,
// across every controller and the reaper, and with them how many keys are
// replaced and nodes retagged. One is shared by all of them: the mistake it
// exists for shows up as many parents each releasing one proxy.
//
// What it has allowed is kept in a ConfigMap (BrakeRecordName) as well as
// in memory. Kept only in memory, every restart of the operator -- a crash
// loop included -- allowed MAX_TEARDOWNS more at once, which is no limit at
// all. The record is read before each decision and written before anything
// it allows is done. When it cannot be read or written the brake refuses:
// it can no longer say how many were allowed, and a refusal is retried
// where a removal cannot be taken back. When it could not be read at
// startup, or did not exist, nothing tells what the last ten minutes held,
// so they are counted as full: for the first window nothing is allowed.
type TeardownBrake struct {
	max int

	// reader reads the record past any cache, which would trail the
	// brake's own writes; writer writes it. Both nil for a brake kept in
	// memory only.
	reader    client.Reader
	writer    client.Client
	namespace string
	// blindUntil is the end of the first window after a start at which the
	// record could not be read.
	blindUntil time.Time

	mu sync.Mutex
	// began is when each change was first allowed, by kind and then by the
	// proxy (or node) it is for. A teardown that fails half-way is retried
	// under the same name and is still one teardown.
	began map[brakeKind]map[string]time.Time
	// said is when a refusal was last logged, by kind and name, so that a
	// parent asking again every minute does not fill the log.
	said map[string]time.Time
	// futures is the record's entries already said to be dated in the
	// future: the record keeps them until it is next written, and it is
	// read before every decision.
	futures map[string]bool
}

// NewTeardownBrake allows max teardowns in any ten minutes, and as many key
// replacements, keeping count in memory only. Zero allows none, which is a
// way to run the operator with every removal switched off while it still
// enrols and reports. The operator itself uses NewPersistentTeardownBrake.
func NewTeardownBrake(max int) *TeardownBrake {
	return &TeardownBrake{max: max, began: map[brakeKind]map[string]time.Time{}, said: map[string]time.Time{}, futures: map[string]bool{}}
}

// NewPersistentTeardownBrake is NewTeardownBrake with its record kept in the
// ConfigMap BrakeRecordName in namespace, and read now. reader should not be
// a cache. A record that cannot be read now, or does not exist yet, makes
// the first ten minutes from now count as full.
func NewPersistentTeardownBrake(ctx context.Context, max int, reader client.Reader, writer client.Client, namespace string, now time.Time) *TeardownBrake {
	b := NewTeardownBrake(max)
	b.reader, b.writer, b.namespace = reader, writer, namespace
	l := log.FromContext(ctx).WithValues("record", namespace+"/"+BrakeRecordName)
	_, err := b.load(ctx, now)
	switch {
	case err == nil:
		l.Info("read the teardown brake's record; what it allowed in the last ten minutes still counts")
	case apierrors.IsNotFound(err):
		b.blindUntil = now.Add(teardownWindow)
		l.Info("the teardown brake has no record yet, so nothing says what was torn down, re-keyed or retagged before this start; the first ten minutes count as full and allow none of them. The record is written with the first one allowed",
			"until", b.blindUntil.UTC().Format(time.RFC3339))
	default:
		b.blindUntil = now.Add(teardownWindow)
		l.Error(err, "could not read the teardown brake's record; the first ten minutes count as full, and after that nothing is torn down, re-keyed or retagged until the record can be read",
			"until", b.blindUntil.UTC().Format(time.RFC3339))
	}
	return b
}

func (b *TeardownBrake) limit(kind brakeKind) int {
	if kind == brakeRetags {
		return min(1, b.max)
	}
	return b.max
}

// brakeSkew is how far ahead of this process's clock an entry in the
// brake's record may be dated and still count: another replica's clock, a
// little ahead of this one's.
const brakeSkew = 2 * time.Minute

// load reads the record into began, keeping what is already counted here
// too: a change this process allowed is not forgotten because the record
// was edited. It returns the record, for writing back.
//
// An entry dated later than now and brakeSkew is not something any brake
// allowed: a clock far out, or a hand edit. Counted, it would never age out
// of the window and would refuse every change of its kind until its date
// came, with a log line blaming the limit. It is left out of began, so the
// next write of the record leaves it out too, and said once as an error.
func (b *TeardownBrake) load(ctx context.Context, now time.Time) (*corev1.ConfigMap, error) {
	cm := &corev1.ConfigMap{}
	if err := b.reader.Get(ctx, client.ObjectKey{Namespace: b.namespace, Name: BrakeRecordName}, cm); err != nil {
		return nil, err
	}
	for kind, raw := range cm.Data {
		var seen map[string]time.Time
		if err := json.Unmarshal([]byte(raw), &seen); err != nil {
			return nil, fmt.Errorf("the teardown brake's record has %q that does not read as a list of times: %w", kind, err)
		}
		k := brakeKind(kind)
		if b.began[k] == nil {
			b.began[k] = map[string]time.Time{}
		}
		for name, at := range seen {
			if at.After(now.Add(brakeSkew)) {
				if key := kind + "/" + name + "/" + at.String(); !b.futures[key] {
					b.futures[key] = true
					log.FromContext(ctx).Error(fmt.Errorf("entry %s/%s is dated %s, %s after now", kind, name, at.UTC().Format(time.RFC3339), at.Sub(now).Round(time.Second)),
						"the teardown brake's record has an entry dated in the future, which nothing it allowed can have; it is not counted, and is left out of the record when it is next written. A clock far out, or a hand edit, would put it there",
						"record", b.namespace+"/"+BrakeRecordName, "kind", kind, "entry", name, "dated", at.UTC().Format(time.RFC3339))
				}
				continue
			}
			if have, ok := b.began[k][name]; !ok || at.After(have) {
				b.began[k][name] = at
			}
		}
	}
	return cm, nil
}

// save writes began over the record read as cm, or creates it when cm is
// nil. The write carries cm's resourceVersion, so a record somebody else
// wrote in between is not overwritten: that write fails, and so does the
// decision waiting on it.
func (b *TeardownBrake) save(ctx context.Context, cm *corev1.ConfigMap) error {
	data := map[string]string{}
	for kind, seen := range b.began {
		raw, err := json.Marshal(seen)
		if err != nil {
			return err
		}
		data[string(kind)] = string(raw)
	}
	if cm == nil {
		return b.writer.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      BrakeRecordName,
				Namespace: b.namespace,
				Annotations: map[string]string{
					key("about"): "What the operator's teardown brake allowed in the last ten minutes, so that a restart does not allow MAX_TEARDOWNS more at once. Deleting it makes the next start count its first ten minutes as full.",
				},
			},
			Data: data,
		})
	}
	cm.Data = data
	return b.writer.Update(ctx, cm)
}

// verdict is the brake's answer.
type verdict struct {
	ok bool
	// first is true the first time in a window that this one is refused,
	// which is when to say so.
	first bool
	// why is the reason for a refusal, for the caller's message.
	why string
	// err is set when the refusal is the record failing.
	err error
}

// allow reports whether the change of this kind to name may go ahead now,
// and counts it if so. A nil brake allows everything.
func (b *TeardownBrake) allow(ctx context.Context, kind brakeKind, name string, now time.Time) verdict {
	if b == nil {
		return verdict{ok: true}
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	var record *corev1.ConfigMap
	if b.reader != nil {
		cm, err := b.load(ctx, now)
		switch {
		case err == nil:
			record = cm
		case apierrors.IsNotFound(err):
			// Gone since startup, or never written. What this process
			// allowed is still counted; the start without one is covered by
			// blindUntil.
		default:
			return b.refuse(ctx, kind, name, now, fmt.Sprintf("the brake's record %s/%s could not be read, so how many were allowed recently is not known", b.namespace, BrakeRecordName), err)
		}
	}

	seen := b.began[kind]
	if seen == nil {
		seen = map[string]time.Time{}
		b.began[kind] = seen
	}
	for n, at := range seen {
		if now.Sub(at) >= teardownWindow {
			delete(seen, n)
		}
	}
	if _, going := seen[name]; going {
		return verdict{ok: true}
	}
	switch {
	case now.Before(b.blindUntil):
		return b.refuse(ctx, kind, name, now, fmt.Sprintf("the operator started less than %s ago without a record of what was allowed before, and counts that time as full", teardownWindow), nil)
	case len(seen) >= b.limit(kind):
		return b.refuse(ctx, kind, name, now, fmt.Sprintf("the limit of %d %s in any %s has been reached", b.limit(kind), kind, teardownWindow), nil)
	}
	seen[name] = now
	if b.writer != nil {
		if err := b.save(ctx, record); err != nil {
			delete(seen, name)
			return b.refuse(ctx, kind, name, now, fmt.Sprintf("the brake's record %s/%s could not be written, and nothing is done that is not on record", b.namespace, BrakeRecordName), err)
		}
	}
	delete(b.said, string(kind)+"/"+name)
	return verdict{ok: true}
}

func (b *TeardownBrake) refuse(ctx context.Context, kind brakeKind, name string, now time.Time, why string, err error) verdict {
	key := string(kind) + "/" + name
	at, told := b.said[key]
	first := !told || now.Sub(at) >= teardownWindow
	if first {
		b.said[key] = now
	}
	if err != nil {
		// Said every time: it is not the limit doing its job but the brake
		// unable to, and it lasts only as long as the API server's trouble.
		log.FromContext(ctx).Error(err, "teardown brake: refusing, because its record could not be read or written; nothing is torn down, re-keyed or retagged until it can be",
			"kind", string(kind), "for", name, "record", b.namespace+"/"+BrakeRecordName)
	}
	return verdict{first: first, why: why, err: err}
}

// brakeTeardown asks the brake about one proxy and, when it is refused,
// says so: an error in the log naming the setting, and a Warning on the
// parent when there is one. It returns nil when the teardown may go ahead.
func brakeTeardown(ctx context.Context, cfg Config, proxy, what string, by releaser) error {
	v := cfg.Brake.allow(ctx, brakeTeardowns, proxy, cfg.now())
	if v.ok {
		return nil
	}
	held := &heldError{why: fmt.Sprintf("%s was not torn down: %s (MAX_TEARDOWNS=%d per %s)", what, v.why, cfg.Brake.max, teardownWindow)}
	if v.first {
		log.FromContext(ctx).Error(held, "teardown limit reached; refusing further teardowns until the window has passed. If this many proxies really are meant to go, they will, a few at a time; if not, a setting that decides what is managed (GATEWAY_NAME, INGRESS_CLASS, DEFAULT_EXPOSE) or an annotation is probably wrong. Raise MAX_TEARDOWNS to allow more at once",
			"proxy", proxy, "maxTeardowns", cfg.Brake.max, "window", teardownWindow.String())
		by.warn(ReasonTeardownsHeld, fmt.Sprintf(
			"Not yet removed: %s. The operator holds teardowns back while %s, in case a setting is wrong (MAX_TEARDOWNS). Nothing was deleted for this one; it is retried.",
			what, v.why))
	}
	return held
}

// brakeChange asks the brake about a key replacement or a retag, and says
// once in a window when it is held. It reports whether to go ahead.
func brakeChange(ctx context.Context, cfg Config, kind brakeKind, proxy string, kv ...any) bool {
	v := cfg.Brake.allow(ctx, kind, proxy, cfg.now())
	if v.ok {
		return true
	}
	if v.first {
		what := "key renewal held: no more pre-auth keys are replaced until the window has passed. A listing from headscale that is wrong about every proxy looks the same as every key being dead, so they are replaced a few at a time (MAX_TEARDOWNS per ten minutes); this one is looked at again on its next reconcile"
		if kind == brakeRetags {
			what = "retag held: at most one node is retagged in any ten minutes, so that a wrong NODE_TAGS or tags annotation cannot change every node's place in the ACLs at once; this one is looked at again on its next reconcile"
		}
		log.FromContext(ctx).Info(what, append([]any{"proxy", proxy, "held", v.why}, kv...)...)
	}
	return false
}
