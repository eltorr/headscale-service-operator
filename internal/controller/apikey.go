// Saying so when headscale rejects the operator's API key.
//
// An API key expires. From then on every call returns 401, and what the
// operator's owner sees is each object failing separately -- mints refused,
// finalizers requeueing, namespaces stuck in Terminating -- with the one
// cause buried in each error. So a rejected key is reported as what it is:
// one log line for the operator, an Event on each parent it holds up, and
// (in cmd/main.go) a failing readiness check.
//
// None of this changes what a reconcile does. A finalizer that cannot reach
// its node still requeues and never blocks or lets go.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// ReasonAPIKeyRejected is the Event reason on a parent whose reconcile was
// held up because headscale would not accept the operator's API key.
const ReasonAPIKeyRejected = "APIKeyRejected"

// rejectedKeyLogInterval is how often the rejected-key line is repeated
// while the key stays dead. Every parent retries against the same key, so
// without a limit the line would bury the log it is meant to explain; with
// no repeat at all, a key left dead for a day would go quiet.
const rejectedKeyLogInterval = 5 * time.Minute

var errAPIKeyRejected = errors.New("headscale rejected the operator's API key")

// rejectedKeyLimiter lets one rejected-key line through per interval.
type rejectedKeyLimiter struct {
	mu   sync.Mutex
	last time.Time
}

func (l *rejectedKeyLimiter) due(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < rejectedKeyLogInterval {
		return false
	}
	l.last = now
	return true
}

// rejectedKeyLog is shared by every controller and the reaper: it is one
// key, and one line about it.
var rejectedKeyLog rejectedKeyLimiter

// logRejectedKey writes the operator-wide line, at most once per interval.
// logError is a logger's Error method.
func logRejectedKey(logError func(err error, msg string, keysAndValues ...any), cfg Config, status int) {
	if !rejectedKeyLog.due(cfg.now()) {
		return
	}
	logError(errAPIKeyRejected,
		"headscale rejected the operator's API key: it has expired or been revoked. Nothing can be minted, retagged or removed from the tailnet, and objects being deleted will wait, until it is replaced. To replace it, "+headscale.RotateHint,
		"status", status, "repeatedEvery", rejectedKeyLogInterval.String())
}

// keyWatch is a headscale.API for the length of one reconcile that notes
// whether any call was refused for the key. It sits in front of the client
// rather than at the places errors are returned because several of those
// places rightly log an error and carry on, and a dead key must not be lost
// that way.
type keyWatch struct {
	api headscale.API
	// status is the HTTP status of the last refusal, 0 for none. One
	// reconcile is one goroutine, so it needs no lock.
	status int
}

func watchAPIKey(api headscale.API) *keyWatch { return &keyWatch{api: api} }

var _ headscale.API = (*keyWatch)(nil)

func (w *keyWatch) note(err error) error {
	if headscale.Unauthorized(err) {
		w.status = 401
		var ae *headscale.APIError
		if errors.As(err, &ae) {
			w.status = ae.Status
		}
	}
	return err
}

// report tells the operator's owner, and whoever owns parent, that the key
// was rejected during this reconcile. It does nothing otherwise.
func (w *keyWatch) report(ctx context.Context, cfg Config, rec record.EventRecorder, parent runtime.Object) {
	if w.status == 0 {
		return
	}
	logRejectedKey(log.FromContext(ctx).Error, cfg, w.status)
	if rec != nil {
		rec.Event(parent, corev1.EventTypeWarning, ReasonAPIKeyRejected, fmt.Sprintf(
			"Headscale rejected the operator's API key (HTTP %d): it has expired or been revoked. Nothing can be minted, retagged or removed from the tailnet for this object until the key is replaced; this is retried. To replace it, %s.",
			w.status, headscale.RotateHint))
	}
}

func (w *keyWatch) Health(ctx context.Context) error { return w.note(w.api.Health(ctx)) }

func (w *keyWatch) CreatePreAuthKey(ctx context.Context, user string, tags []string, ttl time.Duration) (*headscale.PreAuthKey, error) {
	k, err := w.api.CreatePreAuthKey(ctx, user, tags, ttl)
	return k, w.note(err)
}

func (w *keyWatch) ExpirePreAuthKey(ctx context.Context, id string) error {
	return w.note(w.api.ExpirePreAuthKey(ctx, id))
}

func (w *keyWatch) withdrawMinted(ctx context.Context, id string) error {
	return w.note(withdrawMinted(ctx, w.api, id))
}

func (w *keyWatch) FindPreAuthKey(ctx context.Context, id string) (*headscale.PreAuthKey, error) {
	k, err := w.api.FindPreAuthKey(ctx, id)
	return k, w.note(err)
}

func (w *keyWatch) ListNodes(ctx context.Context) ([]headscale.Node, error) {
	n, err := w.api.ListNodes(ctx)
	return n, w.note(err)
}

func (w *keyWatch) GetNode(ctx context.Context, id string) (*headscale.Node, error) {
	n, err := w.api.GetNode(ctx, id)
	return n, w.note(err)
}

func (w *keyWatch) FindNodeByKeyID(ctx context.Context, keyID string) (*headscale.Node, error) {
	n, err := w.api.FindNodeByKeyID(ctx, keyID)
	return n, w.note(err)
}

func (w *keyWatch) FindNodeByName(ctx context.Context, name string) (*headscale.Node, error) {
	n, err := w.api.FindNodeByName(ctx, name)
	return n, w.note(err)
}

func (w *keyWatch) DeleteNode(ctx context.Context, id string) error {
	return w.note(w.api.DeleteNode(ctx, id))
}

func (w *keyWatch) SetTags(ctx context.Context, id string, tags []string) error {
	return w.note(w.api.SetTags(ctx, id, tags))
}
