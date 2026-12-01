// Saying so before the operator's API key runs out.
//
// A rejected key is reported once it is rejected (apikey.go). By then every
// mint and every cleanup has already stopped. The date is known in advance:
// headscale lists each API key with its expiry, and the operator can tell
// which entry is its own. So it looks once at startup and once a day after,
// and says how long is left while there is still time to do something.
package controller

import (
	"context"
	"errors"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

const (
	// apiKeyWarnWithin is how long before the expiry the daily line turns
	// into a warning. Two weeks is long enough to be seen by somebody who
	// reads the log weekly.
	apiKeyWarnWithin = 14 * 24 * time.Hour
	// apiKeyCheckInterval is how often the expiry is read. The date moves
	// only when the key is replaced, and a day is the unit it is counted in.
	apiKeyCheckInterval = 24 * time.Hour
	// apiKeyRetryInterval is the wait after a check that got no answer, so
	// a headscale that was down when the operator started does not cost a
	// whole day of not knowing.
	apiKeyRetryInterval = 15 * time.Minute
)

var errAPIKeyExpired = errors.New("the operator's headscale API key has expired")

// lineLogger is the part of a logr.Logger the periodic jobs use. It is an
// interface so their tests can read the lines a person would.
type lineLogger interface {
	Info(msg string, keysAndValues ...any)
	Error(err error, msg string, keysAndValues ...any)
}

// ownKeyExpiry is what *headscale.Client offers for this: the expiry of the
// key it is using. The key itself stays inside the client.
type ownKeyExpiry interface {
	OwnAPIKeyExpiry(ctx context.Context) (expiration time.Time, found bool, err error)
}

// APIKeyExpiry reports how long the operator's API key has left.
type APIKeyExpiry struct {
	Source ownKeyExpiry
	Cfg    Config

	// reported is the expiry the plain "valid until" line was last written
	// for, so that line appears at startup and again when the key has been
	// replaced, and not every day in between.
	reported time.Time
	// saidNotFound keeps "not in the list" to one line per process.
	saidNotFound bool
}

// Start satisfies manager.Runnable.
func (a *APIKeyExpiry) Start(ctx context.Context) error {
	l := log.FromContext(ctx).WithName("apikey")
	for {
		wait := apiKeyCheckInterval
		if !a.check(ctx, l) {
			wait = apiKeyRetryInterval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// check reads the expiry once and logs what it means. It returns false when
// headscale gave no answer, for the caller to ask again sooner than a day.
func (a *APIKeyExpiry) check(ctx context.Context, l lineLogger) bool {
	exp, found, err := a.Source.OwnAPIKeyExpiry(ctx)
	if err != nil {
		var ae *headscale.APIError
		if headscale.Unauthorized(err) && errors.As(err, &ae) {
			// Already dead. That has its own line, shared with everything
			// else that meets the same refusal.
			logRejectedKey(l.Error, a.Cfg, ae.Status)
			return false
		}
		l.Error(err, "could not read when the operator's headscale API key expires; no warning can be given before it does until this works. Will look again",
			"checkedEvery", apiKeyRetryInterval.String())
		return false
	}
	if !found || exp.IsZero() {
		if !a.saidNotFound {
			a.saidNotFound = true
			l.Info("the operator's headscale API key was not found, with an expiry, in headscale's list of API keys, so no warning can be given before it runs out. Nothing is wrong with the key; note its expiry yourself (`headscale apikeys list`)")
		}
		return true
	}

	left := exp.Sub(a.Cfg.now())
	// Whole days, rounded down: "0" means it goes today.
	days := int(left / (24 * time.Hour))
	switch {
	case left <= 0:
		l.Error(errAPIKeyExpired,
			"the operator's headscale API key has expired by headscale's own record. Nothing can be minted, retagged or removed from the tailnet until it is replaced. To replace it, "+headscale.RotateHint,
			"expires", exp.UTC().Format(time.RFC3339))
	case left <= apiKeyWarnWithin:
		// logr has no warning level; the line says what it is.
		l.Info("warning: the operator's headscale API key expires soon. When it does, nothing can be minted, retagged or removed from the tailnet, and objects being deleted will wait. To replace it, "+headscale.RotateHint,
			"daysRemaining", days, "expires", exp.UTC().Format(time.RFC3339), "warnWithinDays", int(apiKeyWarnWithin/(24*time.Hour)))
	case !exp.Equal(a.reported):
		l.Info("the operator's headscale API key is valid; its expiry is read daily and reported once it is close",
			"daysRemaining", days, "expires", exp.UTC().Format(time.RFC3339), "warnWithinDays", int(apiKeyWarnWithin/(24*time.Hour)))
	}
	a.reported = exp
	return true
}

// NeedLeaderElection is false: the key is each replica's own to watch, and a
// standby that cannot reach headscale should say so before it is needed.
func (a *APIKeyExpiry) NeedLeaderElection() bool { return false }

var (
	_ manager.Runnable               = &APIKeyExpiry{}
	_ manager.LeaderElectionRunnable = &APIKeyExpiry{}
)
