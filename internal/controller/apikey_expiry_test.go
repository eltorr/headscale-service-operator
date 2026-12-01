package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The operator's API key runs out on a date headscale knows. Nothing looked
// at that date, so the first sign of an expired key was every call failing.
// These tests cover saying so beforehand.

// logLine is one line a test logger was given.
type logLine struct {
	// err is set for a line logged as an error.
	err error
	msg string
	kv  []any
}

func (l logLine) String() string {
	var b strings.Builder
	if l.err != nil {
		b.WriteString("ERROR ")
	}
	b.WriteString(l.msg)
	for i := 0; i+1 < len(l.kv); i += 2 {
		fmt.Fprintf(&b, " %v=%v", l.kv[i], l.kv[i+1])
	}
	return b.String()
}

// value returns what a line logged under key, or nil.
func (l logLine) value(key string) any {
	for i := 0; i+1 < len(l.kv); i += 2 {
		if l.kv[i] == key {
			return l.kv[i+1]
		}
	}
	return nil
}

// recLog keeps what it is told, so a test can read the lines a person would.
type recLog struct{ lines []logLine }

func (r *recLog) Info(msg string, kv ...any) { r.lines = append(r.lines, logLine{msg: msg, kv: kv}) }
func (r *recLog) Error(err error, msg string, kv ...any) {
	if err == nil {
		err = errors.New("error")
	}
	r.lines = append(r.lines, logLine{err: err, msg: msg, kv: kv})
}

// matching returns the lines whose text contains every one of parts.
func (r *recLog) matching(parts ...string) []logLine {
	var out []logLine
next:
	for _, l := range r.lines {
		s := l.String()
		for _, p := range parts {
			if !strings.Contains(s, p) {
				continue next
			}
		}
		out = append(out, l)
	}
	return out
}

func (r *recLog) dump() string {
	var b strings.Builder
	for _, l := range r.lines {
		b.WriteString("\n  " + l.String())
	}
	return b.String()
}

// fakeOwnKey answers OwnAPIKeyExpiry.
type fakeOwnKey struct {
	exp   time.Time
	found bool
	err   error
	calls int
}

func (f *fakeOwnKey) OwnAPIKeyExpiry(context.Context) (time.Time, bool, error) {
	f.calls++
	return f.exp, f.found, f.err
}

func expiryWatch(t *testing.T, src *fakeOwnKey) (*APIKeyExpiry, *recLog, *time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	cfg := cleanupCfg()
	cfg.Clock = func() time.Time { return now }
	return &APIKeyExpiry{Source: src, Cfg: cfg}, &recLog{}, &now
}

func TestAPIKeyExpiryIsReportedAtStartup(t *testing.T) {
	src := &fakeOwnKey{found: true}
	a, l, now := expiryWatch(t, src)
	src.exp = now.Add(90 * 24 * time.Hour)

	if !a.check(context.Background(), l) {
		t.Errorf("a successful check asked to be retried early")
	}
	if len(l.lines) != 1 || l.lines[0].err != nil {
		t.Fatalf("want one plain line saying how long the key has left, got:%s", l.dump())
	}
	if got := l.lines[0].value("daysRemaining"); got != 90 {
		t.Errorf("daysRemaining = %v, want 90:%s", got, l.dump())
	}
	if strings.HasPrefix(l.lines[0].msg, "warning:") {
		t.Errorf("a key with 90 days left was reported as a warning:%s", l.dump())
	}

	// A day later nothing has changed that is worth a line.
	*now = now.Add(24 * time.Hour)
	a.check(context.Background(), l)
	if len(l.lines) != 1 {
		t.Errorf("the daily check repeated itself about a key that is far from expiring:%s", l.dump())
	}
}

func TestAPIKeyExpiryWarnsWithinFourteenDays(t *testing.T) {
	src := &fakeOwnKey{found: true}
	a, l, now := expiryWatch(t, src)
	src.exp = now.Add(14*24*time.Hour + time.Hour)

	a.check(context.Background(), l)
	if got := l.matching("warning:"); len(got) != 0 {
		t.Fatalf("warned with more than 14 days left:%s", l.dump())
	}

	// Each day from here the warning is repeated, with the count going down.
	for _, want := range []int{13, 12} {
		*now = now.Add(24 * time.Hour)
		l.lines = nil
		a.check(context.Background(), l)
		got := l.matching("warning:", "expires")
		if len(got) != 1 || got[0].err != nil {
			t.Fatalf("want one warning line with %d days left, got:%s", want, l.dump())
		}
		if d := got[0].value("daysRemaining"); d != want {
			t.Errorf("daysRemaining = %v, want %d", d, want)
		}
		if !strings.Contains(got[0].String(), "headscale apikeys create") {
			t.Errorf("the warning does not say how to replace the key:%s", l.dump())
		}
	}
}

func TestAPIKeyExpiryPassedIsAnErrorLine(t *testing.T) {
	src := &fakeOwnKey{found: true}
	a, l, now := expiryWatch(t, src)
	src.exp = now.Add(-time.Hour)

	a.check(context.Background(), l)
	got := l.matching("expired")
	if len(got) != 1 || got[0].err == nil {
		t.Fatalf("want one error line for a key past its date, got:%s", l.dump())
	}
}

// Headscale lists the key in a form this build cannot match, or not at all.
// That is said once, plainly, and is nobody's emergency.
func TestAPIKeyNotFoundIsSaidOnceAtInfo(t *testing.T) {
	src := &fakeOwnKey{found: false}
	a, l, now := expiryWatch(t, src)

	for i := 0; i < 3; i++ {
		if !a.check(context.Background(), l) {
			t.Errorf("not finding the key was treated as a failure to retry")
		}
		*now = now.Add(24 * time.Hour)
	}
	if len(l.lines) != 1 || l.lines[0].err != nil {
		t.Fatalf("want exactly one info line over three checks, got:%s", l.dump())
	}
}

func TestAPIKeyExpiryCheckFailureIsRetriedSooner(t *testing.T) {
	src := &fakeOwnKey{err: errors.New("dial tcp: connection refused")}
	a, l, _ := expiryWatch(t, src)

	if a.check(context.Background(), l) {
		t.Errorf("a check that could not reach headscale did not ask for an early retry")
	}
	if len(l.lines) != 1 || l.lines[0].err == nil {
		t.Fatalf("want one error line, got:%s", l.dump())
	}

	// A key headscale refuses is the rejected-key report, not a second story.
	rejectedKeyLog = rejectedKeyLimiter{}
	src.err = &headscale.APIError{Status: 401, Method: "GET", Path: "/api/v1/apikey", Message: "Unauthorized"}
	l.lines = nil
	if a.check(context.Background(), l) {
		t.Errorf("a rejected key did not ask for an early retry")
	}
	if got := l.matching("rejected the operator's API key"); len(got) != 1 {
		t.Errorf("want the rejected-key line, got:%s", l.dump())
	}
}

// Whatever is logged, the key is not in it. The source never hands the key
// over, so this pins that the watcher has nothing to leak.
func TestAPIKeyExpiryLinesCarryOnlyDates(t *testing.T) {
	src := &fakeOwnKey{found: true}
	a, l, now := expiryWatch(t, src)
	src.exp = now.Add(3 * 24 * time.Hour)
	a.check(context.Background(), l)
	for _, line := range l.lines {
		for i := 0; i+1 < len(line.kv); i += 2 {
			switch line.kv[i] {
			case "daysRemaining", "expires", "warnWithinDays", "checkedEvery":
			default:
				t.Errorf("unexpected field %v in an expiry line:%s", line.kv[i], l.dump())
			}
		}
	}
}

// A minted key that came back without an id cannot be named to headscale.
func TestMintedKeyWithoutAnIDIsNotSentForExpiry(t *testing.T) {
	hs := &fakeHeadscale{}
	if err := expireMinted(context.Background(), hs, &headscale.PreAuthKey{Key: "hskey-auth-fake"}); err == nil {
		t.Errorf("no error for a key with no id")
	}
	if len(hs.expired) != 0 {
		t.Errorf("sent %v to headscale for a key with no id", hs.expired)
	}
}
