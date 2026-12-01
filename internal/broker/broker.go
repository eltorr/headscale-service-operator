// Package broker stands between the operator and headscale and holds the API
// key in the operator's place.
//
// A headscale API key is full control of a tailnet; 0.29 has no narrower one.
// The operator watches objects that many people write and runs beside the
// proxies, so it is the wrong place for that key. The broker speaks the few
// calls of headscale's API the operator uses, and refuses the rest: whoever
// takes over the operator gets single-use keys under a fixed set of tags, at a
// limited rate, and may remove or retag only the devices that joined with
// them. They cannot read or make an API key, touch the policy, users or routes,
// or reach a device the broker minted no key for.
//
// The caller is known by a short-lived ServiceAccount token made for the
// broker alone (audience), which is also all the operator holds.
package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// Headscale is what the broker asks of headscale.
type Headscale interface {
	GetRaw(ctx context.Context, path string) (json.RawMessage, error)
	GetNode(ctx context.Context, id string) (*headscale.Node, error)
	CreatePreAuthKey(ctx context.Context, user string, tags []string, ttl time.Duration) (*headscale.PreAuthKey, error)
	ExpirePreAuthKey(ctx context.Context, id string) error
	DeleteNode(ctx context.Context, id string) error
	SetTags(ctx context.Context, id string, tags []string) error
}

// Auth says who a bearer token belongs to, or that it belongs to nobody.
type Auth interface {
	Who(ctx context.Context, token string) (user string, ok bool, err error)
}

// Entry is one key on record.
type Entry struct {
	ID string
	// Minted is when it was put on record.
	Minted time.Time
	// Created is when headscale says it made the key. An id alone is not
	// enough: a headscale restored from a backup hands ids out again.
	Created time.Time
}

// Record is the keys the broker has minted. It outlives the broker, and is all
// that tells its devices from everybody else's.
type Record interface {
	Get(ctx context.Context, keyID string) (Entry, bool, error)
	Add(ctx context.Context, e Entry) error
	All(ctx context.Context) ([]Entry, error)
	Drop(ctx context.Context, keyIDs []string) error
}

// maxRecord is how many keys are kept on record: far more than a tailnet has
// devices, and far less than fits.
const maxRecord = 5000

// Settings are the broker's, never a request's.
type Settings struct {
	// Caller is the one user name that may ask.
	Caller string
	// User is the headscale user keys are minted under, by its numeric id: a
	// name or an address is one somebody else may come to have.
	User string
	// Roles are what a device may be. A key carries the tags of one of them,
	// and a device stays what it was made.
	Roles []Role
	// Now is the clock, for tests.
	Now func() time.Time
	// MaxTTL is the longest a key may stay unused.
	MaxTTL time.Duration
	// How many of each the broker does in its window, whoever asks.
	MintsPerHour, RemovalsPerTenMinutes, RetagsPerTenMinutes int
}

// Role is a set of tags that go together: all of Required, and any of
// Optional. Tags that each are harmless may not be so on one device.
type Role struct{ Required, Optional []string }

// ParseRoles reads roles separated by semicolons, each a list of tags
// separated by commas, a tag ending in "?" optional: "tag:svc;tag:vm,tag:ssh?".
func ParseRoles(setting string) ([]Role, error) {
	var out []Role
	for _, part := range strings.Split(setting, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		var r Role
		for _, t := range strings.Split(part, ",") {
			t, optional := strings.CutSuffix(strings.TrimSpace(t), "?")
			if !tagRE.MatchString(t) {
				return nil, fmt.Errorf("%q is not a tag", t)
			}
			if optional {
				r.Optional = append(r.Optional, t)
			} else {
				r.Required = append(r.Required, t)
			}
		}
		if len(r.Required) == 0 {
			return nil, fmt.Errorf("the role %q has no tag a device always carries", part)
		}
		for _, o := range out {
			if overlap(r, o) {
				return nil, fmt.Errorf("the role %q can be the same tags as another; a device has one role", part)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// overlap is whether some set of tags is both roles: each has room for all the
// other requires.
func overlap(a, b Role) bool {
	fits := func(a, b Role) bool {
		for _, t := range a.Required {
			if !slices.Contains(b.Required, t) && !slices.Contains(b.Optional, t) {
				return false
			}
		}
		return true
	}
	return fits(a, b) && fits(b, a)
}

func (r Role) is(tags []string) bool {
	have := map[string]bool{}
	for _, t := range tags {
		if have[t] || !slices.Contains(r.Required, t) && !slices.Contains(r.Optional, t) {
			return false
		}
		have[t] = true
	}
	for _, t := range r.Required {
		if !have[t] {
			return false
		}
	}
	return true
}

// role is the index of the role tags are, or an error.
func (b *Broker) role(tags []string) (int, error) {
	for i, r := range b.set.Roles {
		if r.is(tags) {
			return i, nil
		}
	}
	return 0, no("the tags %.200q are not those of a device this broker makes", tags)
}

// maxRequest is far above any request the operator sends.
const maxRequest = 16 << 10

type Broker struct {
	hs   Headscale
	auth Auth
	rec  Record
	set  Settings
	log  logr.Logger

	// reads caps what is asked of headscale at once, and all what is answered
	// at once, whoever asks.
	reads, all chan struct{}

	// writes are one at a time: a check and the act it allows are then not
	// interleaved with another's.
	mu sync.Mutex
	// gone is what the last Prune saw without a device.
	gone    map[string]bool
	mints   window
	removes window
	retags  window
	// pace is on everything the caller asks, reads too.
	pace *rate.Limiter
}

func New(ctx context.Context, hs Headscale, auth Auth, rec Record, set Settings, log logr.Logger) (*Broker, error) {
	if set.Now == nil {
		set.Now = time.Now
	}
	b := &Broker{hs: hs, auth: auth, rec: rec, set: set, log: log,
		pace:  rate.NewLimiter(20, 60),
		reads: make(chan struct{}, 4), all: make(chan struct{}, 32),
		mints:   window{max: set.MintsPerHour, per: time.Hour, now: set.Now},
		removes: window{max: set.RemovalsPerTenMinutes, per: 10 * time.Minute, now: set.Now},
		retags:  window{max: set.RetagsPerTenMinutes, per: 10 * time.Minute, now: set.Now}}
	switch {
	case set.Caller == "":
		return nil, errors.New("the caller has to be set")
	case !idRE.MatchString(set.User):
		return nil, fmt.Errorf("the headscale user is %q; want its numeric id", set.User)
	case len(set.Roles) == 0:
		return nil, errors.New("no role is set, so no key could be minted")
	case set.MaxTTL <= 0 || set.MintsPerHour <= 0 || set.RemovalsPerTenMinutes <= 0 || set.RetagsPerTenMinutes <= 0:
		return nil, errors.New("every limit has to be above zero")
	}
	// The limits outlive a restart, which a caller may be able to cause:
	// mints are counted from the record, and the rest start used up.
	es, err := rec.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the record: %w", err)
	}
	now := set.Now()
	for _, e := range es {
		if now.Sub(e.Minted) < time.Hour {
			b.mints.when = append(b.mints.when, e.Minted)
		}
	}
	for range set.RemovalsPerTenMinutes {
		b.removes.when = append(b.removes.when, now)
	}
	for range set.RetagsPerTenMinutes {
		b.retags.when = append(b.retags.when, now)
	}
	return b, nil
}

var (
	tagRE = regexp.MustCompile(`^tag:[a-z][a-z0-9-]{0,49}$`)
	idRE  = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// refusal is an answer of the broker's own. It is never 401 or 403, which the
// operator reads as its credential being rejected.
type refusal struct {
	status int
	msg    string
}

func (r *refusal) Error() string { return r.msg }

func no(format string, a ...any) error {
	return &refusal{http.StatusUnprocessableEntity, fmt.Sprintf(format, a...)}
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	select {
	case b.all <- struct{}{}:
		defer func() { <-b.all }()
	default:
		answer(w, http.StatusServiceUnavailable, errBody("busy"))
		return
	}
	token, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !has || token == "" || len(token) > 8192 {
		w.Header().Set("Connection", "close")
		answer(w, http.StatusUnauthorized, errBody("no token"))
		return
	}
	who, ok, err := b.auth.Who(ctx, token)
	if err != nil {
		b.log.Error(err, "could not ask whose a token is")
		answer(w, http.StatusServiceUnavailable, errBody("could not check the token"))
		return
	}
	if !ok || who != b.set.Caller {
		b.log.Info("refused a caller", "user", who)
		// Its connection is not kept for it.
		w.Header().Set("Connection", "close")
		answer(w, http.StatusUnauthorized, errBody("not a caller of this broker"))
		return
	}
	// headscale is asked no faster than this, whatever is asked: it shares the
	// pod, and has the tailnet to serve.
	if b.pace.Wait(ctx) != nil {
		answer(w, http.StatusServiceUnavailable, errBody("busy"))
		return
	}
	out, err := b.handle(ctx, r)
	if err != nil {
		var ref *refusal
		var api *headscale.APIError
		switch {
		case errors.As(err, &ref):
			b.log.Info("refused", "method", r.Method, "path", short(r.URL.EscapedPath()), "why", ref.msg)
			answer(w, ref.status, errBody(ref.msg))
		case errors.As(err, &api):
			msg := "headscale refused it"
			if api.Status >= 500 {
				msg = "headscale failed"
			}
			b.log.Info("headscale refused", "method", r.Method, "path", short(r.URL.EscapedPath()), "status", api.Status, "message", short(api.Message))
			answer(w, api.Status, errBody(msg))
		default:
			b.log.Error(err, "headscale could not be asked", "method", r.Method, "path", short(r.URL.EscapedPath()))
			answer(w, http.StatusBadGateway, errBody("headscale could not be asked"))
		}
		return
	}
	answer(w, http.StatusOK, out)
}

func short(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func errBody(msg string) []byte {
	b, _ := json.Marshal(map[string]string{"message": msg})
	return b
}

func answer(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body) // #nosec G705 -- marshalled JSON, sent as JSON, to one program
}

// handle is the whole of what may be asked. A path is matched as it was sent:
// one that needed decoding or cleaning up is not one the operator sends.
func (b *Broker) handle(ctx context.Context, r *http.Request) ([]byte, error) {
	path := r.URL.EscapedPath()
	if r.URL.RawQuery != "" || strings.ContainsAny(path, "%") {
		return nil, no("no query and no escapes")
	}
	node, isNode := strings.CutPrefix(path, "/api/v1/node/")
	switch {
	case r.Method == http.MethodGet && (path == "/api/v1/health" || path == "/api/v1/node" || path == "/api/v1/preauthkey"):
		return b.read(ctx, path)
	case r.Method == http.MethodGet && path == "/api/v1/user":
		return b.user(ctx)
	case r.Method == http.MethodGet && path == "/api/v1/apikey":
		// The operator looks for its own key's expiry. It has none here.
		return []byte(`{"apiKeys":[]}`), nil
	case r.Method == http.MethodPost && path == "/api/v1/preauthkey":
		return b.mint(ctx, r)
	case r.Method == http.MethodPost && path == "/api/v1/preauthkey/expire":
		return b.expire(ctx, r)
	case isNode && r.Method == http.MethodGet && idRE.MatchString(node):
		return b.read(ctx, "/api/v1/node/"+node)
	case isNode && r.Method == http.MethodDelete && idRE.MatchString(node):
		return b.remove(ctx, node)
	case isNode && r.Method == http.MethodPost && strings.HasSuffix(node, "/tags") && idRE.MatchString(strings.TrimSuffix(node, "/tags")):
		return b.retag(ctx, strings.TrimSuffix(node, "/tags"), r)
	}
	// Not 404, which the operator reads as "already gone".
	return nil, &refusal{http.StatusNotImplemented, "not something this broker does"}
}

// What the operator reads, and nothing more of what headscale knows: no
// e-mail address but the broker's own user's, no machine keys, no routes.
type (
	keyView struct {
		ID         string    `json:"id"`
		Key        string    `json:"key,omitempty"`
		Reusable   bool      `json:"reusable"`
		Ephemeral  bool      `json:"ephemeral"`
		Used       bool      `json:"used"`
		ACLTags    []string  `json:"aclTags"`
		Expiration time.Time `json:"expiration"`
		CreatedAt  time.Time `json:"createdAt"`
	}
	nodeView struct {
		ID             string   `json:"id"`
		Name           string   `json:"name"`
		GivenName      string   `json:"givenName"`
		IPAddresses    []string `json:"ipAddresses"`
		Online         bool     `json:"online"`
		Tags           []string `json:"tags"`
		PreAuthKey     *keyView `json:"preAuthKey,omitempty"`
		RegisterMethod string   `json:"registerMethod"`
	}
)

// read passes an answer on through the views above. Never from memory: the
// operator reads the same listing twice, on purpose, before it replaces a key.
func (b *Broker) read(ctx context.Context, path string) ([]byte, error) {
	select {
	case b.reads <- struct{}{}:
		defer func() { <-b.reads }()
	case <-ctx.Done():
		return nil, &refusal{http.StatusServiceUnavailable, "busy"}
	}
	raw, err := b.hs.GetRaw(ctx, path)
	if err != nil {
		return nil, err
	}
	var out any
	switch {
	case path == "/api/v1/health":
		return []byte("{}"), nil
	case path == "/api/v1/node":
		v := struct {
			Nodes []nodeView `json:"nodes"`
		}{Nodes: []nodeView{}}
		err = json.Unmarshal(raw, &v)
		for i := range v.Nodes {
			v.Nodes[i].PreAuthKey.mask()
		}
		out = v
	case path == "/api/v1/preauthkey":
		v := struct {
			PreAuthKeys []keyView `json:"preAuthKeys"`
		}{PreAuthKeys: []keyView{}}
		err = json.Unmarshal(raw, &v)
		for i := range v.PreAuthKeys {
			v.PreAuthKeys[i].mask()
		}
		out = v
	default:
		var v struct {
			Node nodeView `json:"node"`
		}
		err = json.Unmarshal(raw, &v)
		v.Node.PreAuthKey.mask()
		out = v
	}
	if err != nil {
		return nil, fmt.Errorf("reading headscale's answer: %w", err)
	}
	return json.Marshal(out)
}

// mask empties a key string that is not shown masked. headscale shows none
// whole in a listing; this is for the release that does.
func (k *keyView) mask() {
	if k != nil && !strings.HasSuffix(k.Key, "***") {
		k.Key = ""
	}
}

// user is the one user keys are minted under, and nobody else.
func (b *Broker) user(ctx context.Context) ([]byte, error) {
	select {
	case b.reads <- struct{}{}:
		defer func() { <-b.reads }()
	case <-ctx.Done():
		return nil, &refusal{http.StatusServiceUnavailable, "busy"}
	}
	raw, err := b.hs.GetRaw(ctx, "/api/v1/user")
	if err != nil {
		return nil, err
	}
	var in, out struct {
		Users []headscale.User `json:"users"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("reading headscale's answer: %w", err)
	}
	out.Users = []headscale.User{}
	for _, u := range in.Users {
		if u.ID == b.set.User {
			out.Users = append(out.Users, u)
		}
	}
	return json.Marshal(out)
}

func body(r *http.Request, into any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	if err != nil || len(raw) > maxRequest {
		return no("the request is too long or could not be read")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// A field the broker does not know is a limit it does not check.
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return no("the request is not one this broker knows")
	}
	if _, err := dec.Token(); err != io.EOF {
		return no("more than one request")
	}
	return nil
}

// turn takes the lock for a write, and gives it back when the caller has
// meanwhile gone: what is not waited for is not done and costs no turn.
func (b *Broker) turn(ctx context.Context) (func(), error) {
	b.mu.Lock()
	if ctx.Err() != nil {
		b.mu.Unlock()
		return nil, &refusal{http.StatusServiceUnavailable, "busy"}
	}
	return b.mu.Unlock, nil
}

func (b *Broker) mint(ctx context.Context, r *http.Request) ([]byte, error) {
	var q struct {
		User       string    `json:"user"`
		Reusable   bool      `json:"reusable"`
		Ephemeral  bool      `json:"ephemeral"`
		ACLTags    []string  `json:"aclTags"`
		Expiration time.Time `json:"expiration"`
	}
	if err := body(r, &q); err != nil {
		return nil, err
	}
	if q.Reusable || q.Ephemeral {
		return nil, no("keys are single-use and their devices stay")
	}
	if _, err := b.role(q.ACLTags); err != nil {
		return nil, err
	}
	ttl := q.Expiration.Sub(b.set.Now())
	if ttl <= 0 || ttl > b.set.MaxTTL+time.Minute {
		return nil, no("a key is valid for at most %s", b.set.MaxTTL)
	}
	asked := time.Now()
	done, err := b.turn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	// What follows may take thirty-five seconds, and a broker being stopped
	// has forty: one that waited long is asked again instead.
	if time.Since(asked) > 4*time.Second {
		return nil, &refusal{http.StatusServiceUnavailable, "busy"}
	}
	// From here to the record nothing the caller does stops it: a mint given
	// up halfway would leave a live key that nobody holds and nothing knows.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancel()
	es, err := b.rec.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the record: %w", err)
	}
	if len(es) >= maxRecord {
		b.log.Error(nil, "the record is full, so no key is minted; keys without a device are dropped from it daily", "onRecord", len(es))
		return nil, &refusal{http.StatusTooManyRequests, "the record is full"}
	}
	if !b.mints.take() {
		return nil, &refusal{http.StatusTooManyRequests, "too many keys in this hour"}
	}
	// The broker's user, whatever the request says.
	key, err := b.hs.CreatePreAuthKey(ctx, b.set.User, q.ACLTags, ttl)
	if err != nil {
		return nil, err
	}
	withdraw := func(why string, cause error) error {
		xerr := errors.New("it has no id")
		if key.ID != "" {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			xerr = b.hs.ExpirePreAuthKey(c, key.ID)
		}
		b.log.Error(errors.Join(cause, xerr), why, "keyID", short(key.ID), "withdrawn", xerr == nil)
		return no("%s", why)
	}
	if key.Reusable || key.Ephemeral || !sameTags(key.ACLTags, q.ACLTags) || !idRE.MatchString(key.ID) || key.Key == "" {
		return nil, withdraw("headscale minted something other than what was asked for", nil)
	}
	// On record before it is out of the broker's hands: a device whose key is
	// not on record can never be removed through here.
	if err := b.rec.Add(ctx, Entry{ID: key.ID, Minted: b.set.Now(), Created: key.CreatedAt}); err != nil {
		return nil, withdraw("the key could not be put on record", err)
	}
	b.log.Info("minted a key", "keyID", key.ID, "tags", q.ACLTags)
	return json.Marshal(map[string]any{"preAuthKey": keyView{ID: key.ID, Key: key.Key, ACLTags: key.ACLTags, Expiration: key.Expiration, CreatedAt: key.CreatedAt}})
}

func sameTags(a, b []string) bool {
	n := map[string]int{}
	for _, t := range a {
		n[t]++
	}
	for _, t := range b {
		n[t]--
	}
	for _, c := range n {
		if c != 0 {
			return false
		}
	}
	return true
}

func (b *Broker) expire(ctx context.Context, r *http.Request) ([]byte, error) {
	var q struct {
		ID string `json:"id"`
	}
	if err := body(r, &q); err != nil {
		return nil, err
	}
	if !idRE.MatchString(q.ID) {
		return nil, no("not a key id")
	}
	done, err := b.turn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	// The record first: a listing is not for the asking with any id.
	if err := b.ours(ctx, q.ID, time.Time{}); err != nil {
		return nil, err
	}
	ks, err := b.keys(ctx)
	if err != nil {
		return nil, err
	}
	k := ks[q.ID]
	if err := b.ours(ctx, q.ID, k.CreatedAt); err != nil {
		return nil, err
	}
	if !k.Expiration.IsZero() && b.set.Now().After(k.Expiration) {
		return []byte("{}"), nil
	}
	if err := b.hs.ExpirePreAuthKey(ctx, q.ID); err != nil {
		return nil, err
	}
	b.log.Info("expired a key", "keyID", q.ID)
	return []byte("{}"), nil
}

// ours is an error unless the key is on record, and made when the record says
// where both are known.
func (b *Broker) ours(ctx context.Context, keyID string, created time.Time) error {
	e, has, err := b.rec.Get(ctx, keyID)
	if err != nil {
		return fmt.Errorf("reading the record: %w", err)
	}
	if !has {
		return no("that key is not one this broker minted")
	}
	if !e.Created.IsZero() && !created.IsZero() && e.Created.Sub(created).Abs() > time.Second {
		return no("a key of that id is on record, made at another time; it is not that key")
	}
	return nil
}

// device is the node with this id, when it is one the broker may touch, and
// its role: it joined with a key on record, single-use, and carries the tags
// of a role. A person's device joined otherwise; one a person has since tagged
// with something more has become more than the operator made.
func (b *Broker) device(ctx context.Context, id string) (*headscale.Node, int, error) {
	n, err := b.hs.GetNode(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if n == nil || n.ID != id {
		return nil, 0, no("headscale answered about another device")
	}
	if n.RegisterMethod != "REGISTER_METHOD_AUTH_KEY" || n.PreAuthKey == nil || n.PreAuthKey.Reusable || n.KeyID() == "" {
		return nil, 0, no("that device did not join with a single-use key")
	}
	if err := b.ours(ctx, n.KeyID(), n.PreAuthKey.CreatedAt); err != nil {
		return nil, 0, err
	}
	role, err := b.role(n.Tags)
	return n, role, err
}

func (b *Broker) remove(ctx context.Context, id string) ([]byte, error) {
	done, err := b.turn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	n, _, err := b.device(ctx, id)
	if err != nil {
		return nil, err
	}
	if !b.removes.take() {
		return nil, &refusal{http.StatusTooManyRequests, "too many devices removed in ten minutes"}
	}
	if err := b.hs.DeleteNode(ctx, id); err != nil {
		return nil, err
	}
	b.log.Info("removed a device", "nodeID", id, "name", n.GivenName, "keyID", n.KeyID())
	return []byte("{}"), nil
}

func (b *Broker) retag(ctx context.Context, id string, r *http.Request) ([]byte, error) {
	var q struct {
		Tags []string `json:"tags"`
	}
	if err := body(r, &q); err != nil {
		return nil, err
	}
	to, err := b.role(q.Tags)
	if err != nil {
		return nil, err
	}
	done, err := b.turn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	n, is, err := b.device(ctx, id)
	if err != nil {
		return nil, err
	}
	if is != to {
		return nil, no("a device stays in the role it was made for")
	}
	if sameTags(n.Tags, q.Tags) {
		// Not headscale's to be told: it would tell every device.
		return []byte("{}"), nil
	}
	// Taking a tag off only takes access away, and SSH off must not wait.
	less := true
	for _, t := range q.Tags {
		less = less && slices.Contains(n.Tags, t)
	}
	if !less && !b.retags.take() {
		return nil, &refusal{http.StatusTooManyRequests, "too many devices retagged in ten minutes"}
	}
	if err := b.hs.SetTags(ctx, id, q.Tags); err != nil {
		return nil, err
	}
	b.log.Info("retagged a device", "nodeID", id, "name", n.GivenName, "from", n.Tags, "to", q.Tags)
	return []byte("{}"), nil
}

// window allows max in any stretch of per. What it allowed is forgotten with
// the process: the limit is on a caller, who cannot restart the broker.
type window struct {
	max  int
	per  time.Duration
	when []time.Time
	now  func() time.Time
}

func (w *window) take() bool {
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	keep := w.when[:0]
	for _, t := range w.when {
		if now.Sub(t) < w.per {
			keep = append(keep, t)
		}
	}
	w.when = keep
	if len(w.when) >= w.max {
		return false
	}
	w.when = append(w.when, now)
	return true
}

// keys is every key headscale lists, by id.
func (b *Broker) keys(ctx context.Context) (map[string]keyView, error) {
	raw, err := b.hs.GetRaw(ctx, "/api/v1/preauthkey")
	if err != nil {
		return nil, err
	}
	var v struct {
		PreAuthKeys []keyView `json:"preAuthKeys"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("reading headscale's answer: %w", err)
	}
	out := map[string]keyView{}
	for _, k := range v.PreAuthKeys {
		out[k.ID] = k
	}
	return out, nil
}

// Adopt puts keys minted before the broker was there on record: the owner's
// word, given in a setting, that their devices are the operator's. Only keys
// headscale lists, and only single-use ones.
func (b *Broker) Adopt(ctx context.Context, setting string) (int, error) {
	ids := []string{}
	for _, id := range strings.Split(setting, ",") {
		if id = strings.TrimSpace(id); id != "" {
			if !idRE.MatchString(id) {
				b.log.Error(nil, "ADOPT_KEY_IDS holds something that is not a key id; it is passed over", "value", short(id))
				continue
			}
			ids = append(ids, id)
		}
	}
	es, err := b.rec.All(ctx)
	if err != nil {
		return 0, err
	}
	for _, e := range es {
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == e.ID })
	}
	if len(ids) == 0 {
		return 0, nil
	}
	ks, err := b.keys(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		k, listed := ks[id]
		if !listed {
			// Dropped since, with its device. The setting may outlive it.
			b.log.Info("not adopted: headscale lists no such key", "keyID", id)
			continue
		}
		if k.Reusable {
			b.log.Error(nil, "not adopted: devices on a shared key are not the operator's", "keyID", id)
			continue
		}
		// Long ago, as far as the limit on mints goes.
		if err := b.rec.Add(ctx, Entry{ID: id, Minted: time.Unix(0, 0).UTC(), Created: k.CreatedAt}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Prune drops keys that can no longer have a device: none has joined with
// them, and headscale has them no more or will not take them.
func (b *Broker) Prune(ctx context.Context) (int, error) {
	done, err := b.turn(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	es, err := b.rec.All(ctx)
	if err != nil || len(es) == 0 {
		return 0, err
	}
	ks, err := b.keys(ctx)
	if err != nil {
		return 0, err
	}
	raw, err := b.hs.GetRaw(ctx, "/api/v1/node")
	if err != nil {
		return 0, err
	}
	var v struct {
		Nodes []nodeView `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, fmt.Errorf("reading headscale's answer: %w", err)
	}
	joined := map[string]bool{}
	for _, n := range v.Nodes {
		if n.PreAuthKey != nil {
			joined[n.PreAuthKey.ID] = true
		}
	}
	// A listing in which nothing joined with any key is not believed as to
	// who has joined: it would put every device out of reach. A key headscale
	// itself shows as unused and over has no device whatever is listed.
	believed := len(joined) > 0 && len(ks) > 0
	now := b.set.Now()
	var drop []string
	gone := map[string]bool{}
	for _, e := range es {
		k, listed := ks[e.ID]
		// A day's grace past the key's end, for a device joining as it lapses.
		over := listed && !k.Expiration.IsZero() && now.After(k.Expiration.Add(24*time.Hour))
		switch {
		case joined[e.ID] || now.Sub(e.Minted) <= 48*time.Hour:
		case over && !k.Used:
			drop = append(drop, e.ID)
		case believed && (over || !listed):
			// Seen so twice, a day apart, before it is dropped.
			gone[e.ID] = true
			if b.gone[e.ID] {
				drop = append(drop, e.ID)
			}
		}
	}
	b.gone = gone
	if !believed {
		b.log.Error(nil, "headscale lists no key, or no device that joined with one; only keys it shows unused and over are dropped from the record")
	}
	if len(drop) == 0 {
		return 0, nil
	}
	b.log.Info("dropping keys that have no device and can get none", "keyIDs", drop)
	return len(drop), b.rec.Drop(ctx, drop)
}
