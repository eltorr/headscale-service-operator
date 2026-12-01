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
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"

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

// Record is the ids of the keys the broker has minted. It outlives the
// broker, and is all that tells its devices from everybody else's.
type Record interface {
	Has(ctx context.Context, keyID string) (bool, error)
	Add(ctx context.Context, keyID string) error
}

// Settings are the broker's, never a request's.
type Settings struct {
	// Caller is the one user name that may ask.
	Caller string
	// User is the headscale user keys are minted under, by name or id.
	User string
	// Tags are all a key may carry and a device be given.
	Tags []string
	// MaxTTL is the longest a key may stay unused.
	MaxTTL time.Duration
	// How many of each the broker does in its window, whoever asks.
	MintsPerHour, RemovalsPerTenMinutes, RetagsPerTenMinutes int
}

// maxRequest is far above any request the operator sends.
const maxRequest = 16 << 10

type Broker struct {
	hs   Headscale
	auth Auth
	rec  Record
	set  Settings
	log  logr.Logger
	tags map[string]bool

	// writes are one at a time: a check and the act it allows are then not
	// interleaved with another's.
	mu      sync.Mutex
	mints   window
	removes window
	retags  window
}

func New(hs Headscale, auth Auth, rec Record, set Settings, log logr.Logger) (*Broker, error) {
	b := &Broker{hs: hs, auth: auth, rec: rec, set: set, log: log, tags: map[string]bool{},
		mints:   window{max: set.MintsPerHour, per: time.Hour},
		removes: window{max: set.RemovalsPerTenMinutes, per: 10 * time.Minute},
		retags:  window{max: set.RetagsPerTenMinutes, per: 10 * time.Minute}}
	for _, t := range set.Tags {
		if !tagRE.MatchString(t) {
			return nil, fmt.Errorf("%q is not a tag", t)
		}
		b.tags[t] = true
	}
	switch {
	case set.Caller == "" || set.User == "":
		return nil, errors.New("the caller and the headscale user have to be set")
	case len(b.tags) == 0:
		return nil, errors.New("no tag may be asked for, so no key could be minted")
	case set.MaxTTL <= 0 || set.MintsPerHour <= 0 || set.RemovalsPerTenMinutes <= 0 || set.RetagsPerTenMinutes <= 0:
		return nil, errors.New("every limit has to be above zero")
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
	token, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !has || token == "" || len(token) > 8192 {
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
		answer(w, http.StatusUnauthorized, errBody("not a caller of this broker"))
		return
	}
	out, err := b.handle(ctx, r)
	if err != nil {
		var ref *refusal
		var api *headscale.APIError
		switch {
		case errors.As(err, &ref):
			b.log.Info("refused", "method", r.Method, "path", r.URL.EscapedPath(), "why", ref.msg)
			answer(w, ref.status, errBody(ref.msg))
		case errors.As(err, &api):
			answer(w, api.Status, errBody(api.Message))
		default:
			b.log.Error(err, "headscale could not be asked", "method", r.Method, "path", r.URL.EscapedPath())
			answer(w, http.StatusBadGateway, errBody("headscale could not be asked"))
		}
		return
	}
	answer(w, http.StatusOK, out)
}

func errBody(msg string) []byte {
	b, _ := json.Marshal(map[string]string{"message": msg})
	return b
}

func answer(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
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
	return nil, &refusal{http.StatusNotFound, "not something this broker does"}
}

// read passes an answer on, without any key string that was not masked.
func (b *Broker) read(ctx context.Context, path string) ([]byte, error) {
	raw, err := b.hs.GetRaw(ctx, path)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("{}"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("reading headscale's answer: %w", err)
	}
	mask(v)
	return json.Marshal(v)
}

// mask empties every "key" that is not shown masked. headscale shows none
// whole in a listing; this is for the release that does.
func mask(v any) {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			mask(e)
		}
	case map[string]any:
		for k, e := range v {
			if s, isString := e.(string); isString && k == "key" && !strings.HasSuffix(s, "***") {
				v[k] = ""
				continue
			}
			mask(e)
		}
	}
}

// user is the one user keys are minted under, and nobody else.
func (b *Broker) user(ctx context.Context) ([]byte, error) {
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
		if u.ID == b.set.User || u.Name == b.set.User || u.Email == b.set.User {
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
	if dec.More() {
		return no("more than one request")
	}
	return nil
}

func (b *Broker) tagsOK(tags []string) error {
	if len(tags) == 0 {
		return no("a device has at least one tag")
	}
	for _, t := range tags {
		if !b.tags[t] {
			return no("the tag %q is not one this broker gives out", t)
		}
	}
	return nil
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
	if err := b.tagsOK(q.ACLTags); err != nil {
		return nil, err
	}
	ttl := time.Until(q.Expiration)
	if ttl <= 0 || ttl > b.set.MaxTTL+time.Minute {
		return nil, no("a key is valid for at most %s", b.set.MaxTTL)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.mints.take() {
		return nil, &refusal{http.StatusTooManyRequests, "too many keys in this hour"}
	}
	// The broker's user, whatever the request says.
	key, err := b.hs.CreatePreAuthKey(ctx, b.set.User, q.ACLTags, ttl)
	if err != nil {
		return nil, err
	}
	withdraw := func(why string, cause error) error {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		xerr := errors.New("it has no id")
		if key.ID != "" {
			xerr = b.hs.ExpirePreAuthKey(c, key.ID)
		}
		b.log.Error(errors.Join(cause, xerr), why, "keyID", key.ID, "withdrawn", xerr == nil)
		return no("%s", why)
	}
	if key.Reusable || !sameTags(key.ACLTags, q.ACLTags) || !idRE.MatchString(key.ID) || key.Key == "" {
		return nil, withdraw("headscale minted something other than what was asked for", nil)
	}
	// On record before it is out of the broker's hands: a device whose key is
	// not on record can never be removed through here.
	if err := b.rec.Add(ctx, key.ID); err != nil {
		return nil, withdraw("the key could not be put on record", err)
	}
	b.log.Info("minted a key", "keyID", key.ID, "tags", q.ACLTags)
	return json.Marshal(map[string]any{"preAuthKey": key})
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.ours(ctx, q.ID); err != nil {
		return nil, err
	}
	if err := b.hs.ExpirePreAuthKey(ctx, q.ID); err != nil {
		return nil, err
	}
	b.log.Info("expired a key", "keyID", q.ID)
	return []byte("{}"), nil
}

func (b *Broker) ours(ctx context.Context, keyID string) error {
	has, err := b.rec.Has(ctx, keyID)
	if err != nil {
		return fmt.Errorf("reading the record: %w", err)
	}
	if !has {
		return no("that key is not one this broker minted")
	}
	return nil
}

// device is the node with this id, when it is one the broker may touch: it
// joined with a key on record, single-use, and carries only tags the broker
// gives out. A person's device joined otherwise; one a person has since
// tagged with something more has become more than the operator made.
func (b *Broker) device(ctx context.Context, id string) (*headscale.Node, error) {
	n, err := b.hs.GetNode(ctx, id)
	if err != nil {
		return nil, err
	}
	if n == nil || n.ID != id {
		return nil, no("headscale answered about another device")
	}
	if n.PreAuthKey == nil || n.PreAuthKey.Reusable || n.KeyID() == "" {
		return nil, no("that device did not join with a single-use key")
	}
	if err := b.ours(ctx, n.KeyID()); err != nil {
		return nil, err
	}
	if err := b.tagsOK(n.Tags); err != nil {
		return nil, err
	}
	return n, nil
}

func (b *Broker) remove(ctx context.Context, id string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.device(ctx, id)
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
	if err := b.tagsOK(q.Tags); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.device(ctx, id)
	if err != nil {
		return nil, err
	}
	if !b.retags.take() {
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
