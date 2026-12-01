package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"golang.org/x/time/rate"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// fakeHS is a headscale with one key and device of each kind.
type fakeHS struct {
	mu               sync.Mutex
	nodes            map[string]*headscale.Node
	raw              map[string]string
	minted           []headscale.PreAuthKey
	expired, deleted []string
	tagged           map[string][]string
	alter            func(*headscale.PreAuthKey)
	err              error
	user             string
}

func (f *fakeHS) GetRaw(_ context.Context, p string) (json.RawMessage, error) {
	return json.RawMessage(f.raw[p]), f.err
}
func (f *fakeHS) GetNode(_ context.Context, id string) (*headscale.Node, error) {
	if n := f.nodes[id]; n != nil {
		return n, f.err
	}
	return nil, &headscale.APIError{Status: 404, Message: "no such node"}
}
func (f *fakeHS) CreatePreAuthKey(_ context.Context, user string, tags []string, ttl time.Duration) (*headscale.PreAuthKey, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.user = user
	k := headscale.PreAuthKey{ID: strconv.Itoa(500 + len(f.minted)), Key: "hskey-auth-fake", ACLTags: tags, Expiration: time.Now().Add(ttl)}
	if f.alter != nil {
		f.alter(&k)
	}
	f.minted = append(f.minted, k)
	return &k, nil
}
func (f *fakeHS) ExpirePreAuthKey(_ context.Context, id string) error {
	f.expired = append(f.expired, id)
	return f.err
}
func (f *fakeHS) DeleteNode(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return f.err
}
func (f *fakeHS) SetTags(_ context.Context, id string, tags []string) error {
	f.tagged[id] = tags
	return f.err
}

type fakeAuth map[string]string

func (a fakeAuth) Who(_ context.Context, t string) (string, bool, error) {
	if t == "broken" {
		return "", false, errors.New("api server down")
	}
	u, ok := a[t]
	return u, ok, nil
}

type memRecord struct {
	ids map[string]Entry
	err error
	// addErr fails the writing alone.
	addErr error
}

func (m *memRecord) Get(_ context.Context, id string) (Entry, bool, error) {
	e, ok := m.ids[id]
	return e, ok, m.err
}
func (m *memRecord) Add(_ context.Context, e Entry) error {
	if m.err == nil && m.addErr == nil {
		m.ids[e.ID] = e
	}
	return errors.Join(m.err, m.addErr)
}
func (m *memRecord) All(context.Context) (out []Entry, err error) {
	for _, e := range m.ids {
		out = append(out, e)
	}
	return out, m.err
}
func (m *memRecord) Drop(_ context.Context, ids []string) error {
	for _, id := range ids {
		delete(m.ids, id)
	}
	return m.err
}

const op = "system:serviceaccount:headscale-system:headscale-service-operator"

type world struct {
	hs  *fakeHS
	rec *memRecord
	b   *Broker
	url string
	log *strings.Builder
	now func() time.Time
}

var made = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func newWorld(t *testing.T, change ...func(*Settings)) *world {
	t.Helper()
	key := func(id string, reusable bool) *headscale.PreAuthKey {
		return &headscale.PreAuthKey{ID: id, Reusable: reusable, CreatedAt: made}
	}
	w := &world{log: &strings.Builder{}, rec: &memRecord{ids: map[string]Entry{}}, hs: &fakeHS{tagged: map[string][]string{},
		nodes: map[string]*headscale.Node{
			"1":  {ID: "1", GivenName: "ours", Tags: []string{"tag:svc"}, PreAuthKey: key("41", false)},
			"2":  {ID: "2", GivenName: "phone"},
			"3":  {ID: "3", GivenName: "printer", Tags: []string{"tag:svc"}, PreAuthKey: key("99", false)},
			"4":  {ID: "4", GivenName: "shared", Tags: []string{"tag:svc"}, PreAuthKey: key("42", true)},
			"5":  {ID: "5", GivenName: "promoted", Tags: []string{"tag:svc", "tag:infra"}, PreAuthKey: key("43", false)},
			"6":  {ID: "6", GivenName: "untagged", PreAuthKey: key("44", false)},
			"9":  {ID: "9", GivenName: "signed in since", Tags: []string{"tag:svc"}, PreAuthKey: key("41", false), RegisterMethod: "REGISTER_METHOD_OIDC"},
			"10": {ID: "10", GivenName: "another key of that id", Tags: []string{"tag:svc"}, PreAuthKey: &headscale.PreAuthKey{ID: "41", CreatedAt: made.Add(time.Hour)}},
			"11": {ID: "11", GivenName: "two roles", Tags: []string{"tag:svc", "tag:vm"}, PreAuthKey: key("41", false)},
			"12": {ID: "12", GivenName: "vm", Tags: []string{"tag:vm"}, PreAuthKey: key("42", false)},
			"7":  {ID: "8", GivenName: "mixed up", Tags: []string{"tag:svc"}, PreAuthKey: key("41", false)},
		},
		raw: map[string]string{
			"/api/v1/health":     "",
			"/api/v1/node":       `{"nodes":[{"id":"1","givenName":"ours","tags":["tag:svc"],"machineKey":"mkey:zzz","user":{"email":"someone@example.com"},"preAuthKey":{"id":"41","key":"hskey-auth-abc-***"}}]}`,
			"/api/v1/node/1":     `{"node":{"id":"1","givenName":"ours"}}`,
			"/api/v1/preauthkey": `{"preAuthKeys":[{"id":"41","key":"hskey-auth-abc-***","createdAt":"2026-11-01T00:00:00Z","user":{"email":"someone@example.com"}},{"id":"9","key":"hskey-auth-whole","createdAt":"2026-11-01T00:00:00Z"},{"id":"70","reusable":true,"key":"x***"}]}`,
			"/api/v1/user":       `{"users":[{"id":"1","name":"lab","email":"lab@example.com"},{"id":"2","name":"someone","email":"someone@example.com"}]}`,
		}}}
	for _, id := range []string{"41", "42", "43", "44"} {
		w.rec.ids[id] = Entry{ID: id, Minted: made, Created: made}
	}
	for id, n := range w.hs.nodes {
		if id != "2" && id != "9" {
			n.RegisterMethod = "REGISTER_METHOD_AUTH_KEY"
		}
	}
	// Started eleven minutes ago, so that what is used up at the start is free.
	w.now = func() time.Time { return time.Now().Add(-11 * time.Minute) }
	set := Settings{Caller: op, User: "1", Roles: []Role{{Required: []string{"tag:svc"}}, {Required: []string{"tag:vm"}, Optional: []string{"tag:ssh"}}}, Now: func() time.Time { return w.now() }, MaxTTL: 24 * time.Hour, MintsPerHour: 3, RemovalsPerTenMinutes: 2, RetagsPerTenMinutes: 2}
	for _, c := range change {
		c(&set)
	}
	var mu sync.Mutex
	log := funcr.New(func(p, a string) { mu.Lock(); defer mu.Unlock(); fmt.Fprintln(w.log, p, a) }, funcr.Options{})
	b, err := New(context.Background(), w.hs, fakeAuth{"good": op, "other": "system:serviceaccount:apps:x"}, w.rec, set, log)
	if err != nil {
		t.Fatal(err)
	}
	w.b = b
	w.now = time.Now
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	w.url = srv.URL
	return w
}

func (w *world) ask(t *testing.T, method, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, w.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (w *world) untouched(t *testing.T) {
	t.Helper()
	if len(w.hs.minted)+len(w.hs.expired)+len(w.hs.deleted)+len(w.hs.tagged) != 0 {
		t.Errorf("headscale was changed: minted %d, expired %v, deleted %v, tagged %v", len(w.hs.minted), w.hs.expired, w.hs.deleted, w.hs.tagged)
	}
}

func mintReq(tags string, more string) string {
	return fmt.Sprintf(`{"user":"1","reusable":false,"ephemeral":false,"aclTags":%s,"expiration":%q%s}`, tags, time.Now().Add(23*time.Hour).UTC().Format(time.RFC3339), more)
}

// The operator's own client, unchanged, against the broker.
func TestTheOperatorsClientWorksThroughTheBroker(t *testing.T) {
	w := newWorld(t)
	c := headscale.New(w.url, "good")
	ctx := context.Background()
	if err := c.Health(ctx); err != nil {
		t.Errorf("health: %v", err)
	}
	if err := c.CheckAuth(ctx); err != nil {
		t.Errorf("readiness: %v", err)
	}
	k, err := c.CreatePreAuthKey(ctx, "lab@example.com", []string{"tag:vm", "tag:ssh"}, 24*time.Hour)
	w.hs.raw["/api/v1/preauthkey"] = strings.Replace(w.hs.raw["/api/v1/preauthkey"], `[{`, `[{"id":"500"},{`, 1)
	if err != nil || k.ID != "500" || k.Key == "" || !reflect.DeepEqual(k.ACLTags, []string{"tag:vm", "tag:ssh"}) || k.Reusable {
		t.Fatalf("mint: %+v, %v", k, err)
	}
	if w.hs.user != "1" || w.rec.ids["500"].ID != "500" {
		t.Errorf("minted under %q, on record %v", w.hs.user, w.rec.ids["500"])
	}
	if n, err := c.ListNodes(ctx); err != nil || len(n) != 1 || n[0].KeyID() != "41" {
		t.Errorf("nodes: %+v, %v", n, err)
	}
	if n, err := c.FindNodeByKeyID(ctx, "41"); err != nil || n == nil || n.ID != "1" {
		t.Errorf("by key: %+v, %v", n, err)
	}
	if n, err := c.GetNode(ctx, "1"); err != nil || n.GivenName != "ours" {
		t.Errorf("node: %+v, %v", n, err)
	}
	if k, err := c.FindPreAuthKey(ctx, "41"); err != nil || k == nil || k.KeyPrefix == "" {
		t.Errorf("key: %+v, %v", k, err)
	}
	w.hs.nodes["12"].PreAuthKey = &headscale.PreAuthKey{ID: "42", CreatedAt: made}
	if err := c.SetTags(ctx, "12", []string{"tag:vm", "tag:ssh"}); err != nil || len(w.hs.tagged["12"]) != 2 {
		t.Errorf("tags: %v, %v", err, w.hs.tagged)
	}
	if err := c.DeleteNode(ctx, "1"); err != nil || len(w.hs.deleted) != 1 {
		t.Errorf("delete: %v", err)
	}
	if err := c.DeleteNode(ctx, "77"); err != nil {
		t.Errorf("a node that is gone: %v", err)
	}
	if err := c.ExpirePreAuthKey(ctx, "500"); err != nil {
		t.Errorf("expire: %v", err)
	}
	if _, found, err := c.OwnAPIKeyExpiry(ctx); found || err != nil {
		t.Errorf("own expiry: %v, %v", found, err)
	}
	// A refusal is not the credential being rejected.
	if err := c.DeleteNode(ctx, "2"); err == nil || headscale.Unauthorized(err) {
		t.Errorf("refusal reads as %v", err)
	}
	if err := headscale.New(w.url, "other").CheckAuth(ctx); !headscale.Unauthorized(err) {
		t.Errorf("another caller: %v", err)
	}
}

func TestOnlyTheOperatorIsAnswered(t *testing.T) {
	w := newWorld(t)
	for _, token := range []string{"", "nobody", "other", strings.Repeat("x", 9000)} {
		for _, q := range [][2]string{{"GET", "/api/v1/node"}, {"DELETE", "/api/v1/node/1"}, {"GET", "/nowhere"}} {
			if code, body := w.ask(t, q[0], q[1], token, ""); code != 401 || strings.Contains(body, "ours") {
				t.Errorf("token %.8q %v: %d %s", token, q, code, body)
			}
		}
	}
	if code, _ := w.ask(t, "DELETE", "/api/v1/node/1", "broken", ""); code != 503 {
		t.Errorf("an API server that cannot answer: %d", code)
	}
	w.untouched(t)
}

func TestNothingElseOfTheAPIIsThere(t *testing.T) {
	w := newWorld(t)
	for _, q := range [][3]string{
		{"GET", "/api/v1/policy", ""}, {"PUT", "/api/v1/policy", "{}"}, {"POST", "/api/v1/apikey", "{}"}, {"POST", "/api/v1/apikey/expire", "{}"},
		{"DELETE", "/api/v1/apikey/x", ""}, {"POST", "/api/v1/user", "{}"}, {"DELETE", "/api/v1/user/1", ""}, {"POST", "/api/v1/node/register", ""},
		{"POST", "/api/v1/node/1/expire", ""}, {"POST", "/api/v1/node/1/rename/x", ""}, {"POST", "/api/v1/node/1/user", "{}"}, {"POST", "/api/v1/node/1/approve_routes", "{}"},
		{"DELETE", "/api/v1/preauthkey", ""}, {"POST", "/api/v2/tailnet/-/keys", "{}"}, {"GET", "/metrics", ""}, {"GET", "/swagger", ""},
		{"DELETE", "/api/v1/node/", ""}, {"DELETE", "/api/v1/node/1/", ""}, {"DELETE", "/api/v1/node/../apikey/1", ""}, {"DELETE", "/api/v1/node/1%2f..%2f2", ""},
		{"DELETE", "/api/v1/node/%31", ""}, {"DELETE", "//api/v1/node/1", ""}, {"DELETE", "/api/v1/node/1;x", ""}, {"DELETE", "/api/v1/node/+1", ""},
		{"DELETE", "/api/v1/node/1?force=1", ""}, {"GET", "/api/v1/node?user=x", ""}, {"PATCH", "/api/v1/node/1", "{}"}, {"HEAD", "/api/v1/node", ""},
		{"POST", "/api/v1/node/1/tags/../../2/tags", `{"tags":["tag:svc"]}`}, {"DELETE", "/api/v1/node/" + strings.Repeat("9", 40), ""},
	} {
		if code, _ := w.ask(t, q[0], q[1], "good", q[2]); code < 400 || code == 401 || code == 403 {
			t.Errorf("%s %s: %d", q[0], q[1], code)
		}
	}
	w.untouched(t)
}

func TestOnlyPlainKeysAreMinted(t *testing.T) {
	w := newWorld(t)
	for name, body := range map[string]string{
		"reusable":         strings.Replace(mintReq(`["tag:svc"]`, ""), `"reusable":false`, `"reusable":true`, 1),
		"ephemeral":        strings.Replace(mintReq(`["tag:svc"]`, ""), `"ephemeral":false`, `"ephemeral":true`, 1),
		"untagged":         mintReq(`[]`, ""),
		"null tags":        mintReq(`null`, ""),
		"another tag":      mintReq(`["tag:infra"]`, ""),
		"one of each":      mintReq(`["tag:svc","tag:infra"]`, ""),
		"a tag in caps":    mintReq(`["TAG:SVC"]`, ""),
		"two roles":        mintReq(`["tag:svc","tag:vm"]`, ""),
		"ssh alone":        mintReq(`["tag:ssh"]`, ""),
		"ssh on a service": mintReq(`["tag:svc","tag:ssh"]`, ""),
		"a tag twice":      mintReq(`["tag:svc","tag:svc"]`, ""),
		"garbage after":    mintReq(`["tag:svc"]`, "") + " ]x",
		"a spaced tag":     mintReq(`["tag:svc "]`, ""),
		"an unknown field": mintReq(`["tag:svc"]`, `,"hidden":true`),
		"two requests":     mintReq(`["tag:svc"]`, "") + mintReq(`["tag:svc"]`, ""),
		"not json":         "x", "empty": "", "a list": "[]",
		"too long":      mintReq(`["tag:svc"]`, `,"user":"`+strings.Repeat("a", maxRequest)+`"`),
		"no expiry":     `{"user":"1","aclTags":["tag:svc"]}`,
		"a past expiry": `{"user":"1","aclTags":["tag:svc"],"expiration":"2020-01-01T00:00:00Z"}`,
		"a far expiry":  `{"user":"1","aclTags":["tag:svc"],"expiration":"2099-01-01T00:00:00Z"}`,
	} {
		if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", body); code != 422 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A field named twice: the last one counts, and it is the one checked.
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, `,"reusable":true`)); code != 422 {
		t.Errorf("reusable named twice: %d", code)
	}
	w.untouched(t)
	// Whoever is asked for, keys are the broker's user's.
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", strings.Replace(mintReq(`["tag:svc"]`, ""), `"user":"1"`, `"user":"2"`, 1)); code != 200 || w.hs.user != "1" {
		t.Errorf("%d, minted under %q", code, w.hs.user)
	}
}

func TestAWrongOrUnrecordedKeyIsWithdrawnAndNotHandedOver(t *testing.T) {
	for name, set := range map[string]func(*world){
		"reusable":     func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.Reusable = true } },
		"other tags":   func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.ACLTags = []string{"tag:infra"} } },
		"untagged":     func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.ACLTags = nil } },
		"no record":    func(w *world) { w.rec.addErr = errors.New("no") },
		"a strange id": func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.ID = "../1" } },
	} {
		w := newWorld(t)
		set(w)
		code, body := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, ""))
		if code == 200 || strings.Contains(body, "hskey") || len(w.hs.expired) != 1 {
			t.Errorf("%s: %d %s, expired %v", name, code, body, w.hs.expired)
		}
	}
}

func TestOnlyItsOwnDevicesAreTouched(t *testing.T) {
	for id, why := range map[string]string{"2": "a person's device", "3": "a key not on record", "4": "a reusable key", "5": "a tag it does not give out", "6": "no tag", "7": "an answer about another device", "9": "signed in since", "10": "another key of that id", "11": "two roles"} {
		w := newWorld(t)
		for _, q := range [][2]string{{"DELETE", ""}, {"POST", "/tags"}} {
			if code, _ := w.ask(t, q[0], "/api/v1/node/"+id+q[1], "good", `{"tags":["tag:svc"]}`); code != 422 {
				t.Errorf("%s %s: %d", why, q[0], code)
			}
		}
		w.untouched(t)
	}
	w := newWorld(t)
	for _, tags := range []string{`[]`, `null`, `["tag:infra"]`, `["tag:svc","tag:infra"]`, `["tag:vm"]`, `["tag:vm","tag:ssh"]`, `["tag:svc","tag:ssh"]`} {
		if code, _ := w.ask(t, "POST", "/api/v1/node/1/tags", "good", `{"tags":`+tags+`}`); code != 422 {
			t.Errorf("tags %s: %d", tags, code)
		}
	}
	for _, id := range []string{"99", "", "41 ", "-1", "x"} {
		if code, _ := w.ask(t, "POST", "/api/v1/preauthkey/expire", "good", fmt.Sprintf(`{"id":%q}`, id)); code != 422 {
			t.Errorf("expire %q: %d", id, code)
		}
	}
	w.untouched(t)
	w.rec.err = errors.New("record unreadable")
	if code, _ := w.ask(t, "DELETE", "/api/v1/node/1", "good", ""); code != 502 {
		t.Errorf("with the record unreadable: %d", code)
	}
	w.untouched(t)
}

func TestLimits(t *testing.T) {
	w := newWorld(t)
	count := func(n int, do func() int) (ok int) {
		for range n {
			if do() == 200 {
				ok++
			}
		}
		return ok
	}
	if got := count(6, func() int {
		c, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, ""))
		return c
	}); got != 3 {
		t.Errorf("%d keys minted, want 3", got)
	}
	if got := count(5, func() int { c, _ := w.ask(t, "DELETE", "/api/v1/node/1", "good", ""); return c }); got != 2 {
		t.Errorf("%d removed, want 2", got)
	}
	if got := count(5, func() int {
		c, _ := w.ask(t, "POST", "/api/v1/node/12/tags", "good", `{"tags":["tag:vm","tag:ssh"]}`)
		return c
	}); got != 2 {
		t.Errorf("%d retagged, want 2", got)
	}
	// A refused request takes no turn.
	w = newWorld(t)
	for range 5 {
		w.ask(t, "DELETE", "/api/v1/node/2", "good", "")
		w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:infra"]`, ""))
	}
	if c, _ := w.ask(t, "DELETE", "/api/v1/node/1", "good", ""); c != 200 {
		t.Errorf("refusals used up the removals: %d", c)
	}
	now := time.Now()
	win := window{max: 1, per: time.Minute, now: func() time.Time { return now }}
	if !win.take() || win.take() {
		t.Error("window")
	}
	now = now.Add(time.Minute)
	if !win.take() {
		t.Error("the window does not move on")
	}
}

func TestReadsLeakNoKeyAndNoOtherUser(t *testing.T) {
	w := newWorld(t)
	if _, body := w.ask(t, "GET", "/api/v1/preauthkey", "good", ""); strings.Contains(body, "whole") || !strings.Contains(body, "abc-***") {
		t.Errorf("keys: %s", body)
	}
	for _, p := range []string{"/api/v1/node", "/api/v1/preauthkey"} {
		if _, body := w.ask(t, "GET", p, "good", ""); strings.Contains(body, "someone@") || strings.Contains(body, "mkey") {
			t.Errorf("%s tells more than the operator reads: %s", p, body)
		}
	}
	if _, body := w.ask(t, "GET", "/api/v1/user", "good", ""); strings.Contains(body, "someone") {
		t.Errorf("users: %s", body)
	}
	w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, ""))
	w.ask(t, "GET", "/api/v1/node", "secret-token-of-somebody", "")
	if l := w.log.String(); strings.Contains(l, "hskey") || strings.Contains(l, "secret-token") || strings.Contains(l, "good") || !strings.Contains(l, "minted a key") {
		t.Errorf("log: %s", l)
	}
	w.hs.err = errors.New("dial tcp 10.0.0.9:8080: refused")
	if code, body := w.ask(t, "GET", "/api/v1/node", "good", ""); code != 502 || strings.Contains(body, "10.0.0.9") {
		t.Errorf("%d %s", code, body)
	}
}

func TestSettingsAreRefusedWhenTheyWouldMeanNothing(t *testing.T) {
	good := Settings{Caller: "c", User: "1", Roles: []Role{{Required: []string{"tag:svc"}}}, MaxTTL: time.Hour, MintsPerHour: 1, RemovalsPerTenMinutes: 1, RetagsPerTenMinutes: 1}
	rec := &memRecord{ids: map[string]Entry{}}
	ctx := context.Background()
	if _, err := New(ctx, nil, nil, rec, good, logr.Discard()); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Settings){
		"no caller": func(s *Settings) { s.Caller = "" }, "a user by name": func(s *Settings) { s.User = "lab" }, "no roles": func(s *Settings) { s.Roles = nil },
		"no ttl": func(s *Settings) { s.MaxTTL = 0 }, "no limit": func(s *Settings) { s.MintsPerHour = 0 },
	} {
		s := good
		change(&s)
		if _, err := New(ctx, nil, nil, rec, s, logr.Discard()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := New(ctx, nil, nil, &memRecord{err: errors.New("no")}, good, logr.Discard()); err == nil {
		t.Error("started without its record")
	}
	if r, err := ParseRoles("tag:svc; tag:vm, tag:ssh? ;"); err != nil || len(r) != 2 || len(r[1].Optional) != 1 {
		t.Error(r, err)
	}
	for _, bad := range []string{"svc", "tag:*", "tag:ssh?", "tag:A", "tag:svc,,tag:vm", "tag:svc tag:vm", "tag:vm;tag:vm,tag:ssh?", "tag:a,tag:b?;tag:b,tag:a?", "tag:svc;tag:svc"} {
		if r, err := ParseRoles(bad); err == nil {
			t.Errorf("%q read as %v", bad, r)
		}
	}
}

// A caller who can restart the broker gets no fresh limits by it.
func TestLimitsOutliveARestart(t *testing.T) {
	w := newWorld(t)
	for range 3 {
		w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, ""))
	}
	again, err := New(context.Background(), w.hs, fakeAuth{"good": op}, w.rec, w.b.set, logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	if again.mints.take() || again.removes.take() || again.retags.take() {
		t.Error("a restart gave the limits back")
	}
	w.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	if !again.mints.take() || !again.removes.take() || !again.retags.take() {
		t.Error("the limits never come back")
	}
}

func TestAFullRecordMintsNothing(t *testing.T) {
	w := newWorld(t)
	for i := range maxRecord {
		id := strconv.Itoa(10000 + i)
		w.rec.ids[id] = Entry{ID: id, Minted: made}
	}
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, "")); code != 429 {
		t.Errorf("%d", code)
	}
	w.untouched(t)
}

// A caller that gives up costs no turn and does not leave a key behind.
func TestAGivenUpRequest(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/api/v1/preauthkey", strings.NewReader(mintReq(`["tag:svc"]`, ""))).WithContext(ctx)
	for range 5 {
		if _, err := w.b.mint(ctx, r); err == nil {
			t.Error("minted for a caller that has gone")
		}
		r = httptest.NewRequest("POST", "/api/v1/preauthkey", strings.NewReader(mintReq(`["tag:svc"]`, ""))).WithContext(ctx)
	}
	w.untouched(t)
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, "")); code != 200 {
		t.Errorf("the turns were used up: %d", code)
	}
}

type slowHS struct {
	*fakeHS
	mu        sync.Mutex
	now, peak int
	gate      chan struct{}
}

func (s *slowHS) GetRaw(ctx context.Context, p string) (json.RawMessage, error) {
	s.mu.Lock()
	s.now++
	s.peak = max(s.peak, s.now)
	s.mu.Unlock()
	<-s.gate
	s.mu.Lock()
	s.now--
	s.mu.Unlock()
	return s.fakeHS.GetRaw(ctx, p)
}

func TestReadsAreFewAtATime(t *testing.T) {
	w := newWorld(t)
	slow := &slowHS{fakeHS: w.hs, gate: make(chan struct{})}
	w.b.hs = slow
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range 200 {
		wg.Go(func() {
			c, _ := w.ask(t, "GET", "/api/v1/node", "good", "")
			mu.Lock()
			codes[c]++
			mu.Unlock()
		})
	}
	for {
		mu.Lock()
		busy := codes[503]
		mu.Unlock()
		if busy >= 168 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(slow.gate)
	wg.Wait()
	if slow.peak > 4 || codes[200] == 0 || codes[200] > 32 {
		t.Errorf("headscale was asked %d at a time, answers %v", slow.peak, codes)
	}
}

func TestAdopt(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if n, err := w.b.Adopt(ctx, " 9, ,41,999 "); n != 1 || err != nil || w.rec.ids["9"].Created != made || w.rec.ids["999"].ID != "" {
		t.Errorf("%d, %v, %v", n, err, w.rec.ids)
	}
	// A mistake in the setting is said, and keeps neither the rest of it nor
	// the pod from working.
	before := len(w.rec.ids)
	for _, bad := range []string{"70", "x", "9;10"} {
		if n, err := w.b.Adopt(ctx, bad); n != 0 || err != nil || len(w.rec.ids) != before {
			t.Errorf("%q: adopted %d, %v", bad, n, err)
		}
	}
	for _, said := range []string{"shared key", "not a key id"} {
		if !strings.Contains(w.log.String(), said) {
			t.Errorf("the log does not say %q: %s", said, w.log)
		}
	}
	delete(w.rec.ids, "9")
	if n, err := w.b.Adopt(ctx, "x,70,9"); n != 1 || err != nil {
		t.Errorf("after two mistakes: %d, %v", n, err)
	}
	// Adopting costs none of the hour's mints.
	if b, _ := New(ctx, w.hs, nil, w.rec, w.b.set, logr.Discard()); !b.mints.take() {
		t.Error("adopted keys count as mints")
	}
}

func TestPrune(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	now := time.Now()
	old := now.Add(-72 * time.Hour)
	record := func(ids ...string) {
		w.rec.ids = map[string]Entry{}
		for _, id := range ids {
			w.rec.ids[id] = Entry{ID: id, Minted: old}
		}
	}
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	record("41", "gone", "live", "used", "unused")
	w.rec.ids["new"] = Entry{ID: "new", Minted: now}
	w.hs.raw["/api/v1/preauthkey"] = fmt.Sprintf(`{"preAuthKeys":[{"id":"live","expiration":%q},{"id":"used","used":true,"expiration":%q},{"id":"unused","expiration":%q},{"id":"41"}]}`, at(time.Hour), at(-48*time.Hour), at(-48*time.Hour))
	// What has no device is dropped the second time it is seen so.
	if n, err := w.b.Prune(ctx); n != 1 || err != nil || len(w.rec.ids) != 5 {
		t.Errorf("first: %d, %v, %v", n, err, w.rec.ids)
	}
	if n, err := w.b.Prune(ctx); n != 2 || err != nil || len(w.rec.ids) != 3 {
		t.Errorf("second: %d, %v, %v", n, err, w.rec.ids)
	}
	// A device that was missing from one listing is not.
	nodes := w.hs.raw["/api/v1/node"]
	record("41", "77")
	w.b.gone = nil
	_, _ = w.b.Prune(ctx)
	w.hs.raw["/api/v1/node"] = strings.Replace(nodes, `"id":"41"`, `"id":"77"`, 1)
	if n, _ := w.b.Prune(ctx); n != 0 || len(w.rec.ids) != 2 {
		t.Errorf("a device missing once was given up: %v", w.rec.ids)
	}
	// A listing with no keyed device drops only what headscale shows unused
	// and over, so that a record that filled up can still be emptied.
	for _, empty := range []string{`{"nodes":[]}`, `{"nodes":[{"id":"1"}]}`, `{}`} {
		record("gone", "used", "unused")
		w.hs.raw["/api/v1/node"] = empty
		for range 3 {
			_, _ = w.b.Prune(ctx)
		}
		if len(w.rec.ids) != 2 || w.rec.ids["unused"].ID != "" {
			t.Errorf("believed %s: %v", empty, w.rec.ids)
		}
	}
}

// The operator lists twice on purpose; the second must not be the first.
func TestNothingIsAnsweredFromMemory(t *testing.T) {
	w := newWorld(t)
	for _, p := range []string{"/api/v1/node", "/api/v1/preauthkey"} {
		w.ask(t, "GET", p, "good", "")
		w.hs.raw[p] = strings.Replace(w.hs.raw[p], `"id":"41"`, `"id":"1234"`, 1)
		if _, body := w.ask(t, "GET", p, "good", ""); !strings.Contains(body, "1234") {
			t.Errorf("%s was answered from memory", p)
		}
	}
}

// SSH off takes a tag away, and is never made to wait.
func TestTakingATagOffIsNotLimited(t *testing.T) {
	w := newWorld(t)
	vm := w.hs.nodes["12"]
	for range 6 {
		vm.Tags = []string{"tag:vm", "tag:ssh"}
		if code, body := w.ask(t, "POST", "/api/v1/node/12/tags", "good", `{"tags":["tag:vm"]}`); code != 200 {
			t.Fatalf("SSH off: %d %s", code, body)
		}
	}
	ok := 0
	for range 4 {
		vm.Tags = []string{"tag:vm"}
		if code, _ := w.ask(t, "POST", "/api/v1/node/12/tags", "good", `{"tags":["tag:vm","tag:ssh"]}`); code == 200 {
			ok++
		}
	}
	if ok != 2 {
		t.Errorf("SSH on %d times, want the limit of 2", ok)
	}
}

// With everything on record already, starting asks headscale nothing.
func TestAdoptAsksNothingWhenAllIsOnRecord(t *testing.T) {
	w := newWorld(t)
	w.hs.err = errors.New("headscale is not up yet")
	if n, err := w.b.Adopt(context.Background(), "41,42"); n != 0 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	if _, err := w.b.Adopt(context.Background(), "41,9"); err == nil {
		t.Error("adopted unasked")
	}
}

// Asked for the tags it has, a device is left alone: every retag is told to
// every other device.
func TestARetagThatChangesNothingIsNotSent(t *testing.T) {
	w := newWorld(t)
	for range 50 {
		if code, body := w.ask(t, "POST", "/api/v1/node/12/tags", "good", `{"tags":["tag:vm"]}`); code != 200 {
			t.Fatalf("%d %s", code, body)
		}
	}
	w.untouched(t)
}

func TestAnExpiredKeyIsNotExpiredAgain(t *testing.T) {
	w := newWorld(t)
	w.hs.raw["/api/v1/preauthkey"] = `{"preAuthKeys":[{"id":"41","createdAt":"2026-11-01T00:00:00Z","expiration":"2026-11-02T00:00:00Z"}]}`
	if code, body := w.ask(t, "POST", "/api/v1/preauthkey/expire", "good", `{"id":"41"}`); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	w.untouched(t)
}

func TestTheCallerIsHeldToAPace(t *testing.T) {
	w := newWorld(t)
	w.b.pace = rate.NewLimiter(rate.Every(50*time.Millisecond), 2)
	start := time.Now()
	for range 8 {
		w.ask(t, "GET", "/api/v1/node", "good", "")
	}
	if took := time.Since(start); took < 250*time.Millisecond {
		t.Errorf("eight requests took %s", took)
	}
}

func TestAStrangersConnectionIsClosed(t *testing.T) {
	w := newWorld(t)
	for _, tok := range []string{"", "stranger"} {
		req, _ := http.NewRequest("GET", w.url+"/api/v1/node", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 401 || !resp.Close {
			t.Errorf("token %q: %d, closed %t", tok, resp.StatusCode, resp.Close)
		}
	}
}

// A mint that had to wait long would not be done before a broker being
// stopped has to be.
func TestAMintThatWaitedIsAskedAgain(t *testing.T) {
	w := newWorld(t)
	w.b.mu.Lock()
	go func() { time.Sleep(4200 * time.Millisecond); w.b.mu.Unlock() }()
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", mintReq(`["tag:svc"]`, "")); code != 503 {
		t.Errorf("answered %d", code)
	}
	w.untouched(t)
}
