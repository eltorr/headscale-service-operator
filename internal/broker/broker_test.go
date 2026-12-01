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
	ids map[string]bool
	err error
}

func (m *memRecord) Has(_ context.Context, id string) (bool, error) { return m.ids[id], m.err }
func (m *memRecord) Add(_ context.Context, id string) error {
	if m.err == nil {
		m.ids[id] = true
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
}

func newWorld(t *testing.T, change ...func(*Settings)) *world {
	t.Helper()
	key := func(id string, reusable bool) *headscale.PreAuthKey {
		return &headscale.PreAuthKey{ID: id, Reusable: reusable}
	}
	w := &world{log: &strings.Builder{}, rec: &memRecord{ids: map[string]bool{"41": true, "42": true, "43": true, "44": true}}, hs: &fakeHS{tagged: map[string][]string{},
		nodes: map[string]*headscale.Node{
			"1": {ID: "1", GivenName: "ours", Tags: []string{"tag:svc"}, PreAuthKey: key("41", false)},
			"2": {ID: "2", GivenName: "phone"},
			"3": {ID: "3", GivenName: "printer", Tags: []string{"tag:svc"}, PreAuthKey: key("99", false)},
			"4": {ID: "4", GivenName: "shared", Tags: []string{"tag:svc"}, PreAuthKey: key("42", true)},
			"5": {ID: "5", GivenName: "promoted", Tags: []string{"tag:svc", "tag:infra"}, PreAuthKey: key("43", false)},
			"6": {ID: "6", GivenName: "untagged", PreAuthKey: key("44", false)},
			"7": {ID: "8", GivenName: "mixed up", Tags: []string{"tag:svc"}, PreAuthKey: key("41", false)},
		},
		raw: map[string]string{
			"/api/v1/health":     "",
			"/api/v1/node":       `{"nodes":[{"id":"1","givenName":"ours","tags":["tag:svc"],"preAuthKey":{"id":"41","key":"hskey-auth-abc-***"}}]}`,
			"/api/v1/node/1":     `{"node":{"id":"1","givenName":"ours"}}`,
			"/api/v1/preauthkey": `{"preAuthKeys":[{"id":"41","key":"hskey-auth-abc-***"},{"id":"9","key":"hskey-auth-whole","deep":[{"key":"hskey-auth-whole"}]}]}`,
			"/api/v1/user":       `{"users":[{"id":"1","name":"lab","email":"lab@example.com"},{"id":"2","name":"someone","email":"someone@example.com"}]}`,
		}}}
	set := Settings{Caller: op, User: "lab", Tags: []string{"tag:svc", "tag:vm", "tag:ssh"}, MaxTTL: 24 * time.Hour, MintsPerHour: 3, RemovalsPerTenMinutes: 2, RetagsPerTenMinutes: 2}
	for _, c := range change {
		c(&set)
	}
	var mu sync.Mutex
	log := funcr.New(func(p, a string) { mu.Lock(); defer mu.Unlock(); fmt.Fprintln(w.log, p, a) }, funcr.Options{})
	b, err := New(w.hs, fakeAuth{"good": op, "other": "system:serviceaccount:apps:x"}, w.rec, set, log)
	if err != nil {
		t.Fatal(err)
	}
	w.b = b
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
	if err != nil || k.ID != "500" || k.Key == "" || !reflect.DeepEqual(k.ACLTags, []string{"tag:vm", "tag:ssh"}) || k.Reusable {
		t.Fatalf("mint: %+v, %v", k, err)
	}
	if w.hs.user != "lab" || !w.rec.ids["500"] {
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
	if err := c.SetTags(ctx, "1", []string{"tag:vm"}); err != nil || !reflect.DeepEqual(w.hs.tagged["1"], []string{"tag:vm"}) {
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
	if code, _ := w.ask(t, "POST", "/api/v1/preauthkey", "good", strings.Replace(mintReq(`["tag:svc"]`, ""), `"user":"1"`, `"user":"2"`, 1)); code != 200 || w.hs.user != "lab" {
		t.Errorf("%d, minted under %q", code, w.hs.user)
	}
}

func TestAWrongOrUnrecordedKeyIsWithdrawnAndNotHandedOver(t *testing.T) {
	for name, set := range map[string]func(*world){
		"reusable":     func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.Reusable = true } },
		"other tags":   func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.ACLTags = []string{"tag:infra"} } },
		"untagged":     func(w *world) { w.hs.alter = func(k *headscale.PreAuthKey) { k.ACLTags = nil } },
		"no record":    func(w *world) { w.rec.err = errors.New("no") },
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
	for id, why := range map[string]string{"2": "a person's device", "3": "a key not on record", "4": "a reusable key", "5": "a tag it does not give out", "6": "no tag", "7": "an answer about another device"} {
		w := newWorld(t)
		for _, q := range [][2]string{{"DELETE", ""}, {"POST", "/tags"}} {
			if code, _ := w.ask(t, q[0], "/api/v1/node/"+id+q[1], "good", `{"tags":["tag:svc"]}`); code != 422 {
				t.Errorf("%s %s: %d", why, q[0], code)
			}
		}
		w.untouched(t)
	}
	w := newWorld(t)
	for _, tags := range []string{`[]`, `null`, `["tag:infra"]`, `["tag:svc","tag:infra"]`} {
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
	if got := count(5, func() int { c, _ := w.ask(t, "POST", "/api/v1/node/1/tags", "good", `{"tags":["tag:vm"]}`); return c }); got != 2 {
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
	good := Settings{Caller: "c", User: "u", Tags: []string{"tag:svc"}, MaxTTL: time.Hour, MintsPerHour: 1, RemovalsPerTenMinutes: 1, RetagsPerTenMinutes: 1}
	if _, err := New(nil, nil, nil, good, logr.Discard()); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Settings){
		"no caller": func(s *Settings) { s.Caller = "" }, "no user": func(s *Settings) { s.User = "" }, "no tags": func(s *Settings) { s.Tags = nil },
		"a bad tag": func(s *Settings) { s.Tags = []string{"svc"} }, "a wildcard": func(s *Settings) { s.Tags = []string{"tag:*"} },
		"no ttl": func(s *Settings) { s.MaxTTL = 0 }, "no limit": func(s *Settings) { s.MintsPerHour = 0 },
	} {
		s := good
		change(&s)
		if _, err := New(nil, nil, nil, s, logr.Discard()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
