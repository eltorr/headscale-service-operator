package headscale

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// These tests run without a control plane. The live tests in client_test.go
// catch a JSON tag that drifts from what headscale really sends; these catch
// everything else -- request shape, error handling, the 404-is-success rule --
// and they run in CI, where the live ones skip.
//
// The response shapes below follow headscale 0.29's gRPC-gateway output. If a
// live test and one of these ever disagree, the live test is right and the
// fixture here is stale.

type call struct {
	Method, Path, Query, Auth string
	Body                      map[string]any
}

type fake struct {
	t     *testing.T
	mu    sync.Mutex
	calls []call
	// routes maps "METHOD /path" to a status and a raw JSON body.
	routes map[string]struct {
		status int
		body   string
	}
}

func newFake(t *testing.T) (*fake, *Client) {
	t.Helper()
	f := &fake{t: t, routes: map[string]struct {
		status int
		body   string
	}{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, New(srv.URL+"/", "test-key")
}

func (f *fake) on(method, path string, status int, body string) {
	f.routes[method+" "+path] = struct {
		status int
		body   string
	}{status, body}
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			f.t.Errorf("request body is not JSON: %v", err)
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), body})
	f.mu.Unlock()

	rt, ok := f.routes[r.Method+" "+r.URL.Path]
	if !ok {
		http.Error(w, `{"message":"no route in fake"}`, http.StatusTeapot)
		return
	}
	w.WriteHeader(rt.status)
	_, _ = io.WriteString(w, rt.body)
}

func (f *fake) last() call {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		f.t.Fatal("no request reached the fake")
	}
	return f.calls[len(f.calls)-1]
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

const usersJSON = `{"users":[
  {"id":"1","name":"alice","email":"alice@example.com"},
  {"id":"7","name":"tagged-devices","email":""}]}`

func TestBearerTokenAndTrimmedBaseURL(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/health", 200, `{}`)
	if err := c.Health(ctx(t)); err != nil {
		t.Fatalf("health: %v", err)
	}
	got := f.last()
	if got.Auth != "Bearer test-key" {
		t.Errorf("Authorization = %q, want the bearer key", got.Auth)
	}
	// New() was given a trailing slash; a doubled slash would 404 on headscale.
	if got.Path != "/api/v1/health" {
		t.Errorf("path = %q, want no doubled slash", got.Path)
	}
}

func TestErrorCarriesHeadscaleMessage(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node", 401, `{"code":16,"message":"Unauthorized"}`)
	_, err := c.ListNodes(ctx(t))
	if err == nil {
		t.Fatal("want an error on 401")
	}
	var ae *APIError
	if !asAPIError(err, &ae) || ae.Status != 401 || ae.Message != "Unauthorized" {
		t.Fatalf("got %v, want APIError 401 Unauthorized", err)
	}
	if NotFound(err) {
		t.Error("a 401 must not be reported as not-found; callers would treat it as success")
	}
}

func TestResolveUserByNameEmailAndID(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"alice", "1"}, {"alice@example.com", "1"}, {"42", "42"},
	} {
		f, c := newFake(t)
		f.on("GET", "/api/v1/user", 200, usersJSON)
		got, err := c.resolveUserID(ctx(t), tc.in)
		if err != nil || got != tc.want {
			t.Errorf("resolveUserID(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
		_ = f
	}
	f, c := newFake(t)
	f.on("GET", "/api/v1/user", 200, usersJSON)
	if _, err := c.resolveUserID(ctx(t), "nobody"); err == nil {
		t.Error("an unknown user must be an error, not an empty id")
	}
	_ = f
}

func TestCreatePreAuthKeyRequestAndResponse(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/user", 200, usersJSON)
	// The answer to a mint is the one place the whole key appears.
	f.on("POST", "/api/v1/preauthkey", 200, `{"preAuthKey":{
	  "user":{"id":"1","name":"alice","createdAt":"2026-01-02T00:00:00Z","displayName":"","email":"alice@example.com","providerId":"","provider":"","profilePicUrl":""},
	  "id":"12","key":"`+fullAuthKey+`",
	  "reusable":false,"ephemeral":false,"used":false,
	  "expiration":"2026-11-29T00:00:00Z","createdAt":"2026-11-28T00:00:00Z","aclTags":["tag:svc"]}}`)

	before := time.Now()
	k, err := c.CreatePreAuthKey(ctx(t), "alice", []string{"tag:svc"}, time.Hour)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if k.ID != "12" || len(k.ACLTags) != 1 || k.Expiration.IsZero() || k.CreatedAt.IsZero() {
		t.Errorf("decoded key = %+v, want id, tags and both timestamps", k)
	}
	if k.Key != fullAuthKey {
		t.Errorf("the minted key did not come back whole; the proxy could not join with it")
	}

	req := f.last().Body
	if req["user"] != "1" {
		t.Errorf("user sent as %v, want the numeric id; headscale rejects a name", req["user"])
	}
	if req["reusable"] != false || req["ephemeral"] != false {
		t.Errorf("key must be single-use and non-ephemeral, sent %v/%v", req["reusable"], req["ephemeral"])
	}
	exp, err := time.Parse(time.RFC3339, req["expiration"].(string))
	if err != nil {
		t.Fatalf("expiration is not RFC3339: %v", err)
	}
	if exp.Before(before.Add(59*time.Minute)) || exp.After(before.Add(61*time.Minute)) {
		t.Errorf("expiration %v is not about one hour out", exp)
	}
}

func TestKeyExpired(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if (&PreAuthKey{}).Expired(now) {
		t.Error("a key with no expiration reported must not count as expired")
	}
	if !(&PreAuthKey{Expiration: now.Add(-time.Second)}).Expired(now) {
		t.Error("a key past its expiration must count as expired")
	}
	if (&PreAuthKey{Expiration: now.Add(time.Second)}).Expired(now) {
		t.Error("a key before its expiration must not count as expired")
	}
}

func TestDeleteAndExpireTreatNotFoundAsSuccess(t *testing.T) {
	f, c := newFake(t)
	f.on("DELETE", "/api/v1/node/9", 404, `{"message":"node not found"}`)
	if err := c.DeleteNode(ctx(t), "9"); err != nil {
		t.Errorf("deleting an absent node must succeed, got %v", err)
	}
	f.on("POST", "/api/v1/preauthkey/expire", 404, `{"code":5,"message":"key not found"}`)
	if err := c.ExpirePreAuthKey(ctx(t), "12"); err != nil {
		t.Errorf("expiring an absent key must succeed, got %v", err)
	}
	// Anything else is a real failure and must surface, or a finalizer would
	// drop its hold while the node still exists.
	f.on("DELETE", "/api/v1/node/10", 500, `{"message":"boom"}`)
	if err := c.DeleteNode(ctx(t), "10"); err == nil {
		t.Error("a 500 on delete must be an error")
	}
}

func TestEmptySuccessBodyIsNotAnError(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node", 200, ``)
	nodes, err := c.ListNodes(ctx(t))
	if err != nil || len(nodes) != 0 {
		t.Errorf("an empty 200 body should decode to nothing, got %v, %v", nodes, err)
	}
}

// The shapes below were read off headscale 0.29.3 on 2026-11-28. Two things
// in them are easy to get wrong from memory. A key string in a listing or on
// a node is masked ("hskey-auth-<12 characters>-***"): only the answer to a
// mint carries the whole key. And a node that signed in interactively has
// "preAuthKey": null, not a missing field or an empty object.
const (
	fullAuthKey   = "hskey-auth-AbCdEfGhIjKl-0000000000000000000000000000000000000000000000000000000000000000"
	maskedAuthKey = "hskey-auth-AbCdEfGhIjKl-***"
)

const aliceJSON = `{"id":"1","name":"alice","createdAt":"2026-01-02T00:00:00Z","displayName":"Alice","email":"alice@example.com","providerId":"","provider":"oidc","profilePicUrl":""}`
const taggedJSON = `{"id":"2147455555","name":"tagged-devices","createdAt":null,"displayName":"","email":"","providerId":"","provider":"","profilePicUrl":""}`

// nodeJSON is one node as GET /api/v1/node returns it, with every field the
// gateway sends.
func nodeJSON(id, name, givenName, user, registerMethod, preAuthKey, tags string) string {
	return `{"id":"` + id + `","machineKey":"mkey:aa` + id + `","nodeKey":"nodekey:bb` + id + `","discoKey":"discokey:cc` + id + `",
	  "ipAddresses":["100.64.0.` + id + `","fd7a:115c:a1e0::` + id + `"],"name":"` + name + `","user":` + user + `,
	  "lastSeen":"2026-11-28T08:59:00Z","expiry":null,"preAuthKey":` + preAuthKey + `,
	  "createdAt":"2026-06-01T00:00:00Z","registerMethod":"` + registerMethod + `","givenName":"` + givenName + `",
	  "online":true,"approvedRoutes":[],"availableRoutes":[],"subnetRoutes":[],"tags":` + tags + `}`
}

// nodeKeyJSON is the pre-auth key as it appears inside a node.
func nodeKeyJSON(id string, reusable bool) string {
	r := "false"
	if reusable {
		r = "true"
	}
	return `{"user":` + aliceJSON + `,"id":"` + id + `","key":"` + maskedAuthKey + `","reusable":` + r + `,
	  "ephemeral":false,"used":true,"expiration":"2026-06-02T00:00:00Z","createdAt":"2026-06-01T00:00:00Z","aclTags":["tag:svc"]}`
}

// nodesJSON is a person's device, a proxy, the same proxy re-registered and
// renamed by headscale, and a hand-built proxy that joined with a key anyone
// may use again.
var nodesJSON = `{"nodes":[` +
	nodeJSON("3", "nas", "nas", aliceJSON, "REGISTER_METHOD_OIDC", "null", `[]`) + `,` +
	nodeJSON("4", "gitlab", "gitlab", taggedJSON, "REGISTER_METHOD_AUTH_KEY", nodeKeyJSON("12", false), `["tag:svc"]`) + `,` +
	nodeJSON("5", "gitlab", "gitlab-1", taggedJSON, "REGISTER_METHOD_AUTH_KEY", nodeKeyJSON("13", false), `["tag:svc"]`) + `,` +
	nodeJSON("6", "ollama", "ollama", taggedJSON, "REGISTER_METHOD_AUTH_KEY", nodeKeyJSON("7", true), `["tag:ai","tag:svc"]`) + `]}`

func TestListNodesDecodesTagsAndKey(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node", 200, nodesJSON)
	nodes, err := c.ListNodes(ctx(t))
	if err != nil || len(nodes) != 4 {
		t.Fatalf("list: %v, %d nodes", err, len(nodes))
	}
	if nodes[0].PreAuthKey != nil || nodes[0].KeyID() != "" {
		t.Errorf("a node that signed in interactively (preAuthKey null) decoded with a key: %+v", nodes[0].PreAuthKey)
	}
	if nodes[0].RegisterMethod != "REGISTER_METHOD_OIDC" || nodes[1].RegisterMethod != "REGISTER_METHOD_AUTH_KEY" {
		t.Errorf("registerMethod decoded as %q and %q", nodes[0].RegisterMethod, nodes[1].RegisterMethod)
	}
	if !nodes[1].HasTag("tag:svc") || nodes[1].KeyID() != "12" {
		t.Errorf("node 4 decoded as %+v", nodes[1])
	}
	// The reaper leaves a node alone on the strength of this flag.
	if nodes[1].PreAuthKey.Reusable || !nodes[3].PreAuthKey.Reusable {
		t.Errorf("reusable decoded as %v for the single-use key and %v for the reusable one",
			nodes[1].PreAuthKey.Reusable, nodes[3].PreAuthKey.Reusable)
	}
	if !nodes[3].HasTag("tag:ai") || !nodes[3].HasTag("tag:svc") {
		t.Errorf("a node with two tags decoded as %v", nodes[3].Tags)
	}
	// A masked key is not a key. Kept, it would sooner or later be stored in
	// a Secret or sent to headscale as if it could identify something.
	for _, n := range nodes {
		if n.PreAuthKey != nil && n.PreAuthKey.Key != "" {
			t.Errorf("node %s carries the masked key string %q; it must be dropped", n.ID, n.PreAuthKey.Key)
		}
	}
}

// What headscale still shows of a key is kept apart from the key itself, so
// that a Secret holding the whole key can be matched to the node that joined
// with it. Only a shown part long enough to mean something counts.
func TestMaskedKeyIsKeptOnlyAsAPrefixToMatchAgainst(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node", 200, nodesJSON)
	nodes, err := c.ListNodes(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	k := nodes[1].PreAuthKey
	if k.KeyPrefix != "hskey-auth-AbCdEfGhIjKl-" {
		t.Errorf("KeyPrefix = %q, want the masked key without its mask", k.KeyPrefix)
	}
	if !k.IssuedAs(fullAuthKey) {
		t.Errorf("the key the masked form was made from does not match it")
	}

	cases := map[string]struct {
		prefix, key string
	}{
		"another key":                 {"hskey-auth-AbCdEfGhIjKl-", "hskey-auth-MnOpQrStUvWx-0000"},
		"no key":                      {"hskey-auth-AbCdEfGhIjKl-", ""},
		"nothing shown":               {"", fullAuthKey},
		"only the scheme shown":       {"hskey-auth-", fullAuthKey},
		"seven characters shown":      {"hskey-auth-AbCdEfG", fullAuthKey},
		"a prefix of some other kind": {"hskey-api-AbCdEfGhIjKl-", "hskey-api-AbCdEfGhIjKl-0000"}, // gitleaks:allow (made-up test value)
		"the key is only the prefix":  {"hskey-auth-AbCdEfGhIjKl-", "hskey-auth-AbCdEfGhIjKl-"},
		"a masked string as the key":  {"hskey-auth-AbCdEfGhIjKl-", maskedAuthKey},
	}
	for name, tc := range cases {
		if (&PreAuthKey{KeyPrefix: tc.prefix}).IssuedAs(tc.key) {
			t.Errorf("%s: prefix %q matched key of length %d", name, tc.prefix, len(tc.key))
		}
	}
	if !(&PreAuthKey{KeyPrefix: "hskey-auth-AbCdEfGh"}).IssuedAs(fullAuthKey) {
		t.Errorf("eight characters after the scheme should be enough to match on")
	}

	// The answer to a mint carries the whole key and nothing masked.
	var minted PreAuthKey
	if err := json.Unmarshal([]byte(`{"id":"41","key":"`+fullAuthKey+`"}`), &minted); err != nil {
		t.Fatal(err)
	}
	if minted.Key != fullAuthKey || minted.KeyPrefix != "" {
		t.Errorf("a minted key decoded as Key of length %d and KeyPrefix %q", len(minted.Key), minted.KeyPrefix)
	}
}

// The reason FindNodeByKeyID exists: the same lookup by name would hand back a
// person's device, or miss a node headscale renamed on re-registration.
func TestFindNodeByKeyIDIgnoresNames(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node", 200, nodesJSON)

	n, err := c.FindNodeByKeyID(ctx(t), "13")
	if err != nil || n == nil || n.ID != "5" {
		t.Fatalf("key 13 should resolve to node 5 (renamed gitlab-1), got %+v, %v", n, err)
	}
	if n, _ := c.FindNodeByKeyID(ctx(t), "99"); n != nil {
		t.Errorf("an unused key must resolve to no node, got %+v", n)
	}
	if n, _ := c.FindNodeByKeyID(ctx(t), ""); n != nil {
		t.Error("an empty key id must never match; node 3 has no key and would otherwise be returned")
	}
	// And the hazard, pinned so nobody reintroduces delete-by-name: "nas" is a
	// person's device with no tag and no key.
	byName, _ := c.FindNodeByName(ctx(t), "nas")
	if byName == nil || byName.HasTag("tag:svc") || byName.KeyID() != "" {
		t.Fatalf("fixture changed: %+v", byName)
	}
}

func TestGetNode(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/node/4", 200, `{"node":`+
		nodeJSON("4", "gitlab", "gitlab", taggedJSON, "REGISTER_METHOD_AUTH_KEY", nodeKeyJSON("12", false), `["tag:svc"]`)+`}`)
	n, err := c.GetNode(ctx(t), "4")
	if err != nil || n.ID != "4" || !n.HasTag("tag:svc") || n.KeyID() != "12" {
		t.Fatalf("get: %+v, %v", n, err)
	}
	f.on("GET", "/api/v1/node/404", 404, `{"message":"node not found"}`)
	if _, err := c.GetNode(ctx(t), "404"); !NotFound(err) {
		t.Errorf("a missing node should be NotFound, got %v", err)
	}
}

// keysJSON is GET /api/v1/preauthkey: every key of every user, whatever the
// request asks for. Key 20 belongs to nobody (its user is null) and key 30 to
// someone else; both come back all the same.
var keysJSON = `{"preAuthKeys":[
  {"user":` + aliceJSON + `,"id":"12","key":"` + maskedAuthKey + `","reusable":false,"ephemeral":false,"used":true,
   "expiration":"2026-11-29T00:00:00Z","createdAt":"2026-11-28T00:00:00Z","aclTags":["tag:svc"]},
  {"user":` + aliceJSON + `,"id":"13","key":"hskey-auth-MnOpQrStUvWx-***","reusable":false,"ephemeral":false,"used":false,
   "expiration":"2026-11-20T00:00:00Z","createdAt":"2026-11-19T00:00:00Z","aclTags":["tag:svc"]},
  {"user":null,"id":"20","key":"hskey-auth-000000000000-***","reusable":true,"ephemeral":false,"used":true,
   "expiration":"2027-01-01T00:00:00Z","createdAt":"2026-01-01T00:00:00Z","aclTags":["tag:svc"]},
  {"user":{"id":"9","name":"bob","createdAt":"2026-01-02T00:00:00Z","displayName":"","email":"bob@example.com","providerId":"","provider":"","profilePicUrl":""},
   "id":"30","key":"hskey-auth-111111111111-***","reusable":false,"ephemeral":true,"used":false,
   "expiration":"2026-12-01T00:00:00Z","createdAt":"2026-11-01T00:00:00Z","aclTags":[]}]}`

// Headscale 0.29.3 ignores ?user= on this call (ListPreAuthKeysRequest has
// no fields) and answers with every key there is. The client used to send
// the parameter and trust the answer to be one user's keys.
func TestListPreAuthKeysIsEveryUsersKeys(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/preauthkey", 200, keysJSON)
	keys, err := c.ListPreAuthKeys(ctx(t))
	if err != nil || len(keys) != 4 {
		t.Fatalf("list keys: %v, %d", err, len(keys))
	}
	if len(f.calls) != 1 {
		t.Errorf("%d requests for one listing; no user needs resolving for a call that takes none", len(f.calls))
	}
	if q := f.last().Query; q != "" {
		t.Errorf("query = %q; headscale ignores it, and sending it reads as if the answer were filtered", q)
	}
	if keys[2].User.ID != "" || keys[2].ID != "20" || !keys[2].Reusable {
		t.Errorf("the key with a null user decoded as %+v", keys[2])
	}
	if keys[3].User.Name != "bob" {
		t.Errorf("another user's key decoded as %+v", keys[3])
	}
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	if keys[0].Expired(now) || !keys[1].Expired(now) || keys[1].Used {
		t.Errorf("key 13 is the unused, lapsed one a caller should re-mint: %+v", keys)
	}
	for _, k := range keys {
		if k.Key != "" {
			t.Errorf("key %s came back with the masked string %q; it must be dropped", k.ID, k.Key)
		}
	}
}

// One listing, and the key is picked out by its id, which is unique across
// users. Matching on anything else would pick up somebody else's key.
func TestFindPreAuthKey(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/preauthkey", 200, keysJSON)

	k, err := c.FindPreAuthKey(ctx(t), "13")
	if err != nil || k == nil || k.ID != "13" || k.Used {
		t.Fatalf("FindPreAuthKey(13) = %+v, %v", k, err)
	}
	if len(f.calls) != 1 {
		t.Errorf("%d requests to find one key, want one listing", len(f.calls))
	}
	if k, err := c.FindPreAuthKey(ctx(t), "20"); err != nil || k == nil || !k.Reusable {
		t.Errorf("a key whose user is null was not found: %+v, %v", k, err)
	}
	if k, err := c.FindPreAuthKey(ctx(t), "99"); err != nil || k != nil {
		t.Errorf("an id headscale does not list = %+v, %v; want nil, nil", k, err)
	}
	before := len(f.calls)
	if k, err := c.FindPreAuthKey(ctx(t), ""); err != nil || k != nil {
		t.Errorf("an empty id = %+v, %v; want nil, nil", k, err)
	}
	if len(f.calls) != before {
		t.Errorf("an empty id was sent to headscale")
	}

	f.on("GET", "/api/v1/preauthkey", 503, `{"message":"starting"}`)
	if k, err := c.FindPreAuthKey(ctx(t), "13"); err == nil {
		t.Errorf("a failed listing read as %+v, nil; not listed and could not ask must differ", k)
	}
}

// Headscale 0.29.3 expires a key by its numeric id and nothing else. The
// client used to send {user, key}, which that version does not accept, so a
// key that should have been withdrawn stayed valid until its date.
func TestExpirePreAuthKeySendsOnlyTheID(t *testing.T) {
	f, c := newFake(t)
	f.on("POST", "/api/v1/preauthkey/expire", 200, `{}`)
	if err := c.ExpirePreAuthKey(ctx(t), "12"); err != nil {
		t.Fatalf("expire: %v", err)
	}
	if len(f.calls) != 1 {
		t.Errorf("%d requests to expire one key; the id needs no user lookup", len(f.calls))
	}
	got := f.last()
	if got.Method != "POST" || got.Path != "/api/v1/preauthkey/expire" {
		t.Errorf("sent %s %s", got.Method, got.Path)
	}
	if len(got.Body) != 1 || got.Body["id"] != "12" {
		t.Errorf("body = %v, want exactly id 12 and nothing else", got.Body)
	}

	// Without an id there is nothing to name the key by. Sending an empty
	// one would be answered with an error about the request, or worse.
	before := len(f.calls)
	if err := c.ExpirePreAuthKey(ctx(t), ""); err == nil {
		t.Errorf("expiring with no id reported success")
	}
	if len(f.calls) != before {
		t.Errorf("a request with no key id was sent")
	}

	f.on("POST", "/api/v1/preauthkey/expire", 500, `{"message":"boom"}`)
	if err := c.ExpirePreAuthKey(ctx(t), "12"); err == nil {
		t.Errorf("a 500 on expire must be an error")
	}
}
