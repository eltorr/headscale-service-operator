package headscale

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests cover where the API key comes from and what happens when
// headscale stops accepting it. The key used to be read once from the
// environment, so replacing an expired one meant restarting the operator,
// and nothing but a wall of 401s in the log said it had expired at all.

// keyFile writes an API key the way a mounted Secret presents one.
func keyFile(t *testing.T, key string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apikey")
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// rotate replaces the file the way the kubelet updates a Secret volume: a
// new file renamed over the old, never a write in place.
func rotate(t *testing.T, path, key string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// fileClient is a client reading its key from path, on a clock the test
// moves, talking to a fake that accepts every call.
func fileClient(t *testing.T, envKey, path string) (*fake, *Client, *time.Time) {
	t.Helper()
	f, base := newFake(t)
	f.on("GET", "/api/v1/node", 200, `{"nodes":[]}`)
	c, _, err := NewFromSettings(base.BaseURL, envKey, path)
	if err != nil {
		t.Fatalf("NewFromSettings: %v", err)
	}
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	if c.Keys != nil {
		c.Keys.now = func() time.Time { return now }
		// The file was first read by the wall clock, before the test's
		// clock was in place. Left like that, the first read is in this
		// clock's future from the moment the real date passes the one
		// above, and the file is never looked at again.
		c.Keys.read = now
	}
	return f, c, &now
}

func sentKey(t *testing.T, f *fake, c *Client) string {
	t.Helper()
	if _, err := c.ListNodes(context.Background()); err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	return f.last().Auth
}

func TestKeyIsReadFromFile(t *testing.T) {
	// A trailing newline is what `kubectl create secret --from-file` and
	// most editors leave; sent as part of the key it would be refused.
	f, c, _ := fileClient(t, "", keyFile(t, "file-key\n"))
	if got := sentKey(t, f, c); got != "Bearer file-key" {
		t.Errorf("Authorization = %q, want the file's key", got)
	}
}

func TestRotatedKeyFileIsPickedUpWithoutRestart(t *testing.T) {
	path := keyFile(t, "old-key")
	f, c, now := fileClient(t, "", path)
	if got := sentKey(t, f, c); got != "Bearer old-key" {
		t.Fatalf("Authorization = %q before rotation", got)
	}

	rotate(t, path, "new-key\n")
	// Not re-read on every request: the file is looked at again only once
	// the last look is a few seconds old.
	if got := sentKey(t, f, c); got != "Bearer old-key" {
		t.Errorf("Authorization = %q straight after rotation, want the file not re-read yet", got)
	}
	*now = now.Add(keyFileInterval)
	if got := sentKey(t, f, c); got != "Bearer new-key" {
		t.Errorf("Authorization = %q after rotation, want the new key with no restart", got)
	}
}

func TestKeyFileWinsOverEnvironment(t *testing.T) {
	f, base := newFake(t)
	f.on("GET", "/api/v1/node", 200, `{"nodes":[]}`)
	c, fileOverEnv, err := NewFromSettings(base.BaseURL, "env-key", keyFile(t, "file-key"))
	if err != nil {
		t.Fatal(err)
	}
	if !fileOverEnv {
		t.Errorf("both were set and the caller was not told, so it cannot say which one is in use")
	}
	if got := sentKey(t, f, c); got != "Bearer file-key" {
		t.Errorf("Authorization = %q, want the file's key", got)
	}
}

func TestEnvironmentKeyStillWorks(t *testing.T) {
	f, base := newFake(t)
	f.on("GET", "/api/v1/node", 200, `{"nodes":[]}`)
	c, fileOverEnv, err := NewFromSettings(base.BaseURL, "env-key", "")
	if err != nil {
		t.Fatal(err)
	}
	if fileOverEnv {
		t.Errorf("reported a file in use when none was given")
	}
	if got := sentKey(t, f, c); got != "Bearer env-key" {
		t.Errorf("Authorization = %q, want the environment's key", got)
	}
}

func TestMissingOrEmptyKeyFailsAtStartup(t *testing.T) {
	if _, _, err := NewFromSettings("http://x", "", ""); err == nil {
		t.Errorf("no key at all was accepted")
	}
	if _, _, err := NewFromSettings("http://x", "", filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Errorf("a key file that does not exist was accepted")
	}
	// The environment key is not a fallback for a broken file: the operator
	// would run on the key its owner meant to replace.
	if _, _, err := NewFromSettings("http://x", "env-key", keyFile(t, " \n")); err == nil {
		t.Errorf("an empty key file was accepted")
	}
}

// A file that cannot be read for a moment must not take the operator down
// or blank its key; the last good key is used until the file is back.
func TestUnreadableKeyFileKeepsTheLastKey(t *testing.T) {
	path := keyFile(t, "old-key")
	f, c, now := fileClient(t, "", path)
	sentKey(t, f, c)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(keyFileInterval)
	if got := sentKey(t, f, c); got != "Bearer old-key" {
		t.Errorf("Authorization = %q with the file gone, want the last key", got)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(keyFileInterval)
	if got := sentKey(t, f, c); got != "Bearer old-key" {
		t.Errorf("Authorization = %q with the file empty, want the last key", got)
	}
	rotate(t, path, "new-key")
	*now = now.Add(keyFileInterval)
	if got := sentKey(t, f, c); got != "Bearer new-key" {
		t.Errorf("Authorization = %q once the file is back", got)
	}
}

// Reconciles run in parallel and share one client.
func TestKeyFileIsSafeForConcurrentUse(t *testing.T) {
	path := keyFile(t, "old-key")
	f, c, _ := fileClient(t, "", path)
	c.Keys.now = time.Now
	c.Keys.interval = 0
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				if _, err := c.ListNodes(context.Background()); err != nil {
					t.Errorf("list nodes: %v", err)
				}
			}
		}()
	}
	rotate(t, path, "new-key")
	for i := 0; i < 8; i++ {
		<-done
	}
	if got := sentKey(t, f, c); got != "Bearer new-key" {
		t.Errorf("Authorization = %q after rotation", got)
	}
}

func TestUnauthorized(t *testing.T) {
	for status, want := range map[int]bool{401: true, 403: true, 404: false, 500: false, 503: false} {
		f, c := newFake(t)
		f.on("GET", "/api/v1/node", status, `{"message":"x"}`)
		_, err := c.ListNodes(context.Background())
		if got := Unauthorized(err); got != want {
			t.Errorf("status %d: Unauthorized = %v, want %v", status, got, want)
		}
	}
	if Unauthorized(nil) || Unauthorized(context.DeadlineExceeded) {
		t.Errorf("a non-API error counted as a rejected key")
	}
}

// authCheck is a readiness check against a fake, on a clock the test moves.
func authCheck(t *testing.T) (*fake, *AuthCheck, *time.Time) {
	t.Helper()
	f, c := newFake(t)
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	a := NewAuthCheck(c)
	a.now = func() time.Time { return now }
	return f, a, &now
}

func probe() *http.Request {
	return httptest.NewRequest(http.MethodGet, "/readyz", nil)
}

// What happened on this cluster to another component: the key expired,
// every call came back 401, and readiness went on saying all was well.
func TestReadinessFailsWhenTheKeyIsRejectedAndRecovers(t *testing.T) {
	for _, status := range []int{401, 403} {
		f, a, now := authCheck(t)
		f.on("GET", authCheckPath, 200, `{"users":[]}`)
		if err := a.Ready(probe()); err != nil {
			t.Fatalf("ready with a good key: %v", err)
		}
		if got := f.last().Auth; got != "Bearer test-key" {
			t.Errorf("the readiness call was not authenticated (Authorization %q); it would pass with a dead key", got)
		}

		f.on("GET", authCheckPath, status, `Unauthorized`)
		*now = now.Add(authCheckTTL)
		err := a.Ready(probe())
		if err == nil {
			t.Fatalf("status %d: still ready with a rejected key", status)
		}
		if strings.Contains(err.Error(), "test-key") {
			t.Errorf("the readiness error contains the key: %v", err)
		}

		// The owner replaces the key; nothing is restarted.
		f.on("GET", authCheckPath, 200, `{"users":[]}`)
		*now = now.Add(authCheckTTL)
		if err := a.Ready(probe()); err != nil {
			t.Errorf("status %d: not ready again after the key was replaced: %v", status, err)
		}
	}
}

// The kubelet probes every few seconds; headscale must not be asked each time.
func TestReadinessVerdictIsCached(t *testing.T) {
	f, a, now := authCheck(t)
	f.on("GET", authCheckPath, 401, `Unauthorized`)
	for i := 0; i < 5; i++ {
		if err := a.Ready(probe()); err == nil {
			t.Fatalf("ready with a rejected key")
		}
		*now = now.Add(authCheckTTL / 10)
	}
	if got := len(f.calls); got != 1 {
		t.Errorf("%d calls to headscale for 5 probes inside one cache period, want 1", got)
	}
}

// Readiness answers one question: is the key accepted. Headscale being down
// or slow is not an answer to it, and is somebody else's alert.
func TestReadinessDoesNotFailOnAnOutage(t *testing.T) {
	f, a, now := authCheck(t)
	f.on("GET", authCheckPath, 503, `{"message":"starting"}`)
	if err := a.Ready(probe()); err != nil {
		t.Errorf("a 503 from headscale was reported as a rejected key: %v", err)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	a.client.BaseURL = srv.URL
	*now = now.Add(authCheckTTL)
	if err := a.Ready(probe()); err != nil {
		t.Errorf("an unreachable headscale was reported as a rejected key: %v", err)
	}
}

// The tests below cover the operator finding out when its own key runs out.
// Headscale has no "which key am I" call. GET /api/v1/apikey lists every API
// key with its prefix masked ("hskey-api-<12 characters>-***"), and the
// token in use begins with that prefix once the "***" is taken off.

const (
	ownToken   = "hskey-api-AbCdEfGhIjKl-0000000000000000000000000000000000000000000000000000000000000000"
	otherToken = "hskey-api-MnOpQrStUvWx-1111111111111111111111111111111111111111111111111111111111111111"
)

// apiKeysJSON is GET /api/v1/apikey as headscale 0.29.3 answers it: an
// expired key, the one ownToken belongs to, and one never used.
const apiKeysJSON = `{"apiKeys":[
  {"id":"1","prefix":"hskey-api-ZzYyXxWwVvUu-***","expiration":"2026-11-26T00:00:00Z","createdAt":"2026-08-28T00:00:00Z","lastSeen":"2026-11-25T23:59:00Z"},
  {"id":"2","prefix":"hskey-api-AbCdEfGhIjKl-***","expiration":"2027-02-26T09:00:00Z","createdAt":"2026-11-28T09:00:00Z","lastSeen":"2026-11-28T09:00:05Z"},
  {"id":"3","prefix":"hskey-api-MnOpQrStUvWx-***","expiration":"2026-12-05T09:00:00Z","createdAt":"2026-11-05T09:00:00Z","lastSeen":null}]}`

func TestListAPIKeysDecodes(t *testing.T) {
	f, c := newFake(t)
	f.on("GET", "/api/v1/apikey", 200, apiKeysJSON)
	keys, err := c.ListAPIKeys(context.Background())
	if err != nil || len(keys) != 3 {
		t.Fatalf("list API keys: %v, %d", err, len(keys))
	}
	if keys[1].ID != "2" || keys[1].Prefix != "hskey-api-AbCdEfGhIjKl-***" || keys[1].Expiration.IsZero() || keys[1].CreatedAt.IsZero() {
		t.Errorf("key 2 decoded as %+v", keys[1])
	}
	if !keys[2].LastSeen.IsZero() {
		t.Errorf("a null lastSeen decoded as %v", keys[2].LastSeen)
	}
}

func TestOwnAPIKeyExpiryFindsTheKeyInUse(t *testing.T) {
	f, base := newFake(t)
	f.on("GET", "/api/v1/apikey", 200, apiKeysJSON)
	c := New(base.BaseURL, ownToken)

	exp, found, err := c.OwnAPIKeyExpiry(context.Background())
	if err != nil || !found {
		t.Fatalf("OwnAPIKeyExpiry = %v, %v, %v; want the key found", exp, found, err)
	}
	if want := time.Date(2027, 2, 26, 9, 0, 0, 0, time.UTC); !exp.Equal(want) {
		t.Errorf("expiry = %v, want key 2's %v", exp, want)
	}
}

// The token comes from wherever the client takes it for its requests, so a
// rotated key file is followed here too.
func TestOwnAPIKeyExpiryFollowsTheKeyFile(t *testing.T) {
	path := keyFile(t, ownToken+"\n")
	f, c, now := fileClient(t, "", path)
	f.on("GET", "/api/v1/apikey", 200, apiKeysJSON)

	exp, found, err := c.OwnAPIKeyExpiry(context.Background())
	if err != nil || !found || exp.Year() != 2027 {
		t.Fatalf("before rotation: %v, %v, %v", exp, found, err)
	}
	rotate(t, path, otherToken)
	*now = now.Add(keyFileInterval)
	exp, found, err = c.OwnAPIKeyExpiry(context.Background())
	if err != nil || !found {
		t.Fatalf("after rotation: %v, %v, %v", exp, found, err)
	}
	if want := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC); !exp.Equal(want) {
		t.Errorf("expiry = %v after rotation, want key 3's %v", exp, want)
	}
}

// Not finding the key is an answer, not a failure: an older headscale lists
// prefixes in another form, and a key can be deleted from the list while a
// request is in flight.
func TestOwnAPIKeyExpiryNotFoundIsNotAnError(t *testing.T) {
	const token = "hskey-api-QqQqQqQqQqQq-2222222222222222222222222222222222222222222222222222222222222222"
	for name, body := range map[string]string{
		"no key with that prefix": apiKeysJSON,
		"no keys":                 `{"apiKeys":[]}`,
		// A prefix that is empty once unmasked is a prefix of every token.
		"only a mask":  `{"apiKeys":[{"id":"1","prefix":"***","expiration":"2027-01-01T00:00:00Z"}]}`,
		"empty prefix": `{"apiKeys":[{"id":"1","prefix":"","expiration":"2027-01-01T00:00:00Z"}]}`,
		// Two candidates are no identification at all.
		"two keys match": `{"apiKeys":[
		  {"id":"1","prefix":"hskey-api-QqQqQqQqQqQq-***","expiration":"2027-01-01T00:00:00Z"},
		  {"id":"2","prefix":"hskey-api-QqQqQqQqQqQq-***","expiration":"2028-01-01T00:00:00Z"}]}`,
	} {
		f, base := newFake(t)
		f.on("GET", "/api/v1/apikey", 200, body)
		exp, found, err := New(base.BaseURL, token).OwnAPIKeyExpiry(context.Background())
		if err != nil || found || !exp.IsZero() {
			t.Errorf("%s: OwnAPIKeyExpiry = %v, %v, %v; want zero, false, nil", name, exp, found, err)
		}
	}
}

func TestOwnAPIKeyExpiryNeverRepeatsTheToken(t *testing.T) {
	for _, status := range []int{401, 500} {
		f, base := newFake(t)
		f.on("GET", "/api/v1/apikey", status, `{"message":"no"}`)
		c := New(base.BaseURL, ownToken)
		_, found, err := c.OwnAPIKeyExpiry(context.Background())
		if err == nil || found {
			t.Fatalf("status %d: found=%v err=%v; want an error", status, found, err)
		}
		if Unauthorized(err) != (status == 401) {
			t.Errorf("status %d: Unauthorized(err) = %v", status, Unauthorized(err))
		}
		// Not the token, and not the part of it that is secret either.
		if strings.Contains(err.Error(), ownToken) || strings.Contains(err.Error(), ownToken[len("hskey-api-AbCdEfGhIjKl-"):]) {
			t.Errorf("status %d: the error contains the key: %v", status, err)
		}
	}
}
