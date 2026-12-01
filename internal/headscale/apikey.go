// Where the API key comes from, and noticing when headscale stops taking it.
//
// An API key expires. When the operator's does, every call returns 401:
// nothing can be minted, and no finalizer can remove its node, so routes,
// Services and whole namespaces hang in Terminating. The key used to be
// read once from the environment, so replacing it meant restarting the
// operator, and readiness was a ping that stayed green throughout.
package headscale

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// keyFileInterval is how stale the client's copy of the key file may be. The
// kubelet takes up to a minute to refresh a mounted Secret, so a few seconds
// more cost nothing, and the file is not read on every request.
const keyFileInterval = 5 * time.Second

// KeyFile is an API key kept in a file, typically a mounted Secret, and read
// again when the copy in memory is a few seconds old. Replacing the file is
// therefore all it takes to rotate the key.
//
// Nothing here logs or returns the key, or any part of it, in an error.
type KeyFile struct {
	path     string
	interval time.Duration
	now      func() time.Time

	mu   sync.Mutex
	key  string
	read time.Time
}

// NewKeyFile reads path once, so a wrong path or an empty file is found at
// startup rather than on the first reconcile.
func NewKeyFile(path string) (*KeyFile, error) {
	f := &KeyFile{path: path, interval: keyFileInterval, now: time.Now}
	key, err := f.load()
	if err != nil {
		return nil, err
	}
	f.key, f.read = key, f.now()
	return f, nil
}

func (f *KeyFile) load() (string, error) {
	b, err := os.ReadFile(f.path)
	if err != nil {
		return "", fmt.Errorf("read API key file: %w", err)
	}
	// Files written by hand or by kubectl end in a newline, which is not
	// part of the key.
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", fmt.Errorf("API key file %s is empty", f.path)
	}
	return key, nil
}

// Key returns the current key. The whole file is re-read rather than its
// modification time compared: it is a few dozen bytes, and a Secret volume
// is updated by swapping a symlink, which a timestamp check can miss.
//
// A file that has gone missing or empty since it was last read does not
// blank the key: the last good one is used until the file is back. If that
// key is dead, headscale says so, which is reported like any rejected key.
func (f *KeyFile) Key() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if now.Sub(f.read) < f.interval {
		return f.key
	}
	f.read = now
	if key, err := f.load(); err == nil {
		f.key = key
	}
	return f.key
}

// NewFromSettings builds a client from the two ways the operator can be
// given its key: envKey (HEADSCALE_APIKEY, read once, needs a restart to
// change) and keyFile (HEADSCALE_APIKEY_FILE, followed as it changes). The
// file wins when both are set; fileOverEnv says so, for the caller to log.
// A file that is set but unusable is an error even when envKey is present:
// falling back would quietly run on the key its owner meant to replace.
func NewFromSettings(baseURL, envKey, keyFile string) (c *Client, fileOverEnv bool, err error) {
	if keyFile == "" {
		if envKey == "" {
			return nil, false, errors.New("no API key: set HEADSCALE_APIKEY_FILE to a mounted Secret file, or HEADSCALE_APIKEY")
		}
		return New(baseURL, envKey), false, nil
	}
	keys, err := NewKeyFile(keyFile)
	if err != nil {
		return nil, false, err
	}
	c = New(baseURL, "")
	c.Keys = keys
	return c, envKey != "", nil
}

// apiKey is the key to send with the next request.
func (c *Client) apiKey() string {
	if c.Keys != nil {
		return c.Keys.Key()
	}
	return c.APIKey
}

// Unauthorized reports whether an error is headscale refusing the API key
// itself (401 or 403), as opposed to the request. Retrying cannot help; the
// key has to be replaced.
func Unauthorized(err error) bool {
	var ae *APIError
	if !asAPIError(err, &ae) {
		return false
	}
	return ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden
}

// RotateHint is how to replace a rejected key, for log lines and Events.
const RotateHint = "create a new key with `headscale apikeys create` and put it in the operator's API-key Secret; " +
	"with HEADSCALE_APIKEY_FILE it is picked up within about a minute, with HEADSCALE_APIKEY the operator must be restarted"

// authCheckPath is the call readiness makes. It has to be one headscale
// answers only to a valid key, and listing users is one the operator already
// depends on for every mint; /api/v1/health is not used because nothing
// here establishes that it is refused without a key. The list is short and
// its body is not decoded.
const authCheckPath = "/api/v1/user"

const (
	// authCheckTTL is how long one answer serves readiness probes, so a
	// probe every few seconds is not a request to headscale every few
	// seconds. It is also the longest a replaced key takes to show as ready.
	authCheckTTL = 30 * time.Second
	// authCheckTimeout keeps a hung headscale from holding the probe open
	// until the kubelet gives up on it and counts a failure.
	authCheckTimeout = 3 * time.Second
)

// CheckAuth makes one cheap authenticated call. Unauthorized(err) is true
// when headscale refused the key.
func (c *Client) CheckAuth(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, authCheckPath, nil, nil)
}

// AuthCheck is the operator's readiness: not ready while headscale rejects
// its API key.
//
// It answers that one question. Headscale being unreachable, slow or
// erroring is not evidence about the key, and leaves the operator ready:
// reconciles retry by themselves once headscale is back, whereas a rejected
// key stays rejected until a person replaces it, which is what needs to be
// visible.
type AuthCheck struct {
	client *Client
	now    func() time.Time

	mu      sync.Mutex
	checked time.Time
	err     error
}

func NewAuthCheck(c *Client) *AuthCheck {
	return &AuthCheck{client: c, now: time.Now}
}

// Ready has the signature of a controller-runtime healthz.Checker.
func (a *AuthCheck) Ready(req *http.Request) error {
	// Held across the call so simultaneous probes share one answer instead
	// of each asking headscale.
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !a.checked.IsZero() && now.Sub(a.checked) < authCheckTTL {
		return a.err
	}
	ctx, cancel := context.WithTimeout(req.Context(), authCheckTimeout)
	defer cancel()
	err := a.client.CheckAuth(ctx)
	a.checked = now
	a.err = nil
	if Unauthorized(err) {
		var ae *APIError
		asAPIError(err, &ae)
		a.err = fmt.Errorf("headscale rejected the operator's API key (HTTP %d): it has expired or been revoked. To replace it, %s", ae.Status, RotateHint)
	}
	return a.err
}

// APIKey is one entry of headscale's API key list. Prefix is the start of
// the key with the secret part masked ("hskey-api-<12 characters>-***"); the
// key itself is shown once, when it is created, and never again.
type APIKey struct {
	ID         string    `json:"id"`
	Prefix     string    `json:"prefix"`
	Expiration time.Time `json:"expiration"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeen   time.Time `json:"lastSeen"`
}

// ListAPIKeys returns every API key headscale has.
func (c *Client) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	var out struct {
		APIKeys []APIKey `json:"apiKeys"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/apikey", nil, &out); err != nil {
		return nil, err
	}
	return out.APIKeys, nil
}

// OwnAPIKeyExpiry reports when the key this client sends runs out.
//
// Headscale has no call that answers "which key is this", so the key is
// looked for in the list: a listed prefix with its mask taken off is the
// start of exactly one token, the one it belongs to. found is false when no
// entry, or more than one, fits; that is not an error, only nothing learned.
//
// The token is compared here and goes no further: it is not returned, and
// no error from this function contains it or any part of it.
func (c *Client) OwnAPIKeyExpiry(ctx context.Context) (expiration time.Time, found bool, err error) {
	keys, err := c.ListAPIKeys(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	token := c.apiKey()
	var own *APIKey
	for i := range keys {
		prefix := strings.TrimSuffix(keys[i].Prefix, keyMask)
		// An empty prefix is the start of every token.
		if prefix == "" || !strings.HasPrefix(token, prefix) {
			continue
		}
		if own != nil {
			return time.Time{}, false, nil
		}
		own = &keys[i]
	}
	if own == nil {
		return time.Time{}, false, nil
	}
	return own.Expiration, true, nil
}
