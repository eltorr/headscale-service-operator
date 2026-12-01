// Package headscale is a client for headscale's v1 HTTP API.
//
// It exists because the Tailscale Kubernetes operator speaks Tailscale's v2
// control API, and headscale implements neither that API nor a compatible one.
// Upstream tracks this as juanfont/headscale#3086 and has classified it as out
// of scope, so anything wanting to drive headscale from Kubernetes has to talk
// to this API directly.
//
// The surface here is deliberately narrow: only what the operator needs to
// create a node's credential, tag it, and remove it again.
package headscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Client talks to headscale's gRPC-gateway HTTP API.
type Client struct {
	BaseURL string
	// APIKey is a key fixed for the life of the process. Keys, when set,
	// is used instead and follows a file as it is replaced.
	APIKey string
	Keys   *KeyFile
	HTTP   *http.Client
}

func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		// Headscale is in-cluster; a generous but bounded timeout keeps a wedged
		// control plane from stalling the whole reconcile queue.
		// No redirect is followed: the key goes with a request wherever it goes,
		// and headscale redirects none of these.
		HTTP: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

// PreAuthKey is the credential a proxy pod uses to join the mesh.
//
// User is an object in 0.29's responses (the gateway expands the numeric id
// to the full user record); only the identifying fields are kept here. It is
// null for a key that belongs to no user, which decodes to the zero User.
//
// Key is the credential itself and is set only on the answer to a mint.
// Everywhere else -- key listings, the key inside a node -- headscale sends
// a masked form ("hskey-auth-<12 characters>-***"), which is dropped on
// decoding: it cannot register anything, and kept it would sooner or later be
// stored or compared as if it were the key. A key is identified by its ID.
//
// KeyPrefix is what the masked form still shows, with the mask taken off
// ("hskey-auth-<12 characters>-"). It is never a credential and is never
// sent anywhere; its one use is IssuedAs, which matches a key somebody
// already holds to the record headscale keeps of it.
type PreAuthKey struct {
	ID        string   `json:"id"`
	Key       string   `json:"key"`
	KeyPrefix string   `json:"-"`
	User      User     `json:"user"`
	Reusable  bool     `json:"reusable"`
	Ephemeral bool     `json:"ephemeral"`
	Used      bool     `json:"used"`
	ACLTags   []string `json:"aclTags"`
	// Expiration and CreatedAt let a caller tell a key that was never used and
	// has lapsed (re-mint) from one that is still good (wait). Zero when
	// headscale omits them.
	Expiration time.Time `json:"expiration"`
	CreatedAt  time.Time `json:"createdAt"`
}

// keyMask is how headscale ends a secret it will not show again.
const keyMask = "***"

// UnmarshalJSON decodes a key and drops a masked key string; see PreAuthKey.
func (k *PreAuthKey) UnmarshalJSON(b []byte) error {
	// The alias has the fields without this method, so decoding into it
	// does not come back here.
	type plain PreAuthKey
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if strings.HasSuffix(p.Key, keyMask) {
		p.KeyPrefix = strings.TrimSuffix(p.Key, keyMask)
		p.Key = ""
	}
	*k = PreAuthKey(p)
	return nil
}

// authKeyScheme starts every pre-auth key string headscale 0.29 issues.
const authKeyScheme = "hskey-auth-"

// minShownKey is the least of a key headscale must still show for a match on
// it to mean anything: the scheme, which every key shares, and eight
// characters of the key's own. Headscale shows twelve.
const minShownKey = len(authKeyScheme) + 8

// IssuedAs reports whether key is the key string this record was issued as,
// going by the part of it headscale still shows. It is how a proxy enrolled
// before key ids were recorded is matched to its node: its Secret holds the
// whole key, and the node carries the masked one.
//
// A record that shows too little to tell one key from another matches
// nothing, and neither does a string that is itself masked or stops where
// the shown part does: neither is a key.
func (k *PreAuthKey) IssuedAs(key string) bool {
	if !k.ShowsKey() {
		return false
	}
	if strings.HasSuffix(key, keyMask) || len(key) <= len(k.KeyPrefix) {
		return false
	}
	return strings.HasPrefix(key, k.KeyPrefix)
}

// ShowsKey reports whether headscale showed enough of this key for IssuedAs
// to tell it from another. Only then does IssuedAs answering false mean "a
// different key" rather than "cannot say".
func (k *PreAuthKey) ShowsKey() bool {
	return k != nil && len(k.KeyPrefix) >= minShownKey && strings.HasPrefix(k.KeyPrefix, authKeyScheme)
}

// LooksLikeAuthKey reports whether s has the shape of a whole pre-auth key:
// long enough, and of the right scheme, for IssuedAs to match it to
// anything. It says so without a call to headscale.
func LooksLikeAuthKey(s string) bool {
	return len(s) > minShownKey && strings.HasPrefix(s, authKeyScheme) && !strings.HasSuffix(s, keyMask)
}

// Expired reports whether the key can no longer register a node. A zero
// Expiration means headscale did not say, which is treated as not expired.
func (k *PreAuthKey) Expired(now time.Time) bool {
	return !k.Expiration.IsZero() && !now.Before(k.Expiration)
}

// User is a headscale account. The preauthkey endpoints REQUIRE the numeric
// ID in requests -- sending the name yields a protobuf decode error
// ("invalid value for uint64 field user"), because the gateway maps the JSON
// user field onto a uint64. Names appear only in responses.
type User struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Node is a registered mesh member.
//
// Field names follow the gRPC-gateway's camelCase, which differs from the
// snake_case the headscale CLI emits for the same objects -- do not copy tags
// from `headscale nodes list -o json` when adding fields here.
//
// Tags is a single field in headscale 0.29; earlier releases split it into
// valid/forced/invalid. Getting this wrong decodes to an empty slice rather
// than an error, which would make the reaper think every node is untagged.
type Node struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	GivenName   string   `json:"givenName"`
	IPAddresses []string `json:"ipAddresses"`
	Online      bool     `json:"online"`
	Tags        []string `json:"tags"`
	// Tagged nodes are reparented to a synthetic "tagged-devices" user rather
	// than the human who registered them, so ownership cannot be used to decide
	// what a node belongs to. Match on tags.
	User struct {
		Name string `json:"name"`
	} `json:"user"`
	// PreAuthKey is the key the node registered with, when it used one. Its ID
	// is the only reliable link between a credential the operator minted and
	// the node that resulted: names are chosen by the node and de-duplicated by
	// headscale, so they cannot identify ownership. It is null for a node that
	// signed in interactively.
	PreAuthKey *PreAuthKey `json:"preAuthKey,omitempty"`
	// RegisterMethod is how the node joined: "REGISTER_METHOD_AUTH_KEY" with
	// a pre-auth key, "REGISTER_METHOD_OIDC" interactively. Kept for log
	// lines; whether PreAuthKey is set is what decisions are made on.
	RegisterMethod string `json:"registerMethod"`
}

// KeyID returns the id of the pre-auth key the node registered with, or "".
func (n *Node) KeyID() string {
	if n.PreAuthKey == nil {
		return ""
	}
	return n.PreAuthKey.ID
}

// HasTag reports whether the node carries the given ACL tag.
func (n *Node) HasTag(tag string) bool {
	for _, t := range n.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey())
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	// No answer the operator asks for comes near this. Without a limit, a
	// headscale that sent an endless body would be read until the operator
	// ran out of memory.
	answer := io.LimitReader(resp.Body, maxResponseBytes)

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The body carries headscale's error message; without it callers get a
		// bare status code and no idea which field was rejected.
		var msg struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(answer).Decode(&msg)
		return &APIError{Status: resp.StatusCode, Method: method, Path: path, Message: msg.Message}
	}
	if out == nil {
		// Read, so that the connection is used again and not opened anew for
		// every write.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}
	// An empty 2xx body is a valid answer to several calls (delete, expire);
	// leave out untouched rather than failing the caller on io.EOF.
	if err := json.NewDecoder(answer).Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// APIError carries headscale's own message so failures are diagnosable.
type APIError struct {
	Status  int
	Method  string
	Path    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("headscale %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

// NotFound reports whether an error is headscale saying the object is gone.
// Callers treat this as success when deleting -- a node that no longer exists
// is the desired end state, not a failure to be retried forever.
func NotFound(err error) bool {
	var ae *APIError
	if ok := asAPIError(err, &ae); !ok {
		return false
	}
	return ae.Status == http.StatusNotFound
}

func asAPIError(err error, target **APIError) bool {
	for err != nil {
		if ae, ok := err.(*APIError); ok {
			*target = ae
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// Health reports whether headscale is reachable and serving.
func (c *Client) Health(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/api/v1/health", nil, nil)
}

// CreatePreAuthKey mints a credential for exactly one proxy.
//
// Single-use and non-reusable on purpose. A reusable key left lying about is a
// standing credential to join the mesh; scoping one key to one node means
// revoking it revokes exactly that node's ability to re-register.
//
// user may be a name or a numeric id; names are resolved first because the
// API accepts only ids (see User).
func (c *Client) CreatePreAuthKey(ctx context.Context, user string, tags []string, ttl time.Duration) (*PreAuthKey, error) {
	uid, err := c.resolveUserID(ctx, user)
	if err != nil {
		return nil, err
	}
	req := map[string]any{
		"user":       uid,
		"reusable":   false,
		"ephemeral":  false,
		"aclTags":    tags,
		"expiration": time.Now().Add(ttl).UTC().Format(time.RFC3339),
	}
	var out struct {
		PreAuthKey PreAuthKey `json:"preAuthKey"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/preauthkey", req, &out); err != nil {
		return nil, err
	}
	return &out.PreAuthKey, nil
}

// resolveUserID turns a user name into the numeric id the preauthkey
// endpoints require. Numeric input passes through untouched so callers that
// already hold an id skip the lookup.
func (c *Client) resolveUserID(ctx context.Context, user string) (string, error) {
	if _, err := strconv.ParseUint(user, 10, 64); err == nil {
		return user, nil
	}
	var out struct {
		Users []User `json:"users"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/user", nil, &out); err != nil {
		return "", fmt.Errorf("resolve user %q: %w", user, err)
	}
	for _, u := range out.Users {
		if u.Name == user || u.Email == user {
			return u.ID, nil
		}
	}
	return "", fmt.Errorf("resolve user %q: no such user", user)
}

// ExpirePreAuthKey revokes a key without removing the node that used it.
//
// The key is named by its id, which is all headscale 0.29 accepts here: the
// request is {"id": "<uint64>"}. This client used to send {user, key}, which
// that release does not understand, so a key that should have been withdrawn
// stayed valid. The id comes back from the mint and is
// what the operator records, so a caller always has it; with none there is
// no way to name the key, and that is an error rather than a request.
//
// A key headscale no longer has is as withdrawn as it can be: 404 is success.
func (c *Client) ExpirePreAuthKey(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("expire pre-auth key: no key id; headscale expires a key by id only")
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/preauthkey/expire",
		map[string]any{"id": id}, nil)
	if NotFound(err) {
		return nil
	}
	return err
}

// ListNodes returns every node headscale knows about.
func (c *Client) ListNodes(ctx context.Context) ([]Node, error) {
	var out struct {
		Nodes []Node `json:"nodes"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/node", nil, &out); err != nil {
		return nil, err
	}
	return out.Nodes, nil
}

// DeleteNode removes a node. Absent is treated as success: the caller wants it
// gone, and it is gone.
func (c *Client) DeleteNode(ctx context.Context, id string) error {
	path, err := nodePath(id)
	if err != nil {
		return err
	}
	err = c.do(ctx, http.MethodDelete, path, nil, nil)
	if NotFound(err) {
		return nil
	}
	return err
}

// SetTags forces a node's tags, independent of whatever its key carried.
func (c *Client) SetTags(ctx context.Context, id string, tags []string) error {
	path, err := nodePath(id)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path+"/tags",
		map[string]any{"tags": tags}, nil)
}

// GetNode returns one node by id. NotFound(err) is true when it is gone.
func (c *Client) GetNode(ctx context.Context, id string) (*Node, error) {
	var out struct {
		Node Node `json:"node"`
	}
	path, err := nodePath(id)
	if err != nil {
		return nil, err
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out.Node, nil
}

// FindNodeByKeyID returns the node that registered with the given pre-auth
// key, or nil when no node has used it yet.
//
// This is the safe way to find "the node this operator created": the key id is
// assigned by headscale at mint time and recorded by the operator, whereas a
// name can collide with a person's device or be suffixed on re-registration.
func (c *Client) FindNodeByKeyID(ctx context.Context, keyID string) (*Node, error) {
	if keyID == "" {
		return nil, nil
	}
	nodes, err := c.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	for i := range nodes {
		if nodes[i].KeyID() == keyID {
			return &nodes[i], nil
		}
	}
	return nil, nil
}

// ListPreAuthKeys returns every pre-auth key headscale has, for every user.
//
// There is no narrower call. Headscale 0.29's ListPreAuthKeysRequest has no
// fields, so a ?user= parameter is ignored and the answer is the same
// whatever is asked: on a tailnet of any age, more than a hundred keys. Do
// not read the result as one user's keys, and do not call this for a proxy
// that is known to be healthy. The Key of each is empty; see PreAuthKey.
func (c *Client) ListPreAuthKeys(ctx context.Context) ([]PreAuthKey, error) {
	var out struct {
		PreAuthKeys []PreAuthKey `json:"preAuthKeys"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/preauthkey", nil, &out); err != nil {
		return nil, err
	}
	return out.PreAuthKeys, nil
}

// FindPreAuthKey returns the key with the given id, or nil when headscale
// lists none. It costs one listing of every key, so it is for the rare case
// where a key's state decides something, not for every reconcile.
//
// The id is unique across users, so the key is found whichever user it was
// minted under, including one HEADSCALE_USER no longer names.
func (c *Client) FindPreAuthKey(ctx context.Context, id string) (*PreAuthKey, error) {
	if id == "" {
		return nil, nil
	}
	keys, err := c.ListPreAuthKeys(ctx)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].ID == id {
			return &keys[i], nil
		}
	}
	return nil, nil
}

// FindNodeByName returns the first node whose hostname equals name, or nil.
//
// The match is exact and says nothing about who owns the node: a person's
// device can carry the same name, and headscale suffixes a re-registered node
// ("gitlab-1"), which this does not match. Do not use it to decide what to
// delete; use FindNodeByKeyID with a recorded key id instead.
func (c *Client) FindNodeByName(ctx context.Context, name string) (*Node, error) {
	nodes, err := c.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	for i := range nodes {
		if nodes[i].GivenName == name || nodes[i].Name == name {
			return &nodes[i], nil
		}
	}
	return nil, nil
}

// API is the part of Client the controllers depend on. It exists so they can
// be exercised against a fake in tests instead of only with a nil client.
type API interface {
	Health(ctx context.Context) error
	CreatePreAuthKey(ctx context.Context, user string, tags []string, ttl time.Duration) (*PreAuthKey, error)
	ExpirePreAuthKey(ctx context.Context, id string) error
	FindPreAuthKey(ctx context.Context, id string) (*PreAuthKey, error)
	ListNodes(ctx context.Context) ([]Node, error)
	GetNode(ctx context.Context, id string) (*Node, error)
	FindNodeByKeyID(ctx context.Context, keyID string) (*Node, error)
	FindNodeByName(ctx context.Context, name string) (*Node, error)
	DeleteNode(ctx context.Context, id string) error
	SetTags(ctx context.Context, id string, tags []string) error
}

var _ API = (*Client)(nil)

// maxResponseBytes caps what is read of any one answer. A tailnet of ten
// thousand nodes lists in well under this.
const maxResponseBytes = 64 << 20

// nodePath is the API path of the node with this id. A node id is a number,
// and some of the ids the operator is handed come from an annotation anyone
// who can edit the parent can write; anything else would be put into the
// path as written, where "../apikey" names another resource, with the API
// key on the request.
func nodePath(id string) (string, error) {
	if id == "" {
		return "", errors.New("no node id")
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("node id %q is not a number", id)
		}
	}
	return "/api/v1/node/" + id, nil
}

// GetRaw returns the body of a GET as headscale sent it, for the broker, which
// passes answers on. path is the broker's own and never a caller's.
func (c *Client) GetRaw(ctx context.Context, path string) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}
