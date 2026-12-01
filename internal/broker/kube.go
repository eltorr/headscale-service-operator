package broker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TokenReviews asks the API server whose a token is. The audience is the
// broker's own, so the operator's ordinary token is nobody's here and the
// token it sends here is nobody's at the API server.
type TokenReviews struct {
	Client   client.Client
	Audience string

	// Subject is the one whose tokens are worth asking about.
	Subject string

	once sync.Once
	busy chan struct{}
	mu   sync.Mutex
	seen map[[32]byte]seen
}

type seen struct {
	user  string
	until time.Time
}

// reviewFor is how long one answer is taken for. A revoked token is refused
// after that.
const reviewFor = 30 * time.Second

func (t *TokenReviews) Who(ctx context.Context, token string) (string, bool, error) {
	h := sha256.Sum256([]byte(token))
	t.mu.Lock()
	s, hit := t.seen[h]
	t.mu.Unlock()
	if hit && time.Now().Before(s.until) {
		return s.user, true, nil
	}
	// Read without being believed: a token that does not even claim to be the
	// caller's, or is over, is not worth a question to the API server. What is
	// believed comes from there.
	if !claims(token, t.Subject, t.Audience) {
		return "", false, nil
	}
	t.once.Do(func() { t.busy = make(chan struct{}, 4) })
	select {
	case t.busy <- struct{}{}:
		defer func() { <-t.busy }()
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	tr := &authv1.TokenReview{Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{t.Audience}}}
	if err := t.Client.Create(ctx, tr); err != nil {
		return "", false, fmt.Errorf("reviewing a token: %w", err)
	}
	// An API server that does not know audiences returns none, and the token
	// may then be anybody's for anything.
	if !tr.Status.Authenticated || !slices.Contains(tr.Status.Audiences, t.Audience) {
		return "", false, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil || len(t.seen) > 100 {
		t.seen = map[[32]byte]seen{}
	}
	t.seen[h] = seen{user: tr.Status.User.Username, until: time.Now().Add(reviewFor)}
	return tr.Status.User.Username, true, nil
}

func claims(token, subject, audience string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var c struct {
		Sub string   `json:"sub"`
		Aud []string `json:"aud"`
		Exp int64    `json:"exp"`
	}
	return json.Unmarshal(raw, &c) == nil && c.Sub == subject && slices.Contains(c.Aud, audience) && time.Now().Unix() < c.Exp
}

// ConfigMapRecord keeps the minted ids in a ConfigMap in the broker's
// namespace, one key each. They are not secret; that nobody else may write
// them is what matters, so the namespace is the broker's alone.
type ConfigMapRecord struct {
	Client          client.Client
	Namespace, Name string
}

func (c *ConfigMapRecord) get(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	// A record that is not there is an error and not an empty one. It is
	// made with the broker, by whoever installs it: made here, a deleted one
	// would come back empty and every device would be out of reach.
	err := c.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: c.Name}, &cm)
	return &cm, err
}

const entryPrefix = "key-"

func (e Entry) value() string {
	created := ""
	if !e.Created.IsZero() {
		created = e.Created.UTC().Format(time.RFC3339Nano)
	}
	return e.Minted.UTC().Format(time.RFC3339) + " " + created
}

func parseEntry(id, v string) (Entry, error) {
	e := Entry{ID: id}
	minted, created, _ := strings.Cut(v, " ")
	var err error
	if e.Minted, err = time.Parse(time.RFC3339, minted); err != nil {
		return e, fmt.Errorf("the record of key %s: %w", id, err)
	}
	if created != "" {
		if e.Created, err = time.Parse(time.RFC3339Nano, created); err != nil {
			return e, fmt.Errorf("the record of key %s: %w", id, err)
		}
	}
	return e, nil
}

func (c *ConfigMapRecord) Get(ctx context.Context, id string) (Entry, bool, error) {
	cm, err := c.get(ctx)
	if err != nil {
		return Entry{}, false, err
	}
	v, has := cm.Data[entryPrefix+id]
	if !has {
		return Entry{}, false, nil
	}
	e, err := parseEntry(id, v)
	return e, err == nil, err
}

func (c *ConfigMapRecord) All(ctx context.Context) ([]Entry, error) {
	cm, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for k, v := range cm.Data {
		if id, ours := strings.CutPrefix(k, entryPrefix); ours {
			e, err := parseEntry(id, v)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
	}
	return out, nil
}

func (c *ConfigMapRecord) change(ctx context.Context, f func(map[string]string)) error {
	for try := 0; ; try++ {
		cm, err := c.get(ctx)
		if err == nil {
			if cm.Data == nil {
				cm.Data = map[string]string{}
			}
			f(cm.Data)
			err = c.Client.Update(ctx, cm)
		}
		if err == nil || try == 4 || !apierrors.IsConflict(err) {
			return err
		}
	}
}

func (c *ConfigMapRecord) Add(ctx context.Context, e Entry) error {
	return c.change(ctx, func(d map[string]string) { d[entryPrefix+e.ID] = e.value() })
}

func (c *ConfigMapRecord) Drop(ctx context.Context, ids []string) error {
	return c.change(ctx, func(d map[string]string) {
		for _, id := range ids {
			delete(d, entryPrefix+id)
		}
	})
}
