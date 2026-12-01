package broker

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TokenReviews asks the API server whose a token is. The audience is the
// broker's own, so the operator's ordinary token is nobody's here and the
// token it sends here is nobody's at the API server.
type TokenReviews struct {
	Client   client.Client
	Audience string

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

// ConfigMapRecord keeps the minted ids in a ConfigMap in the broker's
// namespace, one key each. They are not secret; that nobody else may write
// them is what matters, so the namespace is the broker's alone.
type ConfigMapRecord struct {
	Client          client.Client
	Namespace, Name string
}

func (c *ConfigMapRecord) get(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	err := c.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: c.Name}, &cm)
	return &cm, err
}

func (c *ConfigMapRecord) Has(ctx context.Context, id string) (bool, error) {
	cm, err := c.get(ctx)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	_, has := cm.Data["key-"+id]
	return has && err == nil, err
}

func (c *ConfigMapRecord) Add(ctx context.Context, id string) error { return c.add(ctx, id, "minted") }

func (c *ConfigMapRecord) add(ctx context.Context, id, how string) error {
	for try := 0; ; try++ {
		cm, err := c.get(ctx)
		if apierrors.IsNotFound(err) {
			err = c.Client.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: c.Namespace, Name: c.Name},
				Data: map[string]string{"key-" + id: how + " " + time.Now().UTC().Format(time.RFC3339)}})
		} else if err == nil {
			if _, has := cm.Data["key-"+id]; has {
				return nil
			}
			if cm.Data == nil {
				cm.Data = map[string]string{}
			}
			cm.Data["key-"+id] = how + " " + time.Now().UTC().Format(time.RFC3339)
			err = c.Client.Update(ctx, cm)
		}
		if err == nil || try == 4 || !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
}

// Adopt puts the ids of keys minted before the broker was there on record:
// the owner's word, given once in a setting, that their devices are the
// operator's.
func (c *ConfigMapRecord) Adopt(ctx context.Context, setting string) (int, error) {
	n := 0
	for _, id := range strings.Split(setting, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if !idRE.MatchString(id) {
			return n, fmt.Errorf("%q is not a key id", id)
		}
		if err := c.add(ctx, id, "adopted"); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
