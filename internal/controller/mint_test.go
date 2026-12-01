package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// alteredMint is a headscale whose answer to a mint is changed on the way
// back, as an API that drifted or a field that was renamed would change it.
type alteredMint struct {
	*fakeHeadscale
	alter func(*headscale.PreAuthKey)
}

func (a alteredMint) CreatePreAuthKey(ctx context.Context, user string, tags []string, ttl time.Duration) (*headscale.PreAuthKey, error) {
	k, err := a.fakeHeadscale.CreatePreAuthKey(ctx, user, tags, ttl)
	if err == nil {
		a.alter(k)
	}
	return k, err
}

// A key is used only if it is the single-use key with the tags asked for.
// Anything else would join a node the status then misdescribes.
func TestAMintedKeyThatIsNotWhatWasAskedForIsWithdrawn(t *testing.T) {
	asked := []string{"tag:svc", "tag:web"}
	for name, alter := range map[string]func(*headscale.PreAuthKey){
		"reusable":         func(k *headscale.PreAuthKey) { k.Reusable = true },
		"no tags":          func(k *headscale.PreAuthKey) { k.ACLTags = nil },
		"another tag":      func(k *headscale.PreAuthKey) { k.ACLTags = []string{"tag:svc", "tag:infra"} },
		"one tag too many": func(k *headscale.PreAuthKey) { k.ACLTags = append([]string{"tag:infra"}, k.ACLTags...) },
		"one tag short":    func(k *headscale.PreAuthKey) { k.ACLTags = k.ACLTags[:1] },
		"no key string":    func(k *headscale.PreAuthKey) { k.Key = "" },
	} {
		t.Run(name, func(t *testing.T) {
			hs := &fakeHeadscale{}
			key, err := mintKey(context.Background(), alteredMint{hs, alter}, cleanupCfg(), asked)
			if err == nil || key != nil {
				t.Fatalf("the key was accepted: %+v, %v", key, err)
			}
			if len(hs.keys) != 1 || len(hs.expired) != 1 || hs.expired[0] != hs.keys[0].ID {
				t.Errorf("minted %d, expired %v; want the one minted key withdrawn", len(hs.keys), hs.expired)
			}
		})
	}

	// The same tags in another order are the same tags.
	hs := &fakeHeadscale{}
	reorder := func(k *headscale.PreAuthKey) { k.ACLTags = []string{"tag:web", "tag:svc"} }
	if key, err := mintKey(context.Background(), alteredMint{hs, reorder}, cleanupCfg(), asked); err != nil || key == nil || len(hs.expired) != 0 {
		t.Errorf("a key with the asked tags in another order was refused: %v, expired %v", err, hs.expired)
	}
}

// A parent the operator cannot make a proxy for must not cost a key per
// retry: nothing is minted for a Secret that could never be stored.
func TestNoKeyIsMintedForAProxyThatCannotBeStored(t *testing.T) {
	long := strings.Repeat("a", 70)
	for name, parent := range map[string]client.Object{
		"a wildcard Ingress host":                   exposedIngress("wild", nil, "*.example.com"),
		"a parent name longer than a label value":   exposedRoute(long, nil, "nas.example.com"),
		"an Ingress name longer than a label value": exposedIngress(long, nil, "printer.example.com"),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, parent)
			for i := 0; i < 4; i++ {
				_, _ = w.reconcile(parent)
			}
			if len(w.hs.keys) != 0 {
				t.Errorf("%d keys were minted over four reconciles, %d of them withdrawn; want none minted", len(w.hs.keys), len(w.hs.expired))
			}
		})
	}
}

// When the Secret cannot be stored for a reason no check foresaw, the key
// minted for it is withdrawn, every time.
func TestAKeyThatCannotBeStoredIsWithdrawn(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	w.c = interceptor.NewClient(w.c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isSecret := obj.(*corev1.Secret); isSecret && strings.HasSuffix(obj.GetName(), "-authkey") {
				return errAPIServer
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	for i := 0; i < 3; i++ {
		if _, err := w.reconcile(route); err == nil {
			t.Fatal("the reconcile succeeded although the key Secret could not be stored")
		}
	}
	if len(w.hs.keys) != 3 || len(w.hs.expired) != 3 {
		t.Errorf("minted %d keys and withdrew %d; want each of the three withdrawn", len(w.hs.keys), len(w.hs.expired))
	}
}

// The shipped manifest runs with DRY_RUN on, which still enrols new parents.
// Taking back a key it minted itself is not something a dry run holds back.
func TestAKeyThatCannotBeStoredIsWithdrawnInADryRunToo(t *testing.T) {
	route := exposedRoute("nas", nil, "nas.example.com")
	w := newWorld(t, route)
	w.cfg.DryRun = true
	w.c = interceptor.NewClient(w.c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isSecret := obj.(*corev1.Secret); isSecret && strings.HasSuffix(obj.GetName(), "-authkey") {
				return errAPIServer
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	for i := 0; i < 3; i++ {
		_, _ = w.reconcile(route)
	}
	if len(w.hs.keys) != 3 || len(w.hs.expired) != 3 {
		t.Errorf("minted %d keys and withdrew %d in a dry run; want each withdrawn", len(w.hs.keys), len(w.hs.expired))
	}
	// Any other key is still held.
	if err := guardAPI(w.cfg, w.hs).ExpirePreAuthKey(w.ctx, "41"); err == nil {
		t.Error("a dry run expired a key it had not minted")
	}
}

// The error says what became of the key.
func TestAWrongKeyThatCouldNotBeWithdrawnIsNotCalledWithdrawn(t *testing.T) {
	hs := &fakeHeadscale{expireErr: errAPIServer}
	_, err := mintKey(context.Background(), alteredMint{hs, func(k *headscale.PreAuthKey) { k.Reusable = true }}, cleanupCfg(), []string{"tag:svc"})
	if err == nil || strings.Contains(err.Error(), "it was withdrawn") || !strings.Contains(err.Error(), "could not be withdrawn") {
		t.Errorf("got %v", err)
	}
}
