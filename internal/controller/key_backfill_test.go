package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover a proxy enrolled before key ids were recorded. Its
// auth-key Secret has no id label, so nothing could renew its key, follow its
// tags or remove its node except by name. The Secret still holds the key the
// proxy joined with, and headscale shows the start of that key on the node,
// so the id can be found after the fact -- but only when the match is beyond
// doubt, because an id recorded for the wrong node is a node deleted later.

const (
	legacyKeyShown  = "hskey-auth-AbCdEfGhIjKl-"
	legacyKeySecret = "f00dfacef00dfacef00dfacef00dfacef00dfacef00dfacef00dfacef00dface0"
	legacyKey       = legacyKeyShown + legacyKeySecret
)

// legacyWorld is one HTTPRoute proxy as an earlier build left it: joined and
// running, its Secret holding the whole key and recording nothing about it.
// The node is returned unregistered so each test can stage what headscale
// has. logs collects every log line of the reconciles that follow.
type legacyWorld struct {
	*world
	parent client.Object
	proxy  string
	keyID  string
	logs   *[]string
}

func newLegacyWorld(t *testing.T, host string) *legacyWorld {
	t.Helper()
	parent := exposedRoute(host, nil, host+".example.com")
	lw := &legacyWorld{world: newWorld(t, parent), parent: parent, proxy: host + "-mesh"}
	lw.mustReconcile(parent)
	lw.keyID = lw.hs.keys[0].ID
	lw.hs.keys[0].Used = true

	secret := lw.secret(lw.proxy + "-authkey")
	delete(secret.Labels, keyIDLabel)
	delete(secret.Annotations, appliedTagsAnnotation)
	secret.StringData = nil
	secret.Data = map[string][]byte{"TS_AUTHKEY": []byte(legacyKey)}
	if err := lw.admin.Update(lw.ctx, secret); err != nil {
		t.Fatal(err)
	}
	state := lw.secret(lw.proxy + "-state")
	state.Data = map[string][]byte{"_machinekey": []byte("identity")}
	if err := lw.admin.Update(lw.ctx, state); err != nil {
		t.Fatal(err)
	}

	var lines []string
	lw.logs = &lines
	lw.ctx = log.IntoContext(lw.ctx, funcr.New(func(prefix, args string) {
		lines = append(lines, prefix+" "+args)
	}, funcr.Options{Verbosity: 2}))
	lw.hs.nodeLists, lw.hs.nodeLookups, lw.hs.keyLists = 0, 0, 0
	lw.drainEvents()
	return lw
}

// joinedWith is a node that registered with a single-use key of which
// headscale shows the given part.
func joinedWith(id, name, keyID, shown string, tags ...string) headscale.Node {
	return headscale.Node{
		ID: id, Name: name, GivenName: name, Tags: tags,
		RegisterMethod: "REGISTER_METHOD_AUTH_KEY",
		PreAuthKey:     &headscale.PreAuthKey{ID: keyID, KeyPrefix: shown, Used: true},
	}
}

func (lw *legacyWorld) recordedKeyID() string {
	lw.t.Helper()
	return lw.secret(lw.proxy + "-authkey").Labels[keyIDLabel]
}

// wantNotDisturbed asserts the proxy was neither re-keyed nor restarted.
func (lw *legacyWorld) wantNotDisturbed() {
	lw.t.Helper()
	if len(lw.hs.keys) != 1 || len(lw.hs.expired) != 0 {
		lw.t.Errorf("keys minted %d, expired %v; want the enrolment key and nothing else", len(lw.hs.keys), lw.hs.expired)
	}
	if got := authKeyOf(lw.secret(lw.proxy + "-authkey")); got != legacyKey {
		lw.t.Errorf("the key in the Secret was changed")
	}
	if got := string(lw.secret(lw.proxy + "-state").Data["_machinekey"]); got != "identity" {
		lw.t.Errorf("the node identity in the state Secret was changed to %q", got)
	}
	if ann := lw.deployment(lw.proxy).Spec.Template.Annotations; len(ann) != 0 {
		lw.t.Errorf("pod template annotations %v would restart the proxy", ann)
	}
	if len(lw.hs.deleted) != 0 {
		lw.t.Errorf("deleted nodes %v", lw.hs.deleted)
	}
}

// wantNoKeyInLogs asserts no log line carries any part of the key: not the
// secret half, and not the part headscale shows either.
func (lw *legacyWorld) wantNoKeyInLogs() {
	lw.t.Helper()
	for _, line := range *lw.logs {
		for _, part := range []string{legacyKeySecret, legacyKeySecret[:8], "AbCdEfGhIjKl", "hskey-auth-"} {
			if strings.Contains(line, part) {
				lw.t.Errorf("a log line carries part of the key (%q): %s", part, line)
			}
		}
	}
}

func (lw *legacyWorld) linesAbout(part string) []string {
	var out []string
	for _, line := range *lw.logs {
		if strings.Contains(line, part) {
			out = append(out, line)
		}
	}
	return out
}

func TestKeyIDIsBackfilledForAProxyEnrolledBeforeItWasRecorded(t *testing.T) {
	lw := newLegacyWorld(t, "falkor")
	// Headscale renamed the node; the name plays no part in finding it.
	n := joinedWith("7", "falkor", lw.keyID, legacyKeyShown, "tag:svc")
	n.GivenName = "falkor-1"
	lw.hs.nodes = []headscale.Node{
		n,
		joinedWith("8", "hermes-ui", "55", "hskey-auth-MnOpQrStUvWx-", "tag:svc"),
		node("9", "laptop", "laptop", ""),
	}

	lw.mustReconcile(lw.parent)

	if got := lw.recordedKeyID(); got != lw.keyID {
		t.Fatalf("recorded key id = %q, want %q, the id of the key the node joined with", got, lw.keyID)
	}
	lw.wantNotDisturbed()
	if got := lw.secret(lw.proxy + "-authkey").Annotations[appliedTagsAnnotation]; got != "tag:svc" {
		t.Errorf("applied tags recorded as %q, want the node's, now that it can be found", got)
	}
	if len(lw.hs.tagged) != 0 {
		t.Errorf("retagged %v; the node already carried what its parent asks for", lw.hs.tagged)
	}
	if got := lw.linesAbout("recorded the id of the pre-auth key"); len(got) != 1 {
		t.Errorf("want one line saying the id was recorded, got %q", got)
	}
	lw.wantNoKeyInLogs()

	// Idempotent: the next reconcile costs what a proxy enrolled today costs,
	// one node lookup, and writes nothing.
	before := lw.secret(lw.proxy + "-authkey").ResourceVersion
	lw.hs.nodeLists, lw.hs.nodeLookups, lw.hs.keyLists = 0, 0, 0
	lw.mustReconcile(lw.parent)
	if lw.hs.nodeLists != 0 || lw.hs.keyLists != 0 || lw.hs.nodeLookups != 1 {
		t.Errorf("the second reconcile cost %d node listings, %d key listings and %d node lookups; want only the one lookup every proxy costs",
			lw.hs.nodeLists, lw.hs.keyLists, lw.hs.nodeLookups)
	}
	if got := lw.secret(lw.proxy + "-authkey").ResourceVersion; got != before {
		t.Errorf("the second reconcile rewrote the Secret")
	}

	// From here on it behaves like any other proxy. Its tags follow its parent...
	lw.cfg.AllowedTags = []string{"tag:web"}
	lw.setTagsAnnotation(lw.parent, "tag:web")
	lw.mustReconcile(lw.parent)
	if !reflect.DeepEqual(lw.hs.tagged, []string{"7=tag:web"}) {
		t.Errorf("tag changes applied = %v, want node 7 set to tag:web", lw.hs.tagged)
	}
	// ...and teardown removes the node by the recorded id, whatever it is called.
	lw.remove(lw.parent)
	if !reflect.DeepEqual(lw.hs.deleted, []string{"7"}) {
		t.Errorf("deleted nodes = %v, want [7]", lw.hs.deleted)
	}
	lw.noDenials()
}

// Anything short of one node, on a single-use key, under one of the
// operator's tags records nothing. The proxy stays as it was, and the reason
// is said once.
func TestBackfillRefusals(t *testing.T) {
	cases := map[string]struct {
		nodes func(keyID string) []headscale.Node
		said  string
	}{
		"two nodes joined with the key": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{
					joinedWith("7", "refusedtwo", id, legacyKeyShown, "tag:svc"),
					joinedWith("8", "refusedtwo-1", id, legacyKeyShown, "tag:svc"),
				}
			},
			said: "2 nodes joined",
		},
		"the key is reusable": {
			nodes: func(id string) []headscale.Node {
				n := joinedWith("7", "refusedreusable", id, legacyKeyShown, "tag:svc")
				n.PreAuthKey.Reusable = true
				return []headscale.Node{n}
			},
			said: "reusable",
		},
		"the node carries no managed tag": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refuseduntagged", id, legacyKeyShown, "tag:infra")}
			},
			said: "none of the operator's tags",
		},
		"the node carries no tag at all": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refusedbare", id, legacyKeyShown)}
			},
			said: "none of the operator's tags",
		},
		"headscale shows too little of the key": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refusedshort", id, "hskey-auth-AbCdEfG", "tag:svc")}
			},
			said: "no node on the tailnet joined",
		},
		"headscale shows nothing of the key": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refusednone", id, "", "tag:svc")}
			},
			said: "no node on the tailnet joined",
		},
		"the node joined with another key": {
			nodes: func(id string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refusedother", id, "hskey-auth-MnOpQrStUvWx-", "tag:svc")}
			},
			said: "no node on the tailnet joined",
		},
		"the node of that name signed in interactively": {
			nodes: func(string) []headscale.Node {
				return []headscale.Node{node("7", "refusedlogin", "refusedlogin", "", "tag:svc")}
			},
			said: "no node on the tailnet joined",
		},
		"headscale gave the key no id": {
			nodes: func(string) []headscale.Node {
				return []headscale.Node{joinedWith("7", "refusednoid", "", legacyKeyShown, "tag:svc")}
			},
			said: "gave no id",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// A proxy name of its own, because what is said once is said once
			// per proxy for the life of the process.
			host := tc.nodes("0")[0].Name
			lw := newLegacyWorld(t, host)
			lw.hs.nodes = tc.nodes(lw.keyID)
			before := lw.secret(lw.proxy + "-authkey").ResourceVersion

			lw.mustReconcile(lw.parent)
			lw.mustReconcile(lw.parent)

			if got := lw.recordedKeyID(); got != "" {
				t.Errorf("recorded key id %q on a match that is not beyond doubt", got)
			}
			if got := lw.secret(lw.proxy + "-authkey").ResourceVersion; got != before {
				t.Errorf("the Secret was rewritten")
			}
			lw.wantNotDisturbed()
			if len(lw.hs.tagged) != 0 {
				t.Errorf("retagged %v", lw.hs.tagged)
			}
			said := lw.linesAbout("stays without a recorded key id")
			if len(said) != 1 || !strings.Contains(said[0], tc.said) {
				t.Errorf("want one line, once, saying why (%q); got %q", tc.said, said)
			}
			lw.wantNoKeyInLogs()
			lw.noDenials()
		})
	}
}

// With nothing in the Secret to match on there is nothing to ask headscale.
func TestBackfillAsksNothingWithoutAKeyToMatch(t *testing.T) {
	for name, key := range map[string]string{
		"no key":               "",
		"not a headscale key":  "tskey-auth-kABCDEFGHIJ-0000000000000000",
		"too short to be one":  "hskey-auth-AbCdEfG",
		"a masked key":         legacyKeyShown + "***",
		"the shown part alone": "hskey-auth-AbCdEfGh",
	} {
		t.Run(name, func(t *testing.T) {
			lw := newLegacyWorld(t, "nokey")
			secret := lw.secret(lw.proxy + "-authkey")
			secret.Data = map[string][]byte{"TS_AUTHKEY": []byte(key)}
			if err := lw.admin.Update(lw.ctx, secret); err != nil {
				t.Fatal(err)
			}
			lw.hs.nodes = []headscale.Node{joinedWith("7", "nokey", lw.keyID, legacyKeyShown, "tag:svc")}

			lw.mustReconcile(lw.parent)

			if got := lw.recordedKeyID(); got != "" {
				t.Errorf("recorded key id %q with no key to match", got)
			}
			if lw.hs.nodeLists != 0 || lw.hs.nodeLookups != 0 || lw.hs.keyLists != 0 {
				t.Errorf("asked headscale (%d node listings, %d lookups, %d key listings) with nothing to match",
					lw.hs.nodeLists, lw.hs.nodeLookups, lw.hs.keyLists)
			}
		})
	}
}

// Not being able to ask is not an answer. Nothing is recorded, the rest of
// the reconcile carries on, and the next one asks again.
func TestBackfillIsRetriedWhenHeadscaleCannotBeAsked(t *testing.T) {
	lw := newLegacyWorld(t, "retried")
	lw.hs.nodes = []headscale.Node{joinedWith("7", "retried", lw.keyID, legacyKeyShown, "tag:svc")}
	lw.hs.listErr = &headscale.APIError{Status: 503, Method: "GET", Path: "/api/v1/node"}

	lw.mustReconcile(lw.parent)
	if got := lw.recordedKeyID(); got != "" {
		t.Fatalf("recorded key id %q although headscale could not be asked", got)
	}

	lw.hs.listErr = nil
	lw.mustReconcile(lw.parent)
	if got := lw.recordedKeyID(); got != lw.keyID {
		t.Errorf("recorded key id = %q after headscale came back, want %q", got, lw.keyID)
	}
	lw.wantNotDisturbed()
}

// An Ingress and an egress Service go through the same code.
func TestBackfillCoversEveryParentKind(t *testing.T) {
	for name, parent := range map[string]client.Object{
		"Ingress":        exposedIngress("nas", nil, "nas.example.com"),
		"egress Service": egressIn("apps", "ollama"),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, parent)
			w.mustReconcile(parent)
			proxy := proxyOf(parent)
			keyID := w.hs.keys[0].ID
			secret := w.secret(proxy + "-authkey")
			delete(secret.Labels, keyIDLabel)
			secret.StringData = nil
			secret.Data = map[string][]byte{"TS_AUTHKEY": []byte(legacyKey)}
			if err := w.admin.Update(w.ctx, secret); err != nil {
				t.Fatal(err)
			}
			w.hs.nodes = []headscale.Node{joinedWith("7", "whatever", keyID, legacyKeyShown, "tag:svc")}

			w.mustReconcile(parent)

			if got := w.secret(proxy + "-authkey").Labels[keyIDLabel]; got != keyID {
				t.Errorf("recorded key id = %q, want %q", got, keyID)
			}
			w.noDenials()
		})
	}
}

// Reads go through a cache that trails the operator's own writes. Within
// one reconcile the auth-key Secret is written (the backfilled id, the node
// id) and then, until now, read back twice: by the tag sync, which then
// updated a stale copy and was refused with a Conflict, and by the status
// report, which did not see the id that had just been recorded and called
// the device Unknown. The Secret is now handed on as it was written.
func TestFreshBackfillIsReportedInTheSameReconcile(t *testing.T) {
	lw := newLegacyWorld(t, "nas")
	lw.hs.nodes = []headscale.Node{joinedWith("7", "nas", lw.keyID, legacyKeyShown, "tag:svc")}

	// The cache: every read of the Secret in this reconcile returns it as it
	// was when the reconcile began.
	stale := lw.secret("nas-mesh-authkey")
	fresh := lw.c
	lw.c = interceptor.NewClient(fresh, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if s, ok := obj.(*corev1.Secret); ok && key.Name == "nas-mesh-authkey" {
				stale.DeepCopyInto(s)
				return nil
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	if _, err := lw.reconcile(lw.parent); err != nil {
		t.Fatalf("reconcile failed on its own write: %v", err)
	}

	if got := lw.recordedKeyID(); got != lw.keyID {
		t.Fatalf("recorded key id = %q, want %q", got, lw.keyID)
	}
	st := lw.status(lw.parent)
	if len(st) != 1 || st[0].State != StateJoined || st[0].NodeID != "7" {
		t.Errorf("status = %+v, want the device reported Joined as node 7 by the reconcile that found its id", st)
	}
	if got := lw.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:svc" {
		t.Errorf("recorded tags = %q, want the node's, written in the same reconcile", got)
	}
	lw.wantNotDisturbed()
	lw.noDenials()
}
