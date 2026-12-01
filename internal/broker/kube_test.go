package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestTokenReviews(t *testing.T) {
	asked := 0
	status := authv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"headscale-broker"}, User: authv1.UserInfo{Username: op}}
	var fail error
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build(), interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, o client.Object, _ ...client.CreateOption) error {
			asked++
			tr := o.(*authv1.TokenReview)
			if len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != "headscale-broker" {
				t.Errorf("asked about audiences %v", tr.Spec.Audiences)
			}
			tr.Status = status
			return fail
		},
	})
	tr := &TokenReviews{Client: c, Audience: "headscale-broker", Subject: op}
	good := jwt(op, "headscale-broker", time.Hour)
	ctx := context.Background()
	for range 3 {
		if u, ok, err := tr.Who(ctx, good); u != op || !ok || err != nil {
			t.Fatal(u, ok, err)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times about one token", asked)
	}
	for name, s := range map[string]authv1.TokenReviewStatus{
		"not authenticated": {User: authv1.UserInfo{Username: op}, Audiences: []string{"headscale-broker"}},
		"another audience":  {Authenticated: true, User: authv1.UserInfo{Username: op}, Audiences: []string{"https://kubernetes.default.svc"}},
		"no audience":       {Authenticated: true, User: authv1.UserInfo{Username: op}},
	} {
		status = s
		for range 2 {
			if _, ok, _ := tr.Who(ctx, jwt(op, "headscale-broker", time.Hour)+name); ok {
				t.Errorf("%s was accepted", name)
			}
		}
	}
	// What does not even claim to be the caller's is not asked about.
	before := asked
	for name, tok := range map[string]string{
		"another subject": jwt("system:serviceaccount:apps:x", "headscale-broker", time.Hour), "another audience": jwt(op, "api", time.Hour),
		"over": jwt(op, "headscale-broker", -time.Minute), "not a token": "abc", "two parts": "a.b", "bad base64": "a.!.c", "not json": "a.YQ.c", "empty": "",
	} {
		if _, ok, err := tr.Who(ctx, tok); ok || err != nil || asked != before {
			t.Errorf("%s: %v, %v, asked %d", name, ok, err, asked-before)
		}
	}
	fail = errors.New("down")
	if _, ok, err := tr.Who(ctx, good+"new"); ok || err == nil {
		t.Error("accepted a token nobody could review")
	}
}

func jwt(sub, aud string, valid time.Duration) string {
	p, _ := json.Marshal(map[string]any{"sub": sub, "aud": []string{aud}, "exp": time.Now().Add(valid).Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(p) + ".s"
}

func TestTheRecordOutlivesTheBroker(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build()
	ctx := context.Background()
	rec := &ConfigMapRecord{Client: c, Namespace: "headscale", Name: "keys"}
	if _, _, err := rec.Get(ctx, "7"); err == nil {
		t.Error("a record that is not there read as empty")
	}
	if err := rec.Add(ctx, Entry{ID: "7"}); err == nil {
		t.Error("made a record by itself")
	}
	if err := c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "headscale", Name: "keys"}}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)
	for _, e := range []Entry{{ID: "7", Minted: at, Created: at.Add(5 * time.Microsecond)}, {ID: "8", Minted: at}} {
		if err := rec.Add(ctx, e); err != nil {
			t.Fatal(err)
		}
		if got, has, err := rec.Get(ctx, e.ID); !has || err != nil || !got.Created.Equal(e.Created) || !got.Minted.Equal(e.Minted) {
			t.Errorf("%+v came back as %+v, %v, %v", e, got, has, err)
		}
	}
	for _, id := range []string{"1", "", "79"} {
		if _, has, err := rec.Get(ctx, id); has || err != nil {
			t.Errorf("%q: %v, %v", id, has, err)
		}
	}
	if err := rec.Drop(ctx, []string{"7", "nosuch"}); err != nil {
		t.Fatal(err)
	}
	if all, err := rec.All(ctx); err != nil || len(all) != 1 || all[0].ID != "8" {
		t.Error(all, err)
	}
	// A record that cannot be read is neither "ours" nor "not ours".
	down := interceptor.NewClient(c, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("down")
	}})
	r := &ConfigMapRecord{Client: down, Namespace: "headscale", Name: "keys"}
	if _, has, err := r.Get(ctx, "8"); has || err == nil {
		t.Error(has, err)
	}
	for _, v := range []string{"", "x", "2026-12-01T01:02:03Z y"} {
		if _, err := parseEntry("1", v); err == nil {
			t.Errorf("%q was read", v)
		}
	}
}
