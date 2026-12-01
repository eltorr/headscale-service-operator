package broker

import (
	"context"
	"errors"
	"testing"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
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
	tr := &TokenReviews{Client: c, Audience: "headscale-broker"}
	ctx := context.Background()
	for range 3 {
		if u, ok, err := tr.Who(ctx, "a"); u != op || !ok || err != nil {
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
			if _, ok, _ := tr.Who(ctx, name); ok {
				t.Errorf("%s was accepted", name)
			}
		}
	}
	fail = errors.New("down")
	if _, ok, err := tr.Who(ctx, "new"); ok || err == nil {
		t.Error("accepted a token nobody could review")
	}
}

func TestTheRecordOutlivesTheBroker(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build()
	ctx := context.Background()
	rec := func() *ConfigMapRecord {
		return &ConfigMapRecord{Client: c, Namespace: "headscale-broker", Name: "keys"}
	}
	if has, err := rec().Has(ctx, "7"); has || err != nil {
		t.Error(has, err)
	}
	if err := rec().Add(ctx, "7"); err != nil {
		t.Fatal(err)
	}
	if n, err := rec().Adopt(ctx, " 8, 9 ,,7"); n != 3 || err != nil {
		t.Error(n, err)
	}
	for id, want := range map[string]bool{"7": true, "8": true, "9": true, "1": false, "": false, "79": false} {
		if has, err := rec().Has(ctx, id); has != want || err != nil {
			t.Errorf("%q: %v, %v", id, has, err)
		}
	}
	for _, bad := range []string{"x", "8 9", "-1", "1;2"} {
		if _, err := rec().Adopt(ctx, bad); err == nil {
			t.Errorf("adopted %q", bad)
		}
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: "headscale-broker", Name: "keys"}, &cm); err != nil || len(cm.Data) != 3 {
		t.Error(err, cm.Data)
	}
	// An error that is not "there is none" is never read as "not ours" and
	// never as "ours".
	down := interceptor.NewClient(c, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("down")
	}})
	r := &ConfigMapRecord{Client: down, Namespace: "headscale-broker", Name: "keys"}
	if has, err := r.Has(ctx, "7"); has || err == nil {
		t.Error(has, err)
	}
	if err := r.Add(ctx, "10"); err == nil {
		t.Error("added without a record")
	}
}
