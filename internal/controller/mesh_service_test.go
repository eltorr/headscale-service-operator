package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The Service workloads dial an egress proxy by, "<name>-mesh", sits in the
// application's own namespace, where a person may already have a Service of
// that name. The operator may only write to or delete one it made for this
// very Service; anything else is someone else's and is left exactly as it is.

// foreignMesh is a person's Service that happens to carry the mesh name.
func foreignMesh(namespace, name string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"app": "someone-elses"},
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: map[string]string{"app": "someone-elses"},
			Ports:    []corev1.ServicePort{{Port: 80}},
		},
	}
}

func (w *world) meshService(namespace, name string) *corev1.Service {
	w.t.Helper()
	var s corev1.Service
	err := w.admin.Get(w.ctx, client.ObjectKey{Namespace: namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatalf("get service %s/%s: %v", namespace, name, err)
	}
	return &s
}

func wantUntouched(t *testing.T, got, want *corev1.Service) {
	t.Helper()
	if got == nil {
		t.Fatalf("the person's Service %s/%s was deleted", want.Namespace, want.Name)
	}
	if !reflect.DeepEqual(got.Labels, want.Labels) || got.Spec.Type != want.Spec.Type ||
		!reflect.DeepEqual(got.Spec.Selector, want.Spec.Selector) || len(got.OwnerReferences) != 0 {
		t.Errorf("the person's Service was changed: labels %v, type %s, selector %v, owners %v",
			got.Labels, got.Spec.Type, got.Spec.Selector, got.OwnerReferences)
	}
}

func TestEgressIsRefusedWhenAnotherServiceHoldsTheMeshName(t *testing.T) {
	svc := egressIn("apps", "ollama")
	theirs := foreignMesh("apps", "ollama-mesh")
	w := newWorld(t, svc, theirs)

	if _, err := w.reconcile(svc); err == nil {
		t.Fatal("the egress Service was not refused while its mesh name is taken")
	}
	wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
	if len(w.hs.keys) != 0 {
		t.Errorf("minted %d keys for a Service that cannot be served", len(w.hs.keys))
	}
	if w.deployment(egressProxyName("apps", "ollama")) != nil {
		t.Error("an egress proxy was created although workloads could never reach it")
	}
	events := w.drainEvents()
	if len(events) != 1 || !strings.HasPrefix(events[0], "Warning "+ReasonMeshServiceConflict+" ") ||
		!strings.Contains(events[0], "apps/ollama-mesh") {
		t.Errorf("events = %q, want one %s Warning naming apps/ollama-mesh", events, ReasonMeshServiceConflict)
	}
	w.noDenials()
}

// Removing the egress Service must not take the person's Service with it,
// and must not hold the Service in Terminating because of it either.
func TestEgressTeardownLeavesAnotherServiceOfTheMeshName(t *testing.T) {
	svc := egressIn("apps", "ollama")
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	w.joined("2", egressProxyName("apps", "ollama"))

	// The operator's mesh Service is replaced by a person's of the same name.
	ours := w.meshService("apps", "ollama-mesh")
	if ours == nil {
		t.Fatal("no mesh Service was made")
	}
	if err := w.admin.Delete(w.ctx, ours); err != nil {
		t.Fatal(err)
	}
	theirs := foreignMesh("apps", "ollama-mesh")
	if err := w.admin.Create(w.ctx, theirs); err != nil {
		t.Fatal(err)
	}

	w.remove(svc)

	if !w.gone(svc) {
		t.Error("the egress Service is still held by its finalizer")
	}
	wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
	if !w.proxyGone(egressProxyName("apps", "ollama")) {
		t.Error("the egress proxy outlived its Service")
	}
	w.noDenials()
}

func TestEgressTeardownDeletesItsOwnMeshService(t *testing.T) {
	svc := egressIn("apps", "ollama")
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	if w.meshService("apps", "ollama-mesh") == nil {
		t.Fatal("no mesh Service was made")
	}
	w.remove(svc)
	if w.meshService("apps", "ollama-mesh") != nil {
		t.Error("the operator's own mesh Service outlived its Service")
	}
	w.noDenials()
}

// A mesh Service made by an earlier version carries the same labels, under
// the old proxy name. It is this Service's and is taken over, not refused.
func TestEgressAdoptsTheMeshServiceAnEarlierVersionMade(t *testing.T) {
	svc := egressIn("apps", "ollama")
	parent := parentRef{kind: "Service", namespace: "apps", name: "ollama"}
	earlier := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ollama-mesh",
			Namespace: "apps",
			Labels:    childLabels(parent, "egress-ollama"),
		},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "egress-ollama.old.svc.cluster.local"},
	}
	w := newWorld(t, svc, earlier)
	w.mustReconcile(svc)

	got := w.meshService("apps", "ollama-mesh")
	if got == nil || got.Spec.Type != corev1.ServiceTypeExternalName ||
		!strings.HasPrefix(got.Spec.ExternalName, egressProxyName("apps", "ollama")+".") {
		t.Errorf("the earlier mesh Service was not brought up to date: %+v", got)
	}
	if events := w.drainEvents(); len(events) != 0 {
		t.Errorf("events = %q, want none", events)
	}
	w.noDenials()
}

// A mesh Service labelled for a different Service is not this one's, even
// though it carries the operator's labels.
func TestEgressIsRefusedWhenTheMeshNameIsLabelledForAnotherService(t *testing.T) {
	svc := egressIn("apps", "ollama")
	other := parentRef{kind: "Service", namespace: "apps", name: "ollama-old"}
	theirs := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "ollama-mesh", Namespace: "apps", Labels: childLabels(other, "egress-apps-ollama-old")},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "elsewhere.svc.cluster.local"},
	}
	w := newWorld(t, svc, theirs)
	if _, err := w.reconcile(svc); err == nil {
		t.Fatal("the egress Service was not refused")
	}
	if got := w.meshService("apps", "ollama-mesh"); got == nil || got.Spec.ExternalName != "elsewhere.svc.cluster.local" ||
		!reflect.DeepEqual(got.Labels, theirs.Labels) {
		t.Errorf("the other Service's mesh Service was changed: %+v", got)
	}
}

// The write path checks ownership on its own, so a Service that appears
// between the check before minting and the write is still not overwritten.
func TestUpsertMeshServiceNeverOverwritesAnotherService(t *testing.T) {
	svc := egressIn("apps", "ollama")
	theirs := foreignMesh("apps", "ollama-mesh")
	w := newWorld(t, svc, theirs)
	r := &EgressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}

	err := r.upsertMeshService(w.ctx, svc, buildMeshService(w.cfg, svc, egressProxySpec(svc)))
	if err == nil {
		t.Fatal("the write went ahead over another Service")
	}
	wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
}

// The delete path checks ownership on its own too.
func TestDeleteMeshServiceLeavesAnotherService(t *testing.T) {
	for _, dry := range []bool{false, true} {
		svc := egressIn("apps", "ollama")
		theirs := foreignMesh("apps", "ollama-mesh")
		w := newWorld(t, svc, theirs)
		w.cfg.DryRun = dry
		r := &EgressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}

		if err := r.deleteMeshService(w.ctx, svc); err != nil {
			t.Errorf("dry run %v: leaving another's Service alone is not a failure, got %v", dry, err)
		}
		wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
	}
}

// Parent labels alone are something a person, or a chart copied from one
// that the operator labelled, can carry. Without the operator's managed-by
// label beside them the Service is not the operator's: it is neither taken
// over nor deleted.
func TestMeshServiceWithParentLabelsButNoManagedByIsNotTheOperators(t *testing.T) {
	lookalike := func() *corev1.Service {
		s := foreignMesh("apps", "ollama-mesh")
		s.Labels = parentLabels("Service", "apps", "ollama")
		return s
	}

	t.Run("not taken over", func(t *testing.T) {
		svc := egressIn("apps", "ollama")
		theirs := lookalike()
		w := newWorld(t, svc, theirs)
		if _, err := w.reconcile(svc); err == nil {
			t.Fatal("the egress Service was not refused")
		}
		wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
		if len(w.hs.keys) != 0 {
			t.Errorf("minted %d keys", len(w.hs.keys))
		}
		w.noDenials()
	})

	t.Run("not deleted", func(t *testing.T) {
		svc := egressIn("apps", "ollama")
		w := newWorld(t, svc)
		w.mustReconcile(svc)
		if err := w.admin.Delete(w.ctx, w.meshService("apps", "ollama-mesh")); err != nil {
			t.Fatal(err)
		}
		theirs := lookalike()
		if err := w.admin.Create(w.ctx, theirs); err != nil {
			t.Fatal(err)
		}
		w.remove(svc)
		wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
		if !w.gone(svc) {
			t.Error("the egress Service is still held by its finalizer")
		}
		w.noDenials()
	})
}

// The delete carries the UID and resourceVersion that were checked. A
// Service replaced between the read and the delete is somebody else's
// now, and the delete must fail rather than remove it.
//
// The fake client checks a resourceVersion precondition only, and numbers
// each object's versions from the same start, so a replacement can carry
// the version its predecessor had. The API server does neither, and this
// client checks both preconditions the way it does.
func TestMeshServiceReplacedBeforeTheDeleteIsNotDeleted(t *testing.T) {
	svc := egressIn("apps", "ollama")
	w := newWorld(t, svc)
	w.mustReconcile(svc)
	theirs := foreignMesh("apps", "ollama-mesh")
	theirs.UID = "uid-of-the-replacement"
	replaced := false
	w.c = interceptor.NewClient(w.c, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, isSvc := obj.(*corev1.Service); !isSvc || obj.GetNamespace() != "apps" || obj.GetName() != "ollama-mesh" || replaced {
				return c.Delete(ctx, obj, opts...)
			}
			replaced = true
			if err := w.admin.Delete(ctx, w.meshService("apps", "ollama-mesh")); err != nil {
				t.Fatal(err)
			}
			if err := w.admin.Create(ctx, theirs.DeepCopy()); err != nil {
				t.Fatal(err)
			}
			now := w.meshService("apps", "ollama-mesh")
			now.Annotations = map[string]string{"edited": "after it was created"}
			if err := w.admin.Update(ctx, now); err != nil {
				t.Fatal(err)
			}
			now = w.meshService("apps", "ollama-mesh")
			do := &client.DeleteOptions{}
			do.ApplyOptions(opts)
			if p := do.Preconditions; p != nil {
				if (p.UID != nil && *p.UID != now.UID) || (p.ResourceVersion != nil && *p.ResourceVersion != now.ResourceVersion) {
					return apierrors.NewConflict(corev1.Resource("services"), obj.GetName(), errors.New("precondition failed"))
				}
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	r := &EgressReconciler{Client: w.c, HS: w.hs, Cfg: w.cfg, Recorder: w.events}

	if err := r.deleteMeshService(w.ctx, svc); err == nil {
		t.Errorf("the delete reported success although the Service it checked had been replaced")
	}
	if !replaced {
		t.Fatal("the delete was never sent")
	}
	wantUntouched(t, w.meshService("apps", "ollama-mesh"), theirs)
}
