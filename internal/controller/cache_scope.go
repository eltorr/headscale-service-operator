// Where the manager's cache looks for each kind the operator reads.
//
// A read through the manager's client is answered from an informer, and an
// informer lists and watches a kind either in every namespace or in the ones
// it was told. The RBAC in config/deploy.yaml grants most kinds only in the
// proxy namespace. An informer that looks further than its grant gets
// Forbidden on its first list, never syncs, and every read of that kind then
// waits for a sync that will not come: no error, no log line, a pass that
// simply never ends. That is how the reaper hung on PersistentVolumeClaims.
//
// So the scope of every kind is written down once, here. cmd/main.go builds
// its cache from it, a test there checks each kind's grant against it, and
// the RBAC-enforcing test client refuses a read of any kind missing from
// these lists, so a kind cannot be added to the code without being added
// here.
//
// HTTPRoutes are absent on purpose. They are read as unstructured objects,
// which the manager's client fetches from the API server directly; only the
// HTTPRoute controller's own watch goes through an informer, and that one is
// cluster-wide like the grant.
package controller

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ProxyNamespaceKinds are the kinds the operator reads only in the proxy
// namespace, where the Role grants them: everything a proxy is made of.
func ProxyNamespaceKinds() []client.Object {
	return []client.Object{
		&appsv1.Deployment{},
		&corev1.Secret{},
		&corev1.ConfigMap{},
		&corev1.ServiceAccount{},
		&rbacv1.Role{},
		&rbacv1.RoleBinding{},
		// Not created since node state moved into Secrets, and still read:
		// the reaper lists them so that a state volume left by the earlier
		// layout is found and removed with the rest of its proxy.
		&corev1.PersistentVolumeClaim{},
	}
}

// ClusterWideKinds are the kinds the operator reads in every namespace,
// which the ClusterRole grants: the parents.
func ClusterWideKinds() []client.Object {
	return []client.Object{
		&netv1.Ingress{},
		&corev1.Service{},
	}
}

// CacheByObject is the cache configuration that keeps each informer inside
// its grant: the proxy namespace's kinds are watched there and nowhere
// else, and what is left unnamed is watched everywhere.
func CacheByObject(namespace string) map[client.Object]cache.ByObject {
	out := map[client.Object]cache.ByObject{}
	for _, obj := range ProxyNamespaceKinds() {
		out[obj] = cache.ByObject{Namespaces: map[string]cache.Config{namespace: {}}}
	}
	return out
}
