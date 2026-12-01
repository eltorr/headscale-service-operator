// Command headscale-service-operator exposes Kubernetes Ingress hosts onto a
// headscale mesh.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/eltorr/headscale-service-operator/internal/controller"
	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// boolSetting reads a setting that is "true" or "false" and nothing else.
// Several of these are what stands between the operator and deleting
// things, and read loosely a typo decides the matter: "True" or "1" for
// DRY_RUN would have meant off.
func boolSetting(key string, def bool) (bool, error) {
	switch v := os.Getenv(key); v {
	case "":
		return def, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s is %q; want \"true\" or \"false\"", key, v)
	}
}

// maxTeardownsSetting reads MAX_TEARDOWNS: how many proxies may be torn
// down in ten minutes. Zero is allowed and means none.
func maxTeardownsSetting() (int, error) {
	v := env("MAX_TEARDOWNS", "1")
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("MAX_TEARDOWNS is %q; want a whole number, 0 or more: how many proxies may be torn down in ten minutes", v)
	}
	return n, nil
}

// safety is the settings that decide what the operator may remove or
// change, as read at startup.
type safety struct {
	dryRun         bool
	reapDryRun     bool
	reapUnrecorded bool
	maxTeardowns   int
	// publishServices turns on publishing Services as devices of their own.
	publishServices bool
	// publishVMs turns on publishing KubeVirt VMs, through Services.
	publishVMs bool
	// egress turns on egress proxies: a way for workloads to dial a device
	// that exists only on the tailnet.
	egress bool
	// proxyRoll is how existing proxies get a changed pod template.
	proxyRoll *controller.ProxyRoll
}

// switches are the plain on/off settings that decide what is watched and
// who may act.
type switches struct {
	watchHTTPRoutes, defaultExpose, leaderElect bool
}

// switchSettings reads them strictly, like the rest: "True" for
// DEFAULT_EXPOSE or LEADER_ELECT used to be read as false.
func switchSettings() (switches, error) {
	var s switches
	var err error
	if s.watchHTTPRoutes, err = boolSetting("WATCH_HTTPROUTES", true); err != nil {
		return s, err
	}
	if s.defaultExpose, err = boolSetting("DEFAULT_EXPOSE", false); err != nil {
		return s, err
	}
	s.leaderElect, err = boolSetting("LEADER_ELECT", true)
	return s, err
}

// defaultMetricsAddr keeps the metrics inside the pod.
const defaultMetricsAddr = "127.0.0.1:8080"

// sendsKeyInClear is whether the API key would cross the network unencrypted
// on every call to this URL.
func sendsKeyInClear(hsURL string) bool {
	u, err := url.Parse(hsURL)
	return err == nil && u.Scheme == "http"
}

func safetySettings() (safety, error) {
	var s safety
	var err error
	if s.dryRun, err = boolSetting("DRY_RUN", false); err != nil {
		return s, err
	}
	// Dry-run defaults ON for the reaper. An operator whose first act on a
	// misconfiguration is to delete nodes is not one you want to meet; make
	// deleting opt-in.
	if s.reapDryRun, err = boolSetting("REAP_DRY_RUN", true); err != nil {
		return s, err
	}
	// A second, separate opt-in: a tagged node that no auth-key Secret
	// records cannot be shown to be the operator's, so removing those is
	// for the operator's owner to ask for by name.
	if s.reapUnrecorded, err = boolSetting("REAP_UNRECORDED", false); err != nil {
		return s, err
	}
	if s.maxTeardowns, err = maxTeardownsSetting(); err != nil {
		return s, err
	}
	// Off unless asked for. A Service may already carry the expose
	// annotation, put there by a chart for some other purpose; with this on
	// by default, installing the operator would make each such Service a
	// device on the tailnet.
	if s.publishServices, err = boolSetting("PUBLISH_SERVICES", false); err != nil {
		return s, err
	}
	if s.publishVMs, err = boolSetting("PUBLISH_VMS", false); err != nil {
		return s, err
	}
	// Off unless asked for. An egress proxy is a tailnet node that dials out
	// for whoever in the cluster can reach its Service, on the say of whoever
	// may annotate a Service: not something to have because the operator was
	// installed for something else.
	if s.egress, err = boolSetting("EGRESS", false); err != nil {
		return s, err
	}
	if s.publishVMs && !s.publishServices {
		// A VM is published through a Service. Without this it would get one
		// that nothing publishes, and look as if it had been.
		return s, errors.New("PUBLISH_VMS is true and PUBLISH_SERVICES is not; a VM is published through a Service, so both are needed")
	}
	// One proxy at a time unless told otherwise: an upgrade that changes the
	// pod template should not restart every proxy at once into a template
	// none of them has run.
	s.proxyRoll, err = controller.NewProxyRoll(env("PROXY_ROLL", controller.RollOne))
	return s, err
}

// effectiveSettings is every setting that decides what the operator manages
// and what it may remove, as it will act on them, under the name each is set
// by. It is logged once at startup: a wrong one of these is how an operator
// comes to tear down proxies that were meant to stay, and the first place
// to look is what it thought it was told. No credential is among them.
func effectiveSettings(cfg controller.Config, s safety) []any {
	return []any{
		"GATEWAY_NAME", cfg.GatewayName,
		"INGRESS_CLASS", cfg.IngressClass,
		"DEFAULT_EXPOSE", cfg.DefaultExpose,
		"NODE_TAGS", cfg.Tags,
		"ALLOWED_TAGS", cfg.AllowedTags,
		"ALLOWED_NAMESPACES", cfg.AllowedNamespaces,
		"NAMESPACE_TAGS", cfg.NamespaceTags,
		"NAMESPACE_NAMES", cfg.NamespaceNames,
		"WATCH_HTTPROUTES", !cfg.SkipHTTPRoutes,
		"DRY_RUN", s.dryRun,
		"REAP_DRY_RUN", s.reapDryRun,
		"REAP_UNRECORDED", s.reapUnrecorded,
		"MAX_TEARDOWNS", s.maxTeardowns,
		"PROXY_ROLL", s.proxyRoll.Mode(),
		"PUBLISH_SERVICES", s.publishServices,
		"PUBLISH_VMS", s.publishVMs,
		"EGRESS", s.egress,
		"TAILNET_DOMAIN", cfg.TailnetDomain,
		"VM_TAGS", cfg.VMTags,
		"VM_AGENT_NAMESPACES", cfg.VMAgentNamespaces,
		"VM_SSH_TAG", cfg.VMSSHTag,
		"PROXY_NAMESPACE", cfg.Namespace,
		"TARGET_SERVICE", cfg.TargetService,
		"RESYNC_INTERVAL", cfg.ResyncInterval.String(),
		"PROXY_IMAGE", cfg.ProxyImage,
		"FORWARDER_IMAGE", cfg.ForwarderImage,
	}
}

// askable is every tag a device may come by other than through VM_SSH_TAG.
func askable(tags, allowed, vm []string, byNamespace map[string][]string) [][]string {
	out := [][]string{tags, allowed, vm}
	for _, t := range byNamespace {
		out = append(out, t)
	}
	return out
}

// checkTargetService makes sure TARGET_SERVICE names a Service as
// namespace/name. The value is split on its slash to build the cluster DNS
// name every ingress proxy forwards to; a value without one came out as a
// name with no Service in it, which no proxy can reach and none reports.
func checkTargetService(v string) error {
	ns, name, ok := strings.Cut(v, "/")
	if !ok || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Label(name)) > 0 {
		return fmt.Errorf("TARGET_SERVICE is %q; want namespace/name of the Service proxies forward to, such as gateway/cilium-gateway-lab", v)
	}
	return nil
}

// keySourceMessage says where the API key is read from.
func keySourceMessage(fileOverEnv bool, keyFile string) string {
	switch {
	case fileOverEnv:
		return "HEADSCALE_APIKEY_FILE and HEADSCALE_APIKEY are both set; using the file and ignoring the environment variable. Remove the variable: it keeps a copy of the key in the pod's environment for nothing"
	case keyFile != "":
		return "reading the headscale API key from a file; a replaced file is picked up without a restart"
	default:
		return "reading the headscale API key from HEADSCALE_APIKEY; replacing it needs a restart. Set HEADSCALE_APIKEY_FILE to a mounted Secret file to avoid that"
	}
}

// probes are the operator's liveness and readiness checks.
//
// Readiness fails while headscale rejects the API key: nothing can be
// minted or cleaned up until a person replaces it, and that should show on
// the pod rather than only in its log. Liveness is a bare ping on purpose.
// If it depended on headscale, an outage or a dead key would have the
// kubelet restart the operator in a loop, and a restart fixes neither.
func probes(hs *headscale.Client) (live, ready healthz.Checker) {
	return healthz.Ping, headscale.NewAuthCheck(hs).Ready
}

// cacheOptions keeps each informer inside what RBAC grants. Most kinds are
// granted only in the proxy namespace, so their informers are scoped there:
// a cluster-wide informer for one of them is refused its first list, never
// syncs, and every read of that kind through the manager's client then
// waits for ever without a word in the log. Which kind looks where is
// written down once, in the controller package, and checked against
// config/deploy.yaml by TestInformersStayInsideTheirGrants.
func cacheOptions(namespace string) cache.Options {
	return cache.Options{ByObject: controller.CacheByObject(namespace)}
}

func main() {
	var probeAddr, metricsAddr string
	// Loopback unless asked otherwise: the endpoint has no authentication.
	flag.StringVar(&metricsAddr, "metrics-bind-address", defaultMetricsAddr, "metrics endpoint; it is unauthenticated, so anything but loopback opens it to whoever can reach the pod")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "health probe endpoint")
	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	// Every annotation, label and finalizer is filed under one domain, read
	// from the environment when the process started. A name the API server
	// would refuse stops the operator here, before it has written anything.
	if err := controller.CheckDomain(); err != nil {
		setupLog.Error(err, "invalid "+controller.DomainEnv)
		os.Exit(1)
	}
	if d := controller.Domain(); d != controller.DefaultDomain {
		setupLog.Info(controller.DomainEnv+" is set: annotations, labels and finalizers are read and written under this domain. It must be the one every existing object was made under: the operator refuses to start beside proxies of another", "domain", d)
	}

	// The API key is a powerful credential -- it can delete any node on the
	// tailnet -- so it comes from a mounted Secret, never a flag. A file is
	// preferred to the environment: the key expires, and a file can be
	// replaced under a running operator where an environment variable cannot.
	hsURL := env("HEADSCALE_URL", "http://headscale.headscale.svc.cluster.local:8080")
	if sendsKeyInClear(hsURL) {
		// logr has no warning level, so the line says what it is.
		setupLog.Info("warning: HEADSCALE_URL is http, so the API key, which is full control of the tailnet, crosses the network unencrypted on every call. Use an https URL, or keep headscale and the operator where nothing else can read the traffic between them", "url", hsURL)
	}
	keyFile := os.Getenv("HEADSCALE_APIKEY_FILE")
	hs, fileOverEnv, err := headscale.NewFromSettings(hsURL, os.Getenv("HEADSCALE_APIKEY"), keyFile)
	if err != nil {
		setupLog.Error(err, "no usable headscale API key")
		os.Exit(1)
	}
	setupLog.Info(keySourceMessage(fileOverEnv, keyFile), "file", keyFile)

	resync, err := time.ParseDuration(env("RESYNC_INTERVAL", "10m"))
	if err != nil {
		setupLog.Error(err, "invalid RESYNC_INTERVAL")
		os.Exit(1)
	}
	// A number that is not a port stopped nothing before: it was cut down to
	// 32 bits and handed to every proxy as where to forward.
	port, ok := controller.ParsePort(env("TARGET_PORT", "443"))
	if !ok {
		setupLog.Error(fmt.Errorf("TARGET_PORT is %q; want a port number from 1 to 65535", os.Getenv("TARGET_PORT")), "invalid TARGET_PORT")
		os.Exit(1)
	}

	// The operator, not the annotated object, decides which ACL tags a node
	// may carry. A typo in either list fails here, where it is cheap, rather
	// than as refused mints or an override list that allows nothing.
	tags, allowedTags, err := controller.TagSettings(env("NODE_TAGS", "tag:svc"), os.Getenv("ALLOWED_TAGS"))
	if err != nil {
		setupLog.Error(err, "invalid tag settings")
		os.Exit(1)
	}

	// Closed until someone opens it: with no list, nothing says who may
	// publish, and the operator does not guess "everyone".
	if err := controller.RequireNamespaces(os.Getenv("ALLOWED_NAMESPACES")); err != nil {
		setupLog.Error(err, "invalid namespace settings")
		os.Exit(1)
	}
	allowedNamespaces, namespaceTags, err := controller.NamespaceSettings(os.Getenv("ALLOWED_NAMESPACES"), os.Getenv("NAMESPACE_TAGS"))
	if err != nil {
		setupLog.Error(err, "invalid namespace settings")
		os.Exit(1)
	}
	namespaceNames, err := controller.NameSettings(os.Getenv("NAMESPACE_NAMES"), allowedNamespaces)
	if err != nil {
		setupLog.Error(err, "invalid namespace settings")
		os.Exit(1)
	}
	if len(allowedNamespaces) == 0 {
		// logr has no warning level, so the line says what it is.
		setupLog.Info("warning: ALLOWED_NAMESPACES is " + controller.AllNamespaces + ", so an object in any namespace may be published. In a cluster others can write to, list the namespaces instead")
	}

	vmTags, err := controller.VMTagSetting(os.Getenv("VM_TAGS"))
	if err != nil {
		setupLog.Error(err, "invalid tag settings")
		os.Exit(1)
	}

	agentNamespaces, sshTag, err := controller.VMAgentSettings(os.Getenv("VM_AGENT_NAMESPACES"), os.Getenv("VM_SSH_TAG"), askable(tags, allowedTags, vmTags, namespaceTags)...)
	if err != nil {
		setupLog.Error(err, "invalid VM agent settings")
		os.Exit(1)
	}

	// Decided once, here, and carried in the configuration: whether routes
	// are watched is also what "no such kind" for HTTPRoutes means later, to
	// a reconcile looking for a proxy's other claimants and to the reaper.
	sw, err := switchSettings()
	if err != nil {
		setupLog.Error(err, "invalid setting")
		os.Exit(1)
	}
	tailnetDomain, err := controller.TailnetDomainSetting(os.Getenv("TAILNET_DOMAIN"))
	if err != nil {
		setupLog.Error(err, "invalid setting")
		os.Exit(1)
	}

	safe, err := safetySettings()
	if err != nil {
		setupLog.Error(err, "invalid setting")
		os.Exit(1)
	}

	if len(agentNamespaces) > 0 && !safe.publishVMs {
		setupLog.Error(nil, "VM_AGENT_NAMESPACES is set and PUBLISH_VMS is not true; VMs are not published without it")
		os.Exit(1)
	}

	cfg := controller.Config{
		IngressClass:      env("INGRESS_CLASS", "cilium"),
		GatewayName:       env("GATEWAY_NAME", ""),
		SkipHTTPRoutes:    !sw.watchHTTPRoutes,
		DefaultExpose:     sw.defaultExpose,
		TargetService:     env("TARGET_SERVICE", "kube-system/cilium-ingress"),
		TargetPort:        port,
		LoginServer:       env("LOGIN_SERVER", ""),
		User:              env("HEADSCALE_USER", ""),
		Tags:              tags,
		AllowedTags:       allowedTags,
		AllowedNamespaces: allowedNamespaces,
		NamespaceTags:     namespaceTags,
		ProxyImage:        env("PROXY_IMAGE", defaultProxyImage),
		ForwarderImage:    env("FORWARDER_IMAGE", defaultForwarderImage),
		Namespace:         env("PROXY_NAMESPACE", ""),
		ResyncInterval:    resync,
		DryRun:            safe.dryRun,
		PublishServices:   safe.publishServices,
		PublishVMs:        safe.publishVMs,
		NamespaceNames:    namespaceNames,
		Egress:            safe.egress,
		TailnetDomain:     tailnetDomain,
		VMTags:            vmTags,
		VMAgentNamespaces: agentNamespaces,
		VMSSHTag:          sshTag,
		Roll:              safe.proxyRoll,
	}
	if cfg.LoginServer == "" || cfg.User == "" || cfg.Namespace == "" {
		setupLog.Error(nil, "LOGIN_SERVER, HEADSCALE_USER and PROXY_NAMESPACE are required")
		os.Exit(1)
	}
	if err := checkTargetService(cfg.TargetService); err != nil {
		setupLog.Error(err, "invalid TARGET_SERVICE")
		os.Exit(1)
	}

	if err := checkProxyImages(cfg.ProxyImage, cfg.ForwarderImage, os.Getenv("ALLOW_UNPINNED_IMAGES")); err != nil {
		setupLog.Error(err, "invalid proxy image")
		os.Exit(1)
	}

	setupLog.Info("effective settings: what is managed, and what may be removed", effectiveSettings(cfg, safe)...)
	if cfg.DryRun {
		setupLog.Info("DRY_RUN is on: no node is deleted or retagged, no pre-auth key expired or replaced, no proxy object deleted and no proxy passed to another parent. Each such decision is logged in a line beginning \"dry run: would\". New parents are still enrolled, and status is still written. An object deleted meanwhile keeps its finalizer until DRY_RUN is turned off")
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         sw.leaderElect,
		// One name whatever the annotation domain, held in the proxy
		// namespace and not wherever the pod happens to run: what two
		// operators must not share is that namespace, so that is where they
		// meet. A changed domain then does not leave the old pod leading
		// beside the new one during a rollout either.
		LeaderElectionID:        "headscale-service-operator",
		LeaderElectionNamespace: cfg.Namespace,
		Cache:                   cacheOptions(cfg.Namespace),
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Before anything is reconciled: a proxy namespace holding another
	// annotation domain's proxies is one this operator must not work in.
	guardCtx, cancelGuard := context.WithTimeout(context.Background(), time.Minute)
	err = controller.CheckNamespaceDomain(guardCtx, mgr.GetAPIReader(), cfg.Namespace)
	cancelGuard()
	if err != nil {
		setupLog.Error(err, "refusing to start")
		os.Exit(1)
	}
	// And again on taking the lead. A standby started while the namespace
	// was empty passed the check above; by the time it leads, the operator
	// it takes over from may have filled the namespace under another domain.
	if err := mgr.Add(&controller.DomainGuard{Reader: mgr.GetAPIReader(), Namespace: cfg.Namespace}); err != nil {
		setupLog.Error(err, "unable to add the annotation domain check")
		os.Exit(1)
	}

	// One brake for every controller and the reaper: the mistake it is for
	// shows up as many parents each releasing one proxy. Its record is read
	// past the cache, which trails the brake's own writes, and lives in the
	// proxy namespace, where the Role already grants get, create and update
	// on ConfigMaps for the serve configs; no rule was added for it.
	cfg.Brake = controller.NewPersistentTeardownBrake(ctrl.LoggerInto(context.Background(), setupLog),
		safe.maxTeardowns, mgr.GetAPIReader(), mgr.GetClient(), cfg.Namespace, time.Now())

	// The recorder for the core Events API, deprecated in controller-runtime
	// in favour of events.k8s.io. It is used on purpose: the ClusterRole in
	// config/deploy.yaml grants create and patch on core events and nothing
	// on events.k8s.io, and an Event that is refused is silently lost.
	//nolint:staticcheck
	recorder := mgr.GetEventRecorderFor("headscale-service-operator")

	if err := (&controller.IngressReconciler{
		Client: mgr.GetClient(), HS: hs, Cfg: cfg, Recorder: recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller")
		os.Exit(1)
	}

	if sw.watchHTTPRoutes {
		if cfg.GatewayName == "" {
			// Said once, here, because nothing else will: the routes are
			// exposed exactly as asked and no reconcile has a reason to
			// mention which Gateway they hang off. logr has no warning
			// level, so the line says what it is.
			setupLog.Info("warning: GATEWAY_NAME is empty, so an HTTPRoute that asks to be exposed is put on the tailnet whichever Gateway it is attached to. Set GATEWAY_NAME to namespace/name to consider only the routes of one Gateway",
				"defaultExpose", cfg.DefaultExpose)
		}
		if err := (&controller.HTTPRouteReconciler{
			Client: mgr.GetClient(), HS: hs, Cfg: cfg, Recorder: recorder,
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create httproute controller")
			os.Exit(1)
		}
	}

	// A Service annotated to be exposed gets a tailnet device of its own,
	// forwarding to that Service alone, once PUBLISH_SERVICES turns that on.
	// Opt-in by annotation as well, like egress: DEFAULT_EXPOSE is about
	// what sits behind the ingress, and read for Services it would publish
	// every Service in the cluster.
	if cfg.PublishServices {
		if err := (&controller.ServiceReconciler{
			Client: mgr.GetClient(), HS: hs, Cfg: cfg, Recorder: recorder,
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create service controller")
			os.Exit(1)
		}
	} else {
		setupLog.Info("PUBLISH_SERVICES is off: no Service is published on the tailnet, whatever its annotations say, and a device published earlier is left as it is. Set PUBLISH_SERVICES=true to publish Services that carry " + controller.AnnExpose + ": \"true\"")
	}

	// The VirtualMachine kind is watched only when asked for: on a cluster
	// without KubeVirt the watch would never start.
	if cfg.PublishVMs {
		if err := (&controller.VMReconciler{
			Client: mgr.GetClient(), Cfg: cfg, Recorder: recorder,
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create virtual machine controller")
			os.Exit(1)
		}
	}

	// Egress is asked for twice: by EGRESS, and by the annotation on each
	// Service. DEFAULT_EXPOSE only governs ingress exposure and has no effect
	// on it. The controller runs either way: with EGRESS off it makes and
	// changes nothing, but it still releases the finalizer on a Service that
	// is being deleted, which nothing else would.
	if err := (&controller.EgressReconciler{
		Client: mgr.GetClient(), HS: hs, Cfg: cfg, Recorder: recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create egress controller")
		os.Exit(1)
	}
	if !cfg.Egress {
		setupLog.Info("EGRESS is off: no egress proxy is made, whatever a Service's " + controller.AnnEgressTarget + " annotation says, and one made earlier is left as it is until its Service is deleted. Set EGRESS=true to have them")
	}

	// The reaper removes nothing while either REAP_DRY_RUN or DRY_RUN is on.
	if err := mgr.Add(&controller.Reaper{
		Client: mgr.GetClient(), HS: hs, Cfg: cfg,
		DryRun:         safe.reapDryRun,
		ReapUnrecorded: safe.reapUnrecorded,
		SkipHTTPRoutes: cfg.SkipHTTPRoutes,
	}); err != nil {
		setupLog.Error(err, "unable to add reaper")
		os.Exit(1)
	}

	// Says how long the API key has left at startup, and warns daily once it
	// is within two weeks of expiring, while there is still time to replace it.
	if err := mgr.Add(&controller.APIKeyExpiry{Source: hs, Cfg: cfg}); err != nil {
		setupLog.Error(err, "unable to add API key expiry check")
		os.Exit(1)
	}

	live, ready := probes(hs)
	if err := mgr.AddHealthzCheck("healthz", live); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", ready); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting", "target", cfg.TargetService, "resync", cfg.ResyncInterval.String())

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited")
		os.Exit(1)
	}
}
