// The broker holds the headscale API key in the operator's place; see
// internal/broker.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/net/netutil"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/eltorr/headscale-service-operator/internal/broker"
	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

func main() {
	ctrl.SetLogger(zap.New())
	if err := run(); err != nil {
		ctrl.Log.Error(err, "the broker stopped")
		os.Exit(1)
	}
}

func need(key string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s has to be set", key)
}

func number(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 10000 {
		return 0, fmt.Errorf("%s is %q; want a number from 1 to 10000", key, v)
	}
	return n, nil
}

func settings() (s broker.Settings, err error) {
	if s.Caller, err = need("CALLER"); err != nil {
		return s, err
	}
	if s.User, err = need("HEADSCALE_USER"); err != nil {
		return s, err
	}
	roles, err := need("ROLES")
	if err != nil {
		return s, err
	}
	if s.Roles, err = broker.ParseRoles(roles); err != nil {
		return s, fmt.Errorf("ROLES: %w", err)
	}
	s.MaxTTL = 24 * time.Hour
	if s.MintsPerHour, err = number("MAX_MINTS_PER_HOUR", 20); err != nil {
		return s, err
	}
	if s.RemovalsPerTenMinutes, err = number("MAX_REMOVALS_PER_TEN_MINUTES", 5); err != nil {
		return s, err
	}
	s.RetagsPerTenMinutes, err = number("MAX_RETAGS_PER_TEN_MINUTES", 10)
	return s, err
}

func run() error {
	log := ctrl.Log.WithName("broker")
	set, err := settings()
	if err != nil {
		return err
	}
	hsURL, err := need("HEADSCALE_URL")
	if err != nil {
		return err
	}
	if err := checkURL(hsURL); err != nil {
		return err
	}
	keyFile, err := need("HEADSCALE_APIKEY_FILE")
	if err != nil {
		return err
	}
	ns, err := need("POD_NAMESPACE")
	if err != nil {
		return err
	}
	audience, err := need("AUDIENCE")
	if err != nil {
		return err
	}
	cert, key := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if (cert == "" || key == "") && os.Getenv("ALLOW_HTTP") != "true" {
		return errors.New("TLS_CERT_FILE and TLS_KEY_FILE have to be set: minted keys and the caller's token cross this connection. ALLOW_HTTP=true serves without")
	}
	hs, _, err := headscale.NewFromSettings(hsURL, "", keyFile)
	if err != nil {
		return err
	}
	kc, err := client.New(ctrl.GetConfigOrDie(), client.Options{Scheme: clientgoscheme.Scheme})
	if err != nil {
		return err
	}
	rec := &broker.ConfigMapRecord{Client: kc, Namespace: ns, Name: "headscale-broker-keys"}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	start, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	b, err := broker.New(start, hs, &broker.TokenReviews{Client: kc, Audience: audience, Subject: set.Caller}, rec, set, log)
	if err != nil {
		return err
	}
	log.Info("starting", "caller", set.Caller, "audience", audience, "roles", set.Roles, "maxTTL", set.MaxTTL.String(),
		"mintsPerHour", set.MintsPerHour, "removalsPerTenMinutes", set.RemovalsPerTenMinutes, "retagsPerTenMinutes", set.RetagsPerTenMinutes, "tls", cert != "")
	// Neither holds up the start: this container shares headscale's pod, and
	// the tailnet must not wait for it.
	go func() {
		for wait := time.Second; ; wait = min(2*wait, 5*time.Minute) {
			c, done := context.WithTimeout(ctx, time.Minute)
			n, err := b.Adopt(c, os.Getenv("ADOPT_KEY_IDS"))
			done()
			if err == nil {
				log.Info("adopted what was minted before", "new", n)
				break
			}
			log.Error(err, "could not adopt the keys in ADOPT_KEY_IDS; trying again")
			if !sleep(ctx, wait) {
				return
			}
		}
		for sleep(ctx, 24*time.Hour) {
			prune(ctx, b, log)
		}
	}()
	go func() {
		// Early too, so that restarts do not keep it from ever running.
		if sleep(ctx, 10*time.Minute) {
			prune(ctx, b, log)
		}
	}()
	go watchExpiry(ctx, hs)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}
		// Not through the mux, which redirects a path it would clean up.
		b.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: ":8443", Handler: root, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 45 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 12 << 10}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		// Longer than a mint takes: cut off before its record, a key would be
		// live and unknown.
		c, done := context.WithTimeout(context.Background(), 40*time.Second)
		defer done()
		_ = srv.Shutdown(c)
	}()
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	// The operator needs a handful.
	ln = netutil.LimitListener(ln, 128)
	if cert == "" {
		log.Info("warning: serving without TLS")
		err = srv.Serve(ln)
	} else {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13,
			// Read each time, so that a renewed certificate needs no restart.
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				c, err := tls.LoadX509KeyPair(cert, key)
				return &c, err
			}}
		err = srv.ServeTLS(ln, "", "")
	}
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}

func prune(ctx context.Context, b *broker.Broker, log logr.Logger) {
	c, done := context.WithTimeout(ctx, time.Minute)
	defer done()
	if _, err := b.Prune(c); err != nil {
		log.Error(err, "could not tidy the record")
	}
}

// sleep is false when there is nothing more to wait for.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// watchExpiry says once a day how long the API key has left, in its last two
// weeks as an error.
func watchExpiry(ctx context.Context, hs *headscale.Client) {
	log := ctrl.Log.WithName("apikey")
	for {
		wait := 24 * time.Hour
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		exp, found, err := hs.OwnAPIKeyExpiry(c)
		cancel()
		days := int(time.Until(exp).Hours() / 24)
		switch {
		case err != nil:
			log.Info("could not read the API key's expiry; trying again later", "why", err.Error())
			wait = 15 * time.Minute
		case !found:
			log.Info("the API key in use was not found among headscale's, so its expiry is not known")
		case days < 14:
			log.Error(errors.New("the headscale API key is about to expire"), "replace it: "+headscale.RotateHint, "daysRemaining", days)
		default:
			log.Info("the headscale API key is valid", "daysRemaining", days)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// checkURL refuses any headscale but one on loopback. Whoever may write
// Services or routes can make a name lead to a pod of their own, with a valid
// certificate where TLS ends at a Gateway; a loopback address leads nowhere
// else.
func checkURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return errors.New("HEADSCALE_URL has to be a scheme and a host, such as http://127.0.0.1:8080")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.IsLoopback() && (u.Scheme == "http" || u.Scheme == "https") {
		return nil
	}
	return errors.New("HEADSCALE_URL does not lead to a loopback address. Run the broker in headscale's pod and use http://127.0.0.1:<port>; anywhere else, the API key crosses a network to whatever a name leads to")
}
