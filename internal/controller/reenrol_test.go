package controller

import (
	"strings"
	"testing"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// Advice in a log line gets followed. "Delete the proxy's Secrets to have it
// enrolled afresh" was followed to a second node: the old one still held the
// name in headscale, so the proxy came back beside it as "nas-<suffix>" and
// the old node was left for nobody to clean up. The order that works is the
// node first, then both Secrets, then the pod.

// wantReenrolOrder asserts a line gives the three steps, in order, and not
// the advice that used to be there.
func wantReenrolOrder(t *testing.T, line string) {
	t.Helper()
	node := strings.Index(line, "delete its node in headscale")
	secrets := strings.Index(line, "then both of its Secrets")
	pod := strings.Index(line, "its pod")
	if node < 0 || secrets < node || pod < secrets {
		t.Errorf("the line does not say: the node in headscale, then both Secrets, then the pod, in that order:\n%s", line)
	}
	for _, wrong := range []string{"delete the proxy's Secrets to have it", "Delete the auth-key Secret to have a new key minted"} {
		if strings.Contains(line, wrong) {
			t.Errorf("the line still gives the advice that leaves a duplicate node (%q):\n%s", wrong, line)
		}
	}
}

func TestProxyLeftWithoutAKeyIDSaysHowToReenrolIt(t *testing.T) {
	lw := newLegacyWorld(t, "nas")
	// Two nodes joined with what looks like its key: nothing is recorded.
	lw.hs.nodes = []headscale.Node{
		joinedWith("1", "nas", "41", legacyKeyShown, "tag:svc"),
		joinedWith("2", "nas-1", "42", legacyKeyShown, "tag:svc"),
	}
	lw.mustReconcile(lw.parent)

	said := lw.linesAbout("stays without a recorded key id")
	if len(said) != 1 {
		t.Fatalf("lines about the proxy staying as it is: %q", said)
	}
	wantReenrolOrder(t, said[0])
	if !strings.Contains(said[0], "nas-mesh-authkey") || !strings.Contains(said[0], "nas-mesh-state") {
		t.Errorf("the line does not name the two Secrets:\n%s", said[0])
	}
	lw.wantNoKeyInLogs()
}

func TestUnlistedKeySaysHowToReenrolTheProxy(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.hs.keys[0].ID = "moved"
	// Said once per process, and another test may have had it said already.
	notedOnce.Delete("unlisted/nas-mesh")
	logs := rw.captureLogs()

	rw.mustReconcile(rw.parent)

	var said []string
	for _, line := range *logs {
		if strings.Contains(line, "headscale does not list that key") {
			said = append(said, line)
		}
	}
	if len(said) != 1 {
		t.Fatalf("lines about the unlisted key: %q", said)
	}
	wantReenrolOrder(t, said[0])
}
