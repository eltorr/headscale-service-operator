package main

import (
	"fmt"
	"regexp"
)

// The images proxies run, unless PROXY_IMAGE or FORWARDER_IMAGE says
// otherwise. A digest, not only a tag: a tag can be moved to other content
// after it was reviewed, and these run beside the credentials that join the
// tailnet. The tag is kept for people to read; the digest is what is pulled.
// Each is the digest of the multi-architecture index, so it fits any node.
//
// Changing one changes every proxy's pod template, so it reaches running
// proxies as PROXY_ROLL says, and not at all under "none".
const (
	// 1.104.4 is the oldest release with the fixes headscale 0.29.7's
	// advisory asks of the clients.
	defaultProxyImage = "docker.io/tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4"
	// socat 1.8+ is required: SOCKS5-CONNECT, which lets tailscaled resolve
	// the mesh hostname, does not exist in 1.7.
	defaultForwarderImage = "docker.io/alpine/socat:1.8.1.3@sha256:c95c67c1b4860a195bb2ea1351cb8388e1ec1bf4636633ccac7e0d19661ed5fe"
)

var pinnedImage = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// checkProxyImages refuses an image that is not pinned by digest, unless
// allowUnpinned, the value of ALLOW_UNPINNED_IMAGES, is "true". It is checked
// at startup, before anything has been written with the image in it.
func checkProxyImages(proxy, forwarder, allowUnpinned string) error {
	switch allowUnpinned {
	case "true":
		return nil
	case "", "false":
	default:
		return fmt.Errorf("ALLOW_UNPINNED_IMAGES is %q; want true or false", allowUnpinned)
	}
	for _, i := range []struct{ setting, image string }{
		{"PROXY_IMAGE", proxy}, {"FORWARDER_IMAGE", forwarder},
	} {
		if !pinnedImage.MatchString(i.image) {
			return fmt.Errorf("%s is %q, which is not pinned by digest; give it as name:tag@sha256:<digest>, or set ALLOW_UNPINNED_IMAGES=true to run whatever the tag points at", i.setting, i.image)
		}
	}
	return nil
}
