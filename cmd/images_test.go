package main

import (
	"strings"
	"testing"
)

func TestDefaultProxyImagesArePinned(t *testing.T) {
	if err := checkProxyImages(defaultProxyImage, defaultForwarderImage, ""); err != nil {
		t.Error(err)
	}
}

func TestUnpinnedProxyImagesAreRefused(t *testing.T) {
	hex := strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		proxy, forwarder, allow string
		names                   string // what the error names; empty for none
	}{
		"both pinned":           {"a/b:1@sha256:" + hex, "c@sha256:" + hex, "", ""},
		"proxy by tag":          {"a/b:1", defaultForwarderImage, "", "PROXY_IMAGE"},
		"forwarder by tag":      {defaultProxyImage, "a/b:1", "false", "FORWARDER_IMAGE"},
		"digest cut short":      {"a/b@sha256:" + hex[:63], defaultForwarderImage, "", "PROXY_IMAGE"},
		"digest with a tail":    {"a/b@sha256:" + hex + "a", defaultForwarderImage, "", "PROXY_IMAGE"},
		"digest and no name":    {"@sha256:" + hex, defaultForwarderImage, "", "PROXY_IMAGE"},
		"unpinned on purpose":   {"a/b:latest", "a/b", "true", ""},
		"a setting with a typo": {defaultProxyImage, defaultForwarderImage, "yes", "ALLOW_UNPINNED_IMAGES"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkProxyImages(tc.proxy, tc.forwarder, tc.allow)
			if tc.names == "" && err != nil {
				t.Errorf("refused: %v", err)
			}
			if tc.names != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.names+" is ")) {
				t.Errorf("got %v, want an error about %s", err, tc.names)
			}
		})
	}
}
