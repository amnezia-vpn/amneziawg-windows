/* SPDX-License-Identifier: MIT */

package conf

import (
	"fmt"
	"strings"
	"testing"
)

func firewallProfile(t *testing.T, options string, peers ...string) string {
	t.Helper()
	var b strings.Builder
	key := func() *Key {
		k, err := NewPrivateKey()
		if err != nil {
			t.Fatal("key generation failed")
		}
		return k
	}
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = 192.0.2.10/32\nDNS = 192.0.2.53\n%s\n", key().String(), options)
	for _, allowed := range peers {
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", key().Public().String(), allowed)
	}
	return b.String()
}

func TestMultiPeerProfileRoundTrip(t *testing.T) {
	text := firewallProfile(t, "MultiPeerKillSwitch = true", "0.0.0.0/0, ::/0", "198.18.0.0/15")
	cfg, err := FromWgQuickWithUnknownEncoding(text, "test")
	if err != nil {
		t.Fatal("valid explicit multi-peer profile rejected")
	}
	cfg.DeduplicateNetworkEntries()
	if len(cfg.Peers) != 2 || strings.Count(cfg.ToWgQuick(), "MultiPeerKillSwitch = true\n") != 1 {
		t.Fatal("lost explicit option or peer")
	}
	uapi, err := cfg.ToUAPI()
	if err != nil || strings.Contains(strings.ToLower(uapi), "killswitch") || strings.Contains(strings.ToLower(uapi), "kill_switch") {
		t.Fatal("unexpected device configuration")
	}
	snapshot := fmt.Sprintf("public_key=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npublic_key=%s\nallowed_ip=198.18.0.0/15\n\n",
		cfg.Peers[0].PublicKey.HexString(), cfg.Peers[1].PublicKey.HexString())
	live, err := FromUAPI(strings.NewReader(snapshot), cfg)
	if err != nil || !strings.Contains(live.ToWgQuick(), "MultiPeerKillSwitch = true\n") {
		t.Fatal("lost local setting on runtime refresh")
	}
	if enabled, err := live.ShouldBlockUntunneledTraffic(); err != nil || !enabled {
		t.Fatal("runtime refresh changed policy")
	}
	roundTrip, err := FromWgQuick(cfg.ToWgQuick(), "test")
	if err != nil || !roundTrip.Interface.MultiPeerKillSwitch {
		t.Fatal("export cannot be imported")
	}
}

func TestMultiPeerFirewallDecision(t *testing.T) {
	const (
		full    = "0.0.0.0/0, ::/0"
		private = "198.18.0.0/15"
		enabled = "MultiPeerKillSwitch = true"
		off     = "Table = off"
	)
	for _, tc := range []struct {
		name, options    string
		routes           []string
		reject, restrict bool
	}{
		{"one-ipv4", "", []string{"0.0.0.0/0"}, false, true},
		{"one-ipv6", "", []string{"::/0"}, false, true},
		{"one-dual", "", []string{full}, false, true},
		{"one-split", "", []string{private}, false, false},
		{"one-table-off", off, []string{full}, false, false},
		{"one-nonzero", "", []string{"192.0.2.1/0"}, false, false},
		{"two-unchanged", "", []string{full, private}, false, false},
		{"two-off", "MultiPeerKillSwitch = false", []string{full, private}, false, false},
		{"single-false-does-not-disable", "MultiPeerKillSwitch = false", []string{full}, false, true},
		{"two", enabled, []string{full, private}, false, true},
		{"two-reversed", enabled, []string{private, full}, false, true},
		{"dual-across-peers", enabled, []string{"0.0.0.0/0", "::/0"}, false, true},
		{"case-insensitive", "multipeerkillswitch = TRUE # local", []string{private, full}, false, true},
		{"invalid", "MultiPeerKillSwitch = maybe", []string{full, private}, true, false},
		{"empty-value", "MultiPeerKillSwitch =", []string{full, private}, true, false},
		{"duplicate", enabled + "\nMultiPeerKillSwitch = false", []string{full, private}, true, false},
		{"wrong-section", "", []string{full, private + "\n" + enabled}, true, false},
		{"no-peers", enabled, nil, true, false},
		{"one-peer", enabled, []string{full}, true, false},
		{"table-off", enabled + "\n" + off, []string{full, private}, true, false},
		{"ipv4-only", enabled, []string{"0.0.0.0/0", private}, true, false},
		{"ipv6-only", enabled, []string{"::/0", private}, true, false},
		{"halves", enabled, []string{"0.0.0.0/1,128.0.0.0/1", "::/0"}, true, false},
		{"nonzero", enabled, []string{"192.0.2.7/0, ::/0", private}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := FromWgQuick(firewallProfile(t, tc.options, tc.routes...), "test")
			if (e != nil) != tc.reject {
				t.Fatal("unexpected parse result")
			}
			if tc.reject {
				return
			}
			got, e := c.ShouldBlockUntunneledTraffic()
			if e != nil || got != tc.restrict {
				t.Fatalf("firewall decision = %v, want %v", got, tc.restrict)
			}
			if tc.options == "" && strings.Contains(c.ToWgQuick(), "MultiPeerKillSwitch") {
				t.Fatal("altered legacy profile")
			}
		})
	}
}

func TestMultiPeerRecheckAtActivation(t *testing.T) {
	const enabled = "MultiPeerKillSwitch = true"
	text := firewallProfile(t, enabled, "0.0.0.0/0, ::/0", "198.18.0.0/15")
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{"table-off", func(c *Config) { c.Interface.TableOff = true }},
		{"missing-peer", func(c *Config) { c.Peers = c.Peers[:1] }},
		{"missing-default", func(c *Config) { c.Peers[0].AllowedIPs = c.Peers[0].AllowedIPs[:1] }},
		{"own-key", func(c *Config) { c.Peers[0].PublicKey = *c.Interface.PrivateKey.Public() }},
		{"repeated-peer", func(c *Config) { c.Peers[1].PublicKey = c.Peers[0].PublicKey }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := FromWgQuick(text, "test")
			if err != nil {
				t.Fatal("valid profile rejected")
			}
			tc.edit(c)
			if _, err := c.ShouldBlockUntunneledTraffic(); err == nil {
				t.Fatal("invalid opt-in silently accepted at activation")
			}
			if _, err := FromWgQuick(c.ToWgQuick(), "test"); err == nil {
				t.Fatal("invalid opt-in accepted at import")
			} else if _, ok := err.(*ParseError); !ok {
				t.Fatalf("expected *ParseError, got %T", err)
			}
		})
	}
}
