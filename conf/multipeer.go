/* SPDX-License-Identifier: MIT */

package conf

import "github.com/amnezia-vpn/amneziawg-windows/v3/l18n"

// ShouldBlockUntunneledTraffic reports whether to restrict traffic to the tunnel.
// A single peer with a default route retains the automatic protection.
// With multiple peers, require explicit opt-in and both default routes.
func (conf *Config) ShouldBlockUntunneledTraffic() (bool, error) {
	explicit := conf.Interface.MultiPeerKillSwitch
	if !explicit && (conf.Interface.TableOff || len(conf.Peers) != 1) {
		return false, nil
	}
	seen := make(map[Key]bool)
	if explicit && !conf.Interface.PrivateKey.IsZero() {
		// The device ignores a peer with its own public key.
		seen[*conf.Interface.PrivateKey.Public()] = true
	}
	var v4, v6 bool
	for i := range conf.Peers {
		p := &conf.Peers[i]
		if explicit {
			if seen[p.PublicKey] {
				return false, &ParseError{l18n.Sprintf("Peer public keys must be distinct from each other and the interface key"), "MultiPeerKillSwitch"}
			}
			seen[p.PublicKey] = true
		}
		for _, r := range p.AllowedIPs {
			if r.Cidr != 0 || !r.IP.IsUnspecified() {
				continue
			}
			if r.IP.To4() != nil {
				v4 = true
			} else {
				v6 = true
			}
		}
	}
	if explicit && (conf.Interface.TableOff || len(conf.Peers) < 2 || !v4 || !v6) {
		return false, &ParseError{l18n.Sprintf("Multiple peers, IPv4 and IPv6 default routes and an enabled routing table are required"), "MultiPeerKillSwitch"}
	}
	return v4 || v6, nil
}
