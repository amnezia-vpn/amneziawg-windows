/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"fmt"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// boolToUAPI converts awg-quick on/off (and 0/1/true/false) to UAPI 1/0.
// amneziawg-go uses strconv.ParseBool and rejects "on"/"off".
func boolToUAPI(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "1", "true", "t", "yes":
		return "1"
	default:
		return "0"
	}
}

// boolFromUAPI normalizes UAPI 1/0 (or true/false) to awg-quick on/off.
func boolFromUAPI(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "t", "on", "yes":
		return "on"
	default:
		return "off"
	}
}

// ToWgQuickChecked exports a profile that passes the peer checks used on import.
func (conf *Config) ToWgQuickChecked() (string, error) {
	if err := conf.validatePeers(requireUniquePeers); err != nil {
		return "", err
	}
	return conf.ToWgQuick(), nil
}

// ToWgQuick preserves conflicting peers for editing and returns an empty string
// for oversized relay paths. Use ToWgQuickChecked to report validation errors.
func (conf *Config) ToWgQuick() string {
	var output strings.Builder
	output.WriteString("[Interface]\n")

	output.WriteString(fmt.Sprintf("PrivateKey = %s\n", conf.Interface.PrivateKey.String()))

	if conf.Interface.ListenPort > 0 {
		output.WriteString(fmt.Sprintf("ListenPort = %d\n", conf.Interface.ListenPort))
	}

	if conf.Interface.JunkPacketCount > 0 {
		output.WriteString(fmt.Sprintf("Jc = %d\n", conf.Interface.JunkPacketCount))
	}

	if conf.Interface.JunkPacketMinSize > 0 {
		output.WriteString(fmt.Sprintf("Jmin = %d\n", conf.Interface.JunkPacketMinSize))
	}

	if conf.Interface.JunkPacketMaxSize > 0 {
		output.WriteString(fmt.Sprintf("Jmax = %d\n", conf.Interface.JunkPacketMaxSize))
	}

	if conf.Interface.InitPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("S1 = %d\n", conf.Interface.InitPacketJunkSize))
	}

	if conf.Interface.ResponsePacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("S2 = %d\n", conf.Interface.ResponsePacketJunkSize))
	}

	if conf.Interface.CookieReplyPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("S3 = %d\n", conf.Interface.CookieReplyPacketJunkSize))
	}

	if conf.Interface.TransportPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("S4 = %d\n", conf.Interface.TransportPacketJunkSize))
	}

	if len(conf.Interface.InitPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("H1 = %s\n", conf.Interface.InitPacketMagicHeader))
	}

	if len(conf.Interface.ResponsePacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("H2 = %s\n", conf.Interface.ResponsePacketMagicHeader))
	}

	if len(conf.Interface.UnderloadPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("H3 = %s\n", conf.Interface.UnderloadPacketMagicHeader))
	}

	if len(conf.Interface.TransportPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("H4 = %s\n", conf.Interface.TransportPacketMagicHeader))
	}

	for key, value := range conf.Interface.IPackets {
		output.WriteString(fmt.Sprintf("%s = %s\n", strings.ToUpper(key), value))
	}

	if !conf.Interface.HeaderProtectionKey.IsZero() {
		output.WriteString(fmt.Sprintf("HeaderProtectionKey = %s\n", conf.Interface.HeaderProtectionKey.String()))
	}
	if len(conf.Interface.ContentPaddingAddition) > 0 {
		output.WriteString(fmt.Sprintf("ContentPaddingAddition = %s\n", conf.Interface.ContentPaddingAddition))
	}
	if len(conf.Interface.RekeyAfterTime) > 0 {
		output.WriteString(fmt.Sprintf("RekeyAfterTime = %s\n", conf.Interface.RekeyAfterTime))
	}
	if len(conf.Interface.RekeyTimeout) > 0 {
		output.WriteString(fmt.Sprintf("RekeyTimeout = %s\n", conf.Interface.RekeyTimeout))
	}
	if len(conf.Interface.RejectAfterTime) > 0 {
		output.WriteString(fmt.Sprintf("RejectAfterTime = %s\n", conf.Interface.RejectAfterTime))
	}
	if len(conf.Interface.KeepaliveTimeout) > 0 {
		output.WriteString(fmt.Sprintf("KeepaliveTimeout = %s\n", conf.Interface.KeepaliveTimeout))
	}
	if len(conf.Interface.MaxHandshakeAttempts) > 0 {
		output.WriteString(fmt.Sprintf("MaxHandshakeAttempts = %s\n", conf.Interface.MaxHandshakeAttempts))
	}
	if len(conf.Interface.RandomTrailers) > 0 {
		output.WriteString(fmt.Sprintf("RandomTrailers = %s\n", conf.Interface.RandomTrailers))
	}
	if len(conf.Interface.DisableCookies) > 0 {
		output.WriteString(fmt.Sprintf("DisableCookies = %s\n", conf.Interface.DisableCookies))
	}

	if len(conf.Interface.Addresses) > 0 {
		addrStrings := make([]string, len(conf.Interface.Addresses))
		for i, address := range conf.Interface.Addresses {
			addrStrings[i] = address.String()
		}
		output.WriteString(fmt.Sprintf("Address = %s\n", strings.Join(addrStrings[:], ", ")))
	}

	if len(conf.Interface.DNS)+len(conf.Interface.DNSSearch) > 0 {
		addrStrings := make([]string, 0, len(conf.Interface.DNS)+len(conf.Interface.DNSSearch))
		for _, address := range conf.Interface.DNS {
			addrStrings = append(addrStrings, address.String())
		}
		addrStrings = append(addrStrings, conf.Interface.DNSSearch...)
		output.WriteString(fmt.Sprintf("DNS = %s\n", strings.Join(addrStrings[:], ", ")))
	}

	if conf.Interface.MTU > 0 {
		output.WriteString(fmt.Sprintf("MTU = %d\n", conf.Interface.MTU))
	}

	if len(conf.Interface.PreUp) > 0 {
		output.WriteString(fmt.Sprintf("PreUp = %s\n", conf.Interface.PreUp))
	}
	if len(conf.Interface.PostUp) > 0 {
		output.WriteString(fmt.Sprintf("PostUp = %s\n", conf.Interface.PostUp))
	}
	if len(conf.Interface.PreDown) > 0 {
		output.WriteString(fmt.Sprintf("PreDown = %s\n", conf.Interface.PreDown))
	}
	if len(conf.Interface.PostDown) > 0 {
		output.WriteString(fmt.Sprintf("PostDown = %s\n", conf.Interface.PostDown))
	}
	if conf.Interface.TableOff {
		output.WriteString("Table = off\n")
	}

	for _, peer := range conf.Peers {
		if len(peer.RelayPath) > device.RelayPathMax {
			return ""
		}
		output.WriteString("\n[Peer]\n")

		output.WriteString(fmt.Sprintf("PublicKey = %s\n", peer.PublicKey.String()))

		if !peer.PresharedKey.IsZero() {
			output.WriteString(fmt.Sprintf("PresharedKey = %s\n", peer.PresharedKey.String()))
		}

		if !peer.RelayKey.IsZero() {
			fmt.Fprintf(&output, "RelayKey = %s\n", peer.RelayKey.String())
		}
		if len(peer.RelayPath) != 0 {
			fmt.Fprintf(&output, "RelayPath = %x\n", peer.RelayPath)
		}

		if len(peer.AllowedIPs) > 0 {
			addrStrings := make([]string, len(peer.AllowedIPs))
			for i, address := range peer.AllowedIPs {
				addrStrings[i] = address.String()
			}
			output.WriteString(fmt.Sprintf("AllowedIPs = %s\n", strings.Join(addrStrings[:], ", ")))
		}

		if !peer.Endpoint.IsEmpty() {
			output.WriteString(fmt.Sprintf("Endpoint = %s\n", peer.Endpoint.String()))
		}

		if len(peer.PersistentKeepalive) > 0 && peer.PersistentKeepalive != "0" && peer.PersistentKeepalive != "off" {
			output.WriteString(fmt.Sprintf("PersistentKeepalive = %s\n", peer.PersistentKeepalive))
		}
	}
	return output.String()
}

func (conf *Config) ToUAPI() (string, error) {
	if err := conf.validatePeers(requireUniquePeers); err != nil {
		return "", err
	}
	var output strings.Builder
	output.WriteString(fmt.Sprintf("private_key=%s\n", conf.Interface.PrivateKey.HexString()))

	if conf.Interface.ListenPort > 0 {
		output.WriteString(fmt.Sprintf("listen_port=%d\n", conf.Interface.ListenPort))
	}

	if conf.Interface.JunkPacketCount > 0 {
		output.WriteString(fmt.Sprintf("jc=%d\n", conf.Interface.JunkPacketCount))
	}

	if conf.Interface.JunkPacketMinSize > 0 {
		output.WriteString(fmt.Sprintf("jmin=%d\n", conf.Interface.JunkPacketMinSize))
	}

	if conf.Interface.JunkPacketMaxSize > 0 {
		output.WriteString(fmt.Sprintf("jmax=%d\n", conf.Interface.JunkPacketMaxSize))
	}

	if conf.Interface.InitPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("s1=%d\n", conf.Interface.InitPacketJunkSize))
	}

	if conf.Interface.ResponsePacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("s2=%d\n", conf.Interface.ResponsePacketJunkSize))
	}

	if conf.Interface.CookieReplyPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("s3=%d\n", conf.Interface.CookieReplyPacketJunkSize))
	}

	if conf.Interface.TransportPacketJunkSize > 0 {
		output.WriteString(fmt.Sprintf("s4=%d\n", conf.Interface.TransportPacketJunkSize))
	}

	if len(conf.Interface.InitPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("h1=%s\n", conf.Interface.InitPacketMagicHeader))
	}

	if len(conf.Interface.ResponsePacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("h2=%s\n", conf.Interface.ResponsePacketMagicHeader))
	}

	if len(conf.Interface.UnderloadPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("h3=%s\n", conf.Interface.UnderloadPacketMagicHeader))
	}

	if len(conf.Interface.TransportPacketMagicHeader) > 0 {
		output.WriteString(fmt.Sprintf("h4=%s\n", conf.Interface.TransportPacketMagicHeader))
	}

	for key, value := range conf.Interface.IPackets {
		output.WriteString(fmt.Sprintf("%s=%s\n", key, value))
	}

	if !conf.Interface.HeaderProtectionKey.IsZero() {
		output.WriteString(fmt.Sprintf("header_protection_key=%s\n", conf.Interface.HeaderProtectionKey.HexString()))
	}
	if len(conf.Interface.ContentPaddingAddition) > 0 {
		output.WriteString(fmt.Sprintf("content_padding_addition=%s\n", conf.Interface.ContentPaddingAddition))
	}
	if len(conf.Interface.RekeyAfterTime) > 0 {
		output.WriteString(fmt.Sprintf("rekey_after_time=%s\n", conf.Interface.RekeyAfterTime))
	}
	if len(conf.Interface.RekeyTimeout) > 0 {
		output.WriteString(fmt.Sprintf("rekey_timeout=%s\n", conf.Interface.RekeyTimeout))
	}
	if len(conf.Interface.RejectAfterTime) > 0 {
		output.WriteString(fmt.Sprintf("reject_after_time=%s\n", conf.Interface.RejectAfterTime))
	}
	if len(conf.Interface.KeepaliveTimeout) > 0 {
		output.WriteString(fmt.Sprintf("keepalive_timeout=%s\n", conf.Interface.KeepaliveTimeout))
	}
	if len(conf.Interface.MaxHandshakeAttempts) > 0 {
		output.WriteString(fmt.Sprintf("max_handshake_attempts=%s\n", conf.Interface.MaxHandshakeAttempts))
	}
	if len(conf.Interface.RandomTrailers) > 0 {
		output.WriteString(fmt.Sprintf("random_trailers=%s\n", boolToUAPI(conf.Interface.RandomTrailers)))
	}
	if len(conf.Interface.DisableCookies) > 0 {
		output.WriteString(fmt.Sprintf("disable_cookies=%s\n", boolToUAPI(conf.Interface.DisableCookies)))
	}

	if len(conf.Peers) > 0 {
		output.WriteString("replace_peers=true\n")
	}

	for _, peer := range conf.Peers {
		output.WriteString(fmt.Sprintf("public_key=%s\n", peer.PublicKey.HexString()))

		if !peer.PresharedKey.IsZero() {
			output.WriteString(fmt.Sprintf("preshared_key=%s\n", peer.PresharedKey.HexString()))
		}

		if !peer.RelayKey.IsZero() {
			fmt.Fprintf(&output, "relay_key=%s\n", peer.RelayKey.HexString())
		}
		if len(peer.RelayPath) != 0 {
			fmt.Fprintf(&output, "relay_path=%x\n", peer.RelayPath)
		}

		if !peer.Endpoint.IsEmpty() {
			resolvedIP, err := resolveHostname(peer.Endpoint.Host)
			if err != nil {
				return "", err
			}
			resolvedEndpoint := Endpoint{resolvedIP, peer.Endpoint.Port}
			output.WriteString(fmt.Sprintf("endpoint=%s\n", resolvedEndpoint.String()))
		}

		keepalive := peer.PersistentKeepalive
		if keepalive == "" || keepalive == "off" {
			keepalive = "0"
		}
		output.WriteString(fmt.Sprintf("persistent_keepalive_interval=%s\n", keepalive))

		if len(peer.AllowedIPs) > 0 {
			output.WriteString("replace_allowed_ips=true\n")
			for _, address := range peer.AllowedIPs {
				output.WriteString(fmt.Sprintf("allowed_ip=%s\n", address.String()))
			}
		}
	}
	return output.String(), nil
}
