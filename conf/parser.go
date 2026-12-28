/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding/unicode"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-windows/v3/l18n"
)

var _specialHandshakeTags = map[string]struct{}{
	"i1":    struct{}{},
	"i2":    struct{}{},
	"i3":    struct{}{},
	"i4":    struct{}{},
	"i5":    struct{}{},
	"j1":    struct{}{},
	"j2":    struct{}{},
	"j3":    struct{}{},
	"itime": struct{}{},
}

// Optional AWG 3+ interface keys may be present with an empty value (treated as unset / 0).
var _optionalEmptyInterfaceKeys = map[string]struct{}{
	"headerprotectionkey":    {},
	"contentpaddingaddition": {},
	"rekeyaftertime":         {},
	"rekeytimeout":           {},
	"rejectaftertime":        {},
	"keepalivetimeout":       {},
	"maxhandshakeattempts":   {},
	"randomtrailers":         {},
	"disablecookies":         {},
}

type ParseError struct {
	why      string
	offender string
}

func (e *ParseError) Error() string {
	return l18n.Sprintf("%s: %q", e.why, e.offender)
}

// A malformed key line can reach a syntax error before its value is parsed.
func lineForError(line string) string {
	for _, field := range []string{"RelayKey", "relay_key"} {
		if len(line) >= len(field) && strings.EqualFold(line[:len(field)], field) {
			return field
		}
	}
	return line
}

func parseIPCidr(s string) (ipcidr *IPCidr, err error) {
	var addrStr, cidrStr string
	var cidr int

	i := strings.IndexByte(s, '/')
	if i < 0 {
		addrStr = s
	} else {
		addrStr, cidrStr = s[:i], s[i+1:]
	}

	err = &ParseError{l18n.Sprintf("Invalid IP address"), s}
	addr := net.ParseIP(addrStr)
	if addr == nil {
		return
	}
	maybeV4 := addr.To4()
	if maybeV4 != nil {
		addr = maybeV4
	}
	if len(cidrStr) > 0 {
		err = &ParseError{l18n.Sprintf("Invalid network prefix length"), s}
		cidr, err = strconv.Atoi(cidrStr)
		if err != nil || cidr < 0 || cidr > 128 {
			return
		}
		if cidr > 32 && maybeV4 != nil {
			return
		}
	} else {
		if maybeV4 != nil {
			cidr = 32
		} else {
			cidr = 128
		}
	}
	return &IPCidr{addr, uint8(cidr)}, nil
}

func parseEndpoint(s string) (*Endpoint, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return nil, &ParseError{l18n.Sprintf("Missing port from endpoint"), s}
	}
	host, portStr := s[:i], s[i+1:]
	if len(host) < 1 {
		return nil, &ParseError{l18n.Sprintf("Invalid endpoint host"), host}
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}
	hostColon := strings.IndexByte(host, ':')
	if host[0] == '[' || host[len(host)-1] == ']' || hostColon > 0 {
		err := &ParseError{l18n.Sprintf("Brackets must contain an IPv6 address"), host}
		if len(host) > 3 && host[0] == '[' && host[len(host)-1] == ']' && hostColon > 0 {
			end := len(host) - 1
			if i := strings.LastIndexByte(host, '%'); i > 1 {
				end = i
			}
			maybeV6 := net.ParseIP(host[1:end])
			if maybeV6 == nil || len(maybeV6) != net.IPv6len {
				return nil, err
			}
		} else {
			return nil, err
		}
		host = host[1 : len(host)-1]
	}
	return &Endpoint{host, uint16(port)}, nil
}

func parseMTU(s string) (uint16, error) {
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if m < 576 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("Invalid MTU"), s}
	}
	return uint16(m), nil
}

func parsePort(s string) (uint16, error) {
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if m < 0 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("Invalid port"), s}
	}
	return uint16(m), nil
}

func parseUint16(value, name string) (uint16, error) {
	m, err := strconv.Atoi(value)
	if err != nil {
		return 0, err
	}
	if m < 0 || m > math.MaxUint16 {
		return 0, &ParseError{l18n.Sprintf("Invalid %s", name), value}
	}
	return uint16(m), nil
}
func parseUint32(value, name string) (uint32, error) {
	m, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, err
	}
	if m < 0 || m > math.MaxUint32 {
		return 0, &ParseError{l18n.Sprintf("Invalid %s", name), value}
	}
	return uint32(m), nil
}

func parsePersistentKeepalive(s string) (string, error) {
	if s == "off" || s == "(off)" {
		return "0", nil
	}
	return s, nil
}

func parseTableOff(s string) (bool, error) {
	if s == "off" {
		return true, nil
	} else if s == "auto" || s == "main" {
		return false, nil
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return false, err
}

func parseKeyBase64(s string) (*Key, error) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, &ParseError{l18n.Sprintf("Invalid key: %v", err), s}
	}
	if len(k) != KeyLength {
		return nil, &ParseError{l18n.Sprintf("Keys must decode to exactly 32 bytes"), s}
	}
	var key Key
	copy(key[:], k)
	return &key, nil
}

func parseKeyHex(s string) (*Key, error) {
	k, err := hex.DecodeString(s)
	if err != nil {
		return nil, &ParseError{l18n.Sprintf("Invalid key: %v", err), s}
	}
	if len(k) != KeyLength {
		return nil, &ParseError{l18n.Sprintf("Keys must decode to exactly 32 bytes"), s}
	}
	var key Key
	copy(key[:], k)
	return &key, nil
}

func parseRelayPath(s, field string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) <= 2*device.RelayPathMax {
		if path, err := hex.DecodeString(s); err == nil {
			return path, nil
		}
	}
	return nil, invalidRelayPath(field)
}

func invalidRelayPath(field string) *ParseError {
	return &ParseError{l18n.Sprintf("Expected up to 64 bytes in hexadecimal pairs"), field}
}

func parseBytesOrStamp(s string) (uint64, error) {
	b, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, &ParseError{l18n.Sprintf("Number must be a number between 0 and 2^64-1: %v", err), s}
	}
	return b, nil
}

func splitList(s string) ([]string, error) {
	var out []string
	for _, split := range strings.Split(s, ",") {
		trim := strings.TrimSpace(split)
		if len(trim) == 0 {
			return nil, &ParseError{l18n.Sprintf("Two commas in a row"), s}
		}
		out = append(out, trim)
	}
	return out, nil
}

type parserState int

const (
	inInterfaceSection parserState = iota
	inPeerSection
	notInASection
)

func (c *Config) maybeAddPeer(p *Peer) {
	if p != nil {
		c.Peers = append(c.Peers, *p)
	}
}

type peerPolicy int

const (
	requireUniquePeers peerPolicy = iota
	loadStoredPeers
	editStoredPeers
)

func (c *Config) validatePeers(policy peerPolicy) error {
	seen := make(map[Key]int, len(c.Peers))
	n := 0
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.PublicKey.IsZero() {
			return &ParseError{l18n.Sprintf("All peers must have public keys"), l18n.Sprintf("[none specified]")}
		}
		if len(p.RelayPath) > device.RelayPathMax {
			return invalidRelayPath("RelayPath")
		}
		if previous, ok := seen[p.PublicKey]; ok {
			// Older versions could save a peer twice after a second [Interface].
			// Preserve conflicting sections for editing without combining them.
			if policy != requireUniquePeers && reflect.DeepEqual(c.Peers[previous], *p) {
				continue
			}
			if policy != editStoredPeers {
				return &ParseError{l18n.Sprintf("Duplicate peer public key"), fmt.Sprintf("[Peer] #%d", i+1)}
			}
		}
		seen[p.PublicKey] = n
		if n != i {
			c.Peers[n] = *p
		}
		n++
	}
	if n != len(c.Peers) {
		c.Peers = c.Peers[:n]
	}
	return nil
}

func FromWgQuick(s string, name string) (*Config, error) {
	return fromWgQuick(s, name, requireUniquePeers)
}

func fromWgQuick(s string, name string, policy peerPolicy) (*Config, error) {
	if !TunnelNameIsValid(name) {
		return nil, &ParseError{l18n.Sprintf("Tunnel name is not valid"), name}
	}
	lines := strings.Split(s, "\n")
	parserState := notInASection
	conf := Config{Name: name}
	sawPrivateKey := false
	conf.Interface.MTU = 1420
	var peer *Peer
	for _, line := range lines {
		pound := strings.IndexByte(line, '#')
		if pound >= 0 {
			line = line[:pound]
		}
		line = strings.TrimSpace(line)
		lineLower := strings.ToLower(line)
		if len(line) == 0 {
			continue
		}
		if lineLower == "[interface]" {
			conf.maybeAddPeer(peer)
			peer = nil
			parserState = inInterfaceSection
			continue
		}
		if lineLower == "[peer]" {
			conf.maybeAddPeer(peer)
			peer = &Peer{}
			parserState = inPeerSection
			continue
		}
		if parserState == notInASection {
			return nil, &ParseError{l18n.Sprintf("Line must occur in a section"), lineForError(line)}
		}
		equals := strings.IndexByte(line, '=')
		if equals < 0 {
			return nil, &ParseError{l18n.Sprintf("Config key is missing an equals separator"), lineForError(line)}
		}
		key, val := strings.TrimSpace(lineLower[:equals]), strings.TrimSpace(line[equals+1:])
		_, allowEmptyHandshake := _specialHandshakeTags[key]
		_, allowEmptyOptional := _optionalEmptyInterfaceKeys[key]
		allowEmptyPath := parserState == inPeerSection && key == "relaypath"
		if len(val) == 0 && !allowEmptyHandshake && !allowEmptyOptional && !allowEmptyPath {
			return nil, &ParseError{l18n.Sprintf("Key must have a value"), lineForError(line)}
		}
		if parserState == inInterfaceSection {
			switch key {
			case "privatekey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.PrivateKey = *k
				sawPrivateKey = true
			case "listenport":
				p, err := parsePort(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ListenPort = p
			case "jc":
				junkPacketCount, err := parseUint16(val, "junkPacketCount")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketCount = junkPacketCount
			case "jmin":
				junkPacketMinSize, err := parseUint16(val, "junkPacketMinSize")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketMinSize = junkPacketMinSize
			case "jmax":
				junkPacketMaxSize, err := parseUint16(val, "junkPacketMaxSize")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketMaxSize = junkPacketMaxSize
			case "s1":
				initPacketJunkSize, err := parseUint16(
					val,
					"initPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.InitPacketJunkSize = initPacketJunkSize
			case "s2":
				responsePacketJunkSize, err := parseUint16(
					val,
					"responsePacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.ResponsePacketJunkSize = responsePacketJunkSize
			case "s3":
				cookieReplyJunkSize, err := parseUint16(
					val,
					"cookieReplyPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.CookieReplyPacketJunkSize = cookieReplyJunkSize
			case "s4":
				transportJunkSize, err := parseUint16(
					val,
					"transportPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.TransportPacketJunkSize = transportJunkSize
			case "h1":
				conf.Interface.InitPacketMagicHeader = val
			case "h2":
				conf.Interface.ResponsePacketMagicHeader = val
			case "h3":
				conf.Interface.UnderloadPacketMagicHeader = val
			case "h4":
				conf.Interface.TransportPacketMagicHeader = val
			case "i1", "i2", "i3", "i4", "i5":
				if len(val) == 0 {
					continue
				}
				if conf.Interface.IPackets == nil {
					conf.Interface.IPackets = make(map[string]string)
				}
				conf.Interface.IPackets[key] = val
			case "headerprotectionkey":
				if len(val) == 0 {
					conf.Interface.HeaderProtectionKey = Key{}
					continue
				}
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.HeaderProtectionKey = *k
			case "contentpaddingaddition":
				conf.Interface.ContentPaddingAddition = val
			case "rekeyaftertime":
				conf.Interface.RekeyAfterTime = val
			case "rekeytimeout":
				conf.Interface.RekeyTimeout = val
			case "rejectaftertime":
				conf.Interface.RejectAfterTime = val
			case "keepalivetimeout":
				conf.Interface.KeepaliveTimeout = val
			case "maxhandshakeattempts":
				conf.Interface.MaxHandshakeAttempts = val
			case "randomtrailers":
				conf.Interface.RandomTrailers = val
			case "disablecookies":
				conf.Interface.DisableCookies = val
			case "mtu":
				m, err := parseMTU(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.MTU = m
			case "address":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a, err := parseIPCidr(address)
					if err != nil {
						return nil, err
					}
					conf.Interface.Addresses = append(conf.Interface.Addresses, *a)
				}
			case "dns":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a := net.ParseIP(address)
					if a == nil {
						conf.Interface.DNSSearch = append(conf.Interface.DNSSearch, address)
					} else {
						conf.Interface.DNS = append(conf.Interface.DNS, a)
					}
				}
			case "preup":
				conf.Interface.PreUp = val
			case "postup":
				conf.Interface.PostUp = val
			case "predown":
				conf.Interface.PreDown = val
			case "postdown":
				conf.Interface.PostDown = val
			case "table":
				tableOff, err := parseTableOff(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.TableOff = tableOff
			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for [Interface] section"), key}
			}
		} else if parserState == inPeerSection {
			switch key {
			case "publickey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				peer.PublicKey = *k
			case "presharedkey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				peer.PresharedKey = *k
			case "relaykey":
				k, err := base64.StdEncoding.Strict().DecodeString(val)
				if err != nil || len(k) != KeyLength || len(val) != base64.StdEncoding.EncodedLen(KeyLength) {
					return nil, &ParseError{l18n.Sprintf("Expected a 32-byte key in standard Base64"), "RelayKey"}
				}
				peer.RelayKey = Key(k)
			case "relaypath":
				path, err := parseRelayPath(val, "RelayPath")
				if err != nil {
					return nil, err
				}
				peer.RelayPath = path
			case "allowedips":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a, err := parseIPCidr(address)
					if err != nil {
						return nil, err
					}
					peer.AllowedIPs = append(peer.AllowedIPs, *a)
				}
			case "persistentkeepalive":
				p, err := parsePersistentKeepalive(val)
				if err != nil {
					return nil, err
				}
				peer.PersistentKeepalive = p
			case "endpoint":
				e, err := parseEndpoint(val)
				if err != nil {
					return nil, err
				}
				peer.Endpoint = *e
			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for [Peer] section"), key}
			}
		}
	}
	conf.maybeAddPeer(peer)

	if !sawPrivateKey {
		return nil, &ParseError{l18n.Sprintf("An interface must have a private key"), l18n.Sprintf("[none specified]")}
	}
	if err := conf.validatePeers(policy); err != nil {
		return nil, err
	}

	return &conf, nil
}

func FromWgQuickWithUnknownEncoding(s string, name string) (*Config, error) {
	return fromWgQuickWithUnknownEncoding(s, name, requireUniquePeers)
}

func fromWgQuickWithUnknownEncoding(s string, name string, policy peerPolicy) (*Config, error) {
	c, firstErr := fromWgQuick(s, name, policy)
	if firstErr == nil {
		return c, nil
	}
	for _, encoding := range unicode.All {
		decoded, err := encoding.NewDecoder().String(s)
		if err == nil {
			c, err := fromWgQuick(decoded, name, policy)
			if err == nil {
				return c, nil
			}
		}
	}
	return nil, firstErr
}

func FromUAPI(reader io.Reader, existingConfig *Config) (*Config, error) {
	parserState := inInterfaceSection
	conf := Config{
		Name: existingConfig.Name,
		Interface: Interface{
			Addresses:                  existingConfig.Interface.Addresses,
			DNS:                        existingConfig.Interface.DNS,
			DNSSearch:                  existingConfig.Interface.DNSSearch,
			MTU:                        existingConfig.Interface.MTU,
			PreUp:                      existingConfig.Interface.PreUp,
			PostUp:                     existingConfig.Interface.PostUp,
			PreDown:                    existingConfig.Interface.PreDown,
			PostDown:                   existingConfig.Interface.PostDown,
			TableOff:                   existingConfig.Interface.TableOff,
			JunkPacketCount:            existingConfig.Interface.JunkPacketCount,
			JunkPacketMinSize:          existingConfig.Interface.JunkPacketMinSize,
			JunkPacketMaxSize:          existingConfig.Interface.JunkPacketMaxSize,
			InitPacketJunkSize:         existingConfig.Interface.InitPacketJunkSize,
			ResponsePacketJunkSize:     existingConfig.Interface.ResponsePacketJunkSize,
			CookieReplyPacketJunkSize:  existingConfig.Interface.CookieReplyPacketJunkSize,
			TransportPacketJunkSize:    existingConfig.Interface.TransportPacketJunkSize,
			InitPacketMagicHeader:      existingConfig.Interface.InitPacketMagicHeader,
			ResponsePacketMagicHeader:  existingConfig.Interface.ResponsePacketMagicHeader,
			UnderloadPacketMagicHeader: existingConfig.Interface.UnderloadPacketMagicHeader,
			TransportPacketMagicHeader: existingConfig.Interface.TransportPacketMagicHeader,
			IPackets:                   existingConfig.Interface.IPackets,
			HeaderProtectionKey:        existingConfig.Interface.HeaderProtectionKey,
			ContentPaddingAddition:     existingConfig.Interface.ContentPaddingAddition,
			RekeyAfterTime:             existingConfig.Interface.RekeyAfterTime,
			RekeyTimeout:               existingConfig.Interface.RekeyTimeout,
			RejectAfterTime:            existingConfig.Interface.RejectAfterTime,
			KeepaliveTimeout:           existingConfig.Interface.KeepaliveTimeout,
			MaxHandshakeAttempts:       existingConfig.Interface.MaxHandshakeAttempts,
			RandomTrailers:             existingConfig.Interface.RandomTrailers,
			DisableCookies:             existingConfig.Interface.DisableCookies,
		},
	}
	var peer *Peer
	lineReader := bufio.NewReader(reader)
	for {
		line, err := lineReader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = line[:len(line)-1]
		if len(line) == 0 {
			break
		}
		equals := strings.IndexByte(line, '=')
		if equals < 0 {
			return nil, &ParseError{l18n.Sprintf("Config key is missing an equals separator"), lineForError(line)}
		}
		key, val := line[:equals], line[equals+1:]
		switch key {
		case "public_key":
			conf.maybeAddPeer(peer)
			peer = &Peer{}
			parserState = inPeerSection
		case "errno":
			if val == "0" {
				continue
			} else {
				return nil, &ParseError{l18n.Sprintf("Error in getting configuration"), val}
			}
		}
		allowEmptyPath := parserState == inPeerSection && key == "relay_path"
		if len(val) == 0 && !allowEmptyPath {
			return nil, &ParseError{l18n.Sprintf("Key must have a value"), lineForError(line)}
		}
		if parserState == inInterfaceSection {
			switch key {
			case "private_key":
				k, err := parseKeyHex(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.PrivateKey = *k
			case "listen_port":
				p, err := parsePort(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ListenPort = p
			case "jc":
				junkPacketCount, err := parseUint16(val, "junkPacketCount")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketCount = junkPacketCount
			case "jmin":
				junkPacketMinSize, err := parseUint16(val, "junkPacketMinSize")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketMinSize = junkPacketMinSize
			case "jmax":
				junkPacketMaxSize, err := parseUint16(val, "junkPacketMaxSize")
				if err != nil {
					return nil, err
				}
				conf.Interface.JunkPacketMaxSize = junkPacketMaxSize
			case "s1":
				initPacketJunkSize, err := parseUint16(
					val,
					"initPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.InitPacketJunkSize = initPacketJunkSize
			case "s2":
				responsePacketJunkSize, err := parseUint16(
					val,
					"responsePacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.ResponsePacketJunkSize = responsePacketJunkSize
			case "s3":
				cookieReplyJunkSize, err := parseUint16(
					val,
					"cookieReplyPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.CookieReplyPacketJunkSize = cookieReplyJunkSize
			case "s4":
				transportJunkSize, err := parseUint16(
					val,
					"transportPacketJunkSize",
				)
				if err != nil {
					return nil, err
				}
				conf.Interface.TransportPacketJunkSize = transportJunkSize
			case "h1":
				conf.Interface.InitPacketMagicHeader = val
			case "h2":
				conf.Interface.ResponsePacketMagicHeader = val
			case "h3":
				conf.Interface.UnderloadPacketMagicHeader = val
			case "h4":
				conf.Interface.TransportPacketMagicHeader = val
			case "i1", "i2", "i3", "i4", "i5":
				if len(val) == 0 {
					return nil, fmt.Errorf("cannot parse empty %s junk value: %s", key, val)
				}
				if conf.Interface.IPackets == nil {
					conf.Interface.IPackets = make(map[string]string)
				}
				conf.Interface.IPackets[key] = val
			case "header_protection_key":
				k, err := parseKeyHex(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.HeaderProtectionKey = *k
			case "content_padding_addition":
				conf.Interface.ContentPaddingAddition = val
			case "rekey_after_time":
				conf.Interface.RekeyAfterTime = val
			case "rekey_timeout":
				conf.Interface.RekeyTimeout = val
			case "reject_after_time":
				conf.Interface.RejectAfterTime = val
			case "keepalive_timeout":
				conf.Interface.KeepaliveTimeout = val
			case "max_handshake_attempts":
				conf.Interface.MaxHandshakeAttempts = val
			case "random_trailers":
				conf.Interface.RandomTrailers = boolFromUAPI(val)
			case "disable_cookies":
				conf.Interface.DisableCookies = boolFromUAPI(val)
			case "fwmark":
				// Ignored for now.

			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for interface section"), key}
			}
		} else if parserState == inPeerSection {
			switch key {
			case "public_key":
				k, err := parseKeyHex(val)
				if err != nil {
					return nil, err
				}
				peer.PublicKey = *k
			case "preshared_key":
				k, err := parseKeyHex(val)
				if err != nil {
					return nil, err
				}
				peer.PresharedKey = *k
			case "relay_key":
				k, err := parseKeyHex(val)
				if err != nil {
					return nil, &ParseError{l18n.Sprintf("Expected a 32-byte key in hexadecimal"), "relay_key"}
				}
				peer.RelayKey = *k
			case "relay_path":
				path, err := parseRelayPath(val, key)
				if err != nil {
					return nil, err
				}
				peer.RelayPath = path
			case "protocol_version":
				if val != "1" {
					return nil, &ParseError{l18n.Sprintf("Protocol version must be 1"), val}
				}
			case "allowed_ip":
				a, err := parseIPCidr(val)
				if err != nil {
					return nil, err
				}
				peer.AllowedIPs = append(peer.AllowedIPs, *a)
			case "persistent_keepalive_interval":
				p, err := parsePersistentKeepalive(val)
				if err != nil {
					return nil, err
				}
				peer.PersistentKeepalive = p
			case "endpoint":
				e, err := parseEndpoint(val)
				if err != nil {
					return nil, err
				}
				peer.Endpoint = *e
			case "tx_bytes":
				b, err := parseBytesOrStamp(val)
				if err != nil {
					return nil, err
				}
				peer.TxBytes = Bytes(b)
			case "rx_bytes":
				b, err := parseBytesOrStamp(val)
				if err != nil {
					return nil, err
				}
				peer.RxBytes = Bytes(b)
			case "last_handshake_time_sec":
				t, err := parseBytesOrStamp(val)
				if err != nil {
					return nil, err
				}
				peer.LastHandshakeTime += HandshakeTime(time.Duration(t) * time.Second)
			case "last_handshake_time_nsec":
				t, err := parseBytesOrStamp(val)
				if err != nil {
					return nil, err
				}
				peer.LastHandshakeTime += HandshakeTime(time.Duration(t) * time.Nanosecond)
			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for peer section"), key}
			}
		}
	}
	conf.maybeAddPeer(peer)
	if err := conf.validatePeers(requireUniquePeers); err != nil {
		return nil, err
	}

	return &conf, nil
}
