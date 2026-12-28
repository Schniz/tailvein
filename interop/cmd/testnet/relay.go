// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/envknob"
	_ "tailscale.com/feature/relayserver"
	"tailscale.com/ipn"
	"tailscale.com/net/udprelay/status"
)

type relayEnableResp struct {
	baseResp
	Port   uint16 `json:"port,omitempty"`
	Static string `json:"static,omitempty"`
}

func (h *cmdHandler) cmdRelayEnable() any {
	h.ln.control.SetPeerRelayGrants(true)
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return relayEnableResp{baseResp: failResp(fmt.Errorf("local client: %w", err))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Port 0 picks an unused port.
	var port uint16
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{RelayServerPort: &port},
		RelayServerPortSet: true,
	}); err != nil {
		return relayEnableResp{baseResp: failResp(fmt.Errorf("EditPrefs(RelayServerPort=0): %w", err))}
	}

	var st *status.ServerStatus
	deadline := time.Now().Add(20 * time.Second)
	for {
		st, err = lc.DebugPeerRelaySessions(ctx)
		if err == nil && st != nil && st.UDPPort != nil && *st.UDPPort != 0 {
			break
		}
		if time.Now().After(deadline) {
			return relayEnableResp{baseResp: failResp(fmt.Errorf("relay server did not start: %v", err))}
		}
		time.Sleep(100 * time.Millisecond)
	}
	port = *st.UDPPort
	static := fmt.Sprintf("127.0.0.1:%d", port)
	ap, err := netip.ParseAddrPort(static)
	if err != nil {
		return relayEnableResp{baseResp: failResp(fmt.Errorf("parse static relay endpoint: %w", err))}
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:                         ipn.Prefs{RelayServerStaticEndpoints: []netip.AddrPort{ap}},
		RelayServerStaticEndpointsSet: true,
	}); err != nil {
		return relayEnableResp{baseResp: failResp(fmt.Errorf("EditPrefs(RelayServerStaticEndpoints): %w", err))}
	}
	time.Sleep(100 * time.Millisecond)
	return relayEnableResp{baseResp: baseResp{OK: true}, Port: port, Static: static}
}

func (h *cmdHandler) cmdRelayDisable() any {
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("local client: %v", err)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:                         ipn.Prefs{RelayServerStaticEndpoints: []netip.AddrPort{}},
		RelayServerPortSet:            true,
		RelayServerStaticEndpointsSet: true,
	}); err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("EditPrefs(disable relay server): %v", err)}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		st, err := lc.DebugPeerRelaySessions(ctx)
		if err == nil && (st == nil || st.UDPPort == nil) {
			h.ln.control.SetPeerRelayGrants(false)
			return baseResp{OK: true}
		}
		if time.Now().After(deadline) {
			return baseResp{OK: false, Error: fmt.Sprintf("relay server still listening after disable: %v", err)}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type relayClientJSON struct {
	Endpoint   string `json:"endpoint"`
	ShortDisco string `json:"short_disco"`
	PacketsTx  uint64 `json:"packets_tx"`
	BytesTx    uint64 `json:"bytes_tx"`
}

type relaySessionJSON struct {
	VNI     uint32          `json:"vni"`
	Client1 relayClientJSON `json:"client1"`
	Client2 relayClientJSON `json:"client2"`
}

type relaySessionsResp struct {
	baseResp
	UDPPort  uint16             `json:"udp_port"`
	Sessions []relaySessionJSON `json:"sessions"`
}

func (h *cmdHandler) cmdRelaySessions() any {
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return relaySessionsResp{baseResp: failResp(fmt.Errorf("local client: %w", err))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := lc.DebugPeerRelaySessions(ctx)
	if err != nil {
		return relaySessionsResp{baseResp: failResp(fmt.Errorf("debug peer relay sessions: %w", err))}
	}
	out := relaySessionsResp{baseResp: baseResp{OK: true}, Sessions: []relaySessionJSON{}}
	if st == nil {
		return out
	}
	if st.UDPPort != nil {
		out.UDPPort = *st.UDPPort
	}
	for _, s := range st.Sessions {
		out.Sessions = append(out.Sessions, relaySessionJSON{
			VNI:     s.VNI,
			Client1: relayClientJSONFromStatus(s.Client1),
			Client2: relayClientJSONFromStatus(s.Client2),
		})
	}
	return out
}

func relayClientJSONFromStatus(c status.ClientInfo) relayClientJSON {
	out := relayClientJSON{
		ShortDisco: c.ShortDisco,
		PacketsTx:  c.PacketsTx,
		BytesTx:    c.BytesTx,
	}
	if c.Endpoint.IsValid() {
		out.Endpoint = c.Endpoint.String()
	}
	return out
}

func (h *cmdHandler) cmdNeverDirectUDP(arg string) any {
	var on bool
	switch strings.ToLower(arg) {
	case "on", "true", "1":
		on = true
	case "off", "false", "0":
		on = false
	default:
		return blockUDPResp{baseResp: failResp(errors.New("usage: never-direct-udp on|off"))}
	}
	val := "false"
	if on {
		val = "true"
	}
	envknob.Setenv("TS_DEBUG_NEVER_DIRECT_UDP", val)
	if !on {
		if h.p.s.Sys() != nil {
			if ms := h.p.s.Sys().MagicSock.Get(); ms != nil {
				ms.ReSTUN("never-direct-udp-off")
			}
		}
	}
	return blockUDPResp{baseResp: baseResp{OK: true}, BlockUDP: on}
}
