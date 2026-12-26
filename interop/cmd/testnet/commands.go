// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

type cmdHandler struct {
	ln *localNet
	p  *peer
}

type baseResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func failResp(err error) baseResp {
	return baseResp{OK: false, Error: err.Error()}
}

func parsePayload(s string) ([]byte, error) {
	if rest, ok := strings.CutPrefix(s, "hex:"); ok {
		b, err := hex.DecodeString(rest)
		if err != nil {
			return nil, fmt.Errorf("bad hex payload: %w", err)
		}
		return b, nil
	}
	return []byte(s), nil
}

func parseAddrPort(ipStr, portStr string) (netip.Addr, uint16, error) {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("bad ip %q: %w", ipStr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("bad port %q: %w", portStr, err)
	}
	return ip, uint16(port), nil
}

type dialResp struct {
	baseResp
	Reply    string `json:"reply"`
	ReplyHex string `json:"reply_hex"`
	ReplyLen int    `json:"reply_len"`
}

func (h *cmdHandler) cmdDial(ipStr, portStr string, payload []byte) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return dialResp{baseResp: failResp(err)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	if err != nil {
		return dialResp{baseResp: failResp(fmt.Errorf("dial: %w", err))}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write(payload); err != nil {
		return dialResp{baseResp: failResp(fmt.Errorf("write: %w", err))}
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			return dialResp{baseResp: failResp(fmt.Errorf("close write: %w", err))}
		}
	}
	reply, err := io.ReadAll(io.LimitReader(c, 16<<20))
	if err != nil {
		return dialResp{baseResp: failResp(fmt.Errorf("read: %w", err))}
	}
	return dialResp{
		baseResp: baseResp{OK: true},
		Reply:    string(reply),
		ReplyHex: hex.EncodeToString(reply),
		ReplyLen: len(reply),
	}
}

type dialManyResp struct {
	baseResp
	Count    int      `json:"count"`
	OKCount  int      `json:"ok_count"`
	Failures []string `json:"failures,omitempty"`
}

func (h *cmdHandler) cmdDialMany(ipStr, portStr, countStr string, payload []byte) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return dialManyResp{baseResp: failResp(err)}
	}
	count, err := strconv.Atoi(countStr)
	if err != nil || count < 1 || count > 200 {
		return dialManyResp{baseResp: failResp(fmt.Errorf("bad count %q", countStr))}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	failures := []string{}
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			if err != nil {
				mu.Lock()
				failures = append(failures, fmt.Sprintf("%d: dial: %v", i, err))
				mu.Unlock()
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := c.Write(payload); err != nil {
				mu.Lock()
				failures = append(failures, fmt.Sprintf("%d: write: %v", i, err))
				mu.Unlock()
				return
			}
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				if err := cw.CloseWrite(); err != nil {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("%d: close write: %v", i, err))
					mu.Unlock()
					return
				}
			}
			reply, err := io.ReadAll(io.LimitReader(c, 1<<20))
			if err != nil {
				mu.Lock()
				failures = append(failures, fmt.Sprintf("%d: read: %v", i, err))
				mu.Unlock()
				return
			}
			if !bytes.Equal(reply, payload) {
				mu.Lock()
				failures = append(failures, fmt.Sprintf("%d: reply mismatch len=%d", i, len(reply)))
				mu.Unlock()
				return
			}
			mu.Lock()
			okCount++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	resp := dialManyResp{Count: count, OKCount: okCount, Failures: failures}
	if okCount == count {
		resp.baseResp = baseResp{OK: true}
	} else {
		resp.baseResp = failResp(fmt.Errorf("%d/%d connections failed: %s", count-okCount, count, strings.Join(failures[:min(len(failures), 3)], "; ")))
	}
	return resp
}

type udpResp struct {
	baseResp
	Reply    string `json:"reply"`
	ReplyHex string `json:"reply_hex"`
	ReplyLen int    `json:"reply_len"`
}

func (h *cmdHandler) cmdUDP(ipStr, portStr string, payload []byte) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return udpResp{baseResp: failResp(err)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := h.p.s.Dial(ctx, "udp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	if err != nil {
		return udpResp{baseResp: failResp(fmt.Errorf("dial udp: %w", err))}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(payload); err != nil {
		return udpResp{baseResp: failResp(fmt.Errorf("write: %w", err))}
	}
	buf := make([]byte, 64<<10)
	n, err := c.Read(buf)
	if err != nil {
		return udpResp{baseResp: failResp(fmt.Errorf("read: %w", err))}
	}
	reply := buf[:n]
	return udpResp{
		baseResp: baseResp{OK: true},
		Reply:    string(reply),
		ReplyHex: hex.EncodeToString(reply),
		ReplyLen: len(reply),
	}
}

type httpResp struct {
	baseResp
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	BodyHex    string `json:"body_hex"`
	BodyLen    int    `json:"body_len"`
}

func (h *cmdHandler) cmdHTTP(ipStr, portStr string) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return httpResp{baseResp: failResp(err)}
	}
	url := "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(int(port))) + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return httpResp{baseResp: failResp(err)}
	}
	client := h.p.s.HTTPClient()
	client.Timeout = 15 * time.Second
	res, err := client.Do(req)
	if err != nil {
		return httpResp{baseResp: failResp(fmt.Errorf("http get: %w", err))}
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return httpResp{baseResp: failResp(fmt.Errorf("read body: %w", err))}
	}
	return httpResp{
		baseResp:   baseResp{OK: true},
		StatusCode: res.StatusCode,
		Body:       string(body),
		BodyHex:    hex.EncodeToString(body),
		BodyLen:    len(body),
	}
}

type pingOne struct {
	Type           string  `json:"type"`
	OK             bool    `json:"ok"`
	Error          string  `json:"error,omitempty"`
	IP             string  `json:"ip,omitempty"`
	NodeIP         string  `json:"node_ip,omitempty"`
	NodeName       string  `json:"node_name,omitempty"`
	LatencySeconds float64 `json:"latency_seconds,omitempty"`
	Endpoint       string  `json:"endpoint,omitempty"`
	DERPRegionID   int64   `json:"derp_region_id,omitempty"`
	DERPRegionCode string  `json:"derp_region_code,omitempty"`
	PeerAPIPort    uint16  `json:"peer_api_port,omitempty"`
}

type pingResp struct {
	baseResp
	IP    string  `json:"ip"`
	Disco pingOne `json:"disco"`
	TSMP  pingOne `json:"tsmp"`
}

func (h *cmdHandler) pingOne(ctx context.Context, lc interface {
	Ping(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error)
}, ip netip.Addr, typ tailcfg.PingType) pingOne {
	one := pingOne{Type: string(typ)}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	pr, err := lc.Ping(pctx, ip, typ)
	if err != nil {
		one.Error = err.Error()
		return one
	}
	one.IP = pr.IP
	one.NodeIP = pr.NodeIP
	one.NodeName = pr.NodeName
	one.LatencySeconds = pr.LatencySeconds
	one.Endpoint = pr.Endpoint
	one.DERPRegionID = int64(pr.DERPRegionID)
	one.DERPRegionCode = pr.DERPRegionCode
	one.PeerAPIPort = pr.PeerAPIPort
	if pr.Err != "" {
		one.Error = pr.Err
		return one
	}
	one.OK = true
	return one
}

func (h *cmdHandler) cmdPing(ipStr string) any {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return pingResp{baseResp: failResp(fmt.Errorf("bad ip %q: %w", ipStr, err)), IP: ipStr}
	}
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return pingResp{baseResp: failResp(fmt.Errorf("local client: %w", err)), IP: ip.String()}
	}
	out := pingResp{baseResp: baseResp{OK: true}, IP: ip.String()}
	out.Disco = h.pingOne(context.Background(), lc, ip, tailcfg.PingDisco)
	out.TSMP = h.pingOne(context.Background(), lc, ip, tailcfg.PingTSMP)
	return out
}

type nodeInfo struct {
	ID          string   `json:"id"`
	StableID    string   `json:"stable_id"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Addresses   []string `json:"addresses"`
	AllowedIPs  []string `json:"allowed_ips,omitempty"`
	NodeKey     string   `json:"node_key"`
	MachineKey  string   `json:"machine_key,omitempty"`
	DiscoKey    string   `json:"disco_key,omitempty"`
	User        int64    `json:"user"`
	Online      bool     `json:"online"`
	MachineAuth bool     `json:"machine_authorized"`
}

type nodesResp struct {
	baseResp
	Nodes []nodeInfo `json:"nodes"`
}

func (h *cmdHandler) cmdNodes() any {
	all := h.ln.control.AllNodes()
	out := nodesResp{baseResp: baseResp{OK: true}, Nodes: make([]nodeInfo, 0, len(all))}
	for _, n := range all {
		ni := nodeInfo{
			ID:          n.ID.String(),
			StableID:    string(n.StableID),
			Name:        n.Name,
			Hostname:    n.Hostinfo.Hostname(),
			NodeKey:     n.Key.String(),
			MachineKey:  n.Machine.String(),
			DiscoKey:    n.DiscoKey.String(),
			User:        int64(n.User),
			Online:      n.Online != nil && *n.Online,
			MachineAuth: n.MachineAuthorized,
		}
		for _, pfx := range n.Addresses {
			ni.Addresses = append(ni.Addresses, pfx.String())
		}
		for _, pfx := range n.AllowedIPs {
			ni.AllowedIPs = append(ni.AllowedIPs, pfx.String())
		}
		out.Nodes = append(out.Nodes, ni)
	}
	return out
}

type statusPeer struct {
	PublicKey     string   `json:"public_key"`
	Hostname      string   `json:"hostname"`
	DNSName       string   `json:"dns_name"`
	TailscaleIPs  []string `json:"tailscale_ips"`
	CurAddr       string   `json:"cur_addr"`
	Relay         string   `json:"relay"`
	Addrs         []string `json:"addrs"`
	Online        bool     `json:"online"`
	Active        bool     `json:"active"`
	LastHandshake string   `json:"last_handshake,omitempty"`
	RxBytes       int64    `json:"rx_bytes"`
	TxBytes       int64    `json:"tx_bytes"`
	InNetworkMap  bool     `json:"in_network_map"`
	InMagicSock   bool     `json:"in_magic_sock"`
	InEngine      bool     `json:"in_engine"`
}

type statusResp struct {
	baseResp
	BackendState string       `json:"backend_state"`
	Self         statusPeer   `json:"self"`
	Peers        []statusPeer `json:"peers"`
	Health       []string     `json:"health,omitempty"`
}

func peerStatusToJSON(ps *ipnstate.PeerStatus) statusPeer {
	out := statusPeer{
		PublicKey:    ps.PublicKey.String(),
		Hostname:     ps.HostName,
		DNSName:      ps.DNSName,
		CurAddr:      ps.CurAddr,
		Relay:        ps.Relay,
		Addrs:        ps.Addrs,
		Online:       ps.Online,
		Active:       ps.Active,
		RxBytes:      ps.RxBytes,
		TxBytes:      ps.TxBytes,
		InNetworkMap: ps.InNetworkMap,
		InMagicSock:  ps.InMagicSock,
		InEngine:     ps.InEngine,
	}
	for _, ip := range ps.TailscaleIPs {
		out.TailscaleIPs = append(out.TailscaleIPs, ip.String())
	}
	if !ps.LastHandshake.IsZero() {
		out.LastHandshake = ps.LastHandshake.UTC().Format(time.RFC3339Nano)
	}
	return out
}

func (h *cmdHandler) cmdStatus() any {
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return statusResp{baseResp: failResp(fmt.Errorf("local client: %w", err))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil {
		return statusResp{baseResp: failResp(fmt.Errorf("status: %w", err))}
	}
	out := statusResp{
		baseResp:     baseResp{OK: true},
		BackendState: st.BackendState,
		Health:       st.Health,
		Peers:        []statusPeer{},
	}
	if st.Self != nil {
		out.Self = peerStatusToJSON(st.Self)
	}
	keys := make([]string, 0, len(st.Peer))
	byKey := make(map[string]*ipnstate.PeerStatus, len(st.Peer))
	for k, v := range st.Peer {
		ks := k.String()
		keys = append(keys, ks)
		byKey[ks] = v
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.Peers = append(out.Peers, peerStatusToJSON(byKey[k]))
	}
	return out
}

type blockUDPResp struct {
	baseResp
	BlockUDP bool `json:"block_udp"`
}

func (h *cmdHandler) cmdBlockUDP(arg string) any {
	var on bool
	switch strings.ToLower(arg) {
	case "on", "true", "1":
		on = true
	case "off", "false", "0":
		on = false
	default:
		return blockUDPResp{baseResp: failResp(errors.New("usage: block-udp on|off"))}
	}
	val := "false"
	if on {
		val = "true"
	}
	envknob.Setenv("TS_DEBUG_ALWAYS_USE_DERP", val)
	envknob.Setenv("TS_DEBUG_NEVER_DIRECT_UDP", val)
	if h.p.s.Sys() != nil {
		if ms := h.p.s.Sys().MagicSock.Get(); ms != nil {
			ms.Rebind()
			if !on {
				ms.ReSTUN("block-udp-off")
			}
		}
	}
	return blockUDPResp{baseResp: baseResp{OK: true}, BlockUDP: on}
}

type expireResp struct {
	baseResp
	Expired bool `json:"expired"`
}

func (h *cmdHandler) cmdExpire(arg string) any {
	var on bool
	switch strings.ToLower(arg) {
	case "on", "true", "1":
		on = true
	case "off", "false", "0":
		on = false
	default:
		return expireResp{baseResp: failResp(errors.New("usage: expire on|off"))}
	}
	h.ln.control.SetExpireAllNodes(on)
	return expireResp{baseResp: baseResp{OK: true}, Expired: on}
}

type requireAuthResp struct {
	baseResp
	RequireAuth bool `json:"require_auth"`
}

func (h *cmdHandler) cmdRequireAuth(arg string) any {
	var on bool
	switch strings.ToLower(arg) {
	case "on", "true", "1":
		on = true
	case "off", "false", "0":
		on = false
	default:
		return requireAuthResp{baseResp: failResp(errors.New("usage: require-auth on|off"))}
	}
	h.ln.control.SetRequireAuth(on)
	return requireAuthResp{baseResp: baseResp{OK: true}, RequireAuth: on}
}

type completeAuthResp struct {
	baseResp
	Completed bool `json:"completed"`
}

func (h *cmdHandler) cmdCompleteAuth(url string) any {
	if ok := h.ln.control.CompleteAuth(url); ok {
		return completeAuthResp{baseResp: baseResp{OK: true}, Completed: true}
	}
	return completeAuthResp{baseResp: failResp(errors.New("unknown auth path")), Completed: false}
}

// runLine executes one stdin command line and returns the JSON-serializable
// answer and whether the server should quit.
func (h *cmdHandler) runLine(line string) (answer any, quit bool) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return baseResp{OK: false, Error: "empty command"}, false
	}
	if strings.HasPrefix(line, "dial-many ") {
		mp := strings.SplitN(line, " ", 5)
		if len(mp) < 4 {
			return dialManyResp{baseResp: failResp(errors.New("usage: dial-many <ip> <port> <count> <payload>"))}, false
		}
		payloadStr := ""
		if len(mp) == 5 {
			payloadStr = mp[4]
		}
		payload, err := parsePayload(payloadStr)
		if err != nil {
			return dialManyResp{baseResp: failResp(err)}, false
		}
		return h.cmdDialMany(mp[1], mp[2], mp[3], payload), false
	}
	parts := strings.SplitN(line, " ", 4)
	cmd := parts[0]
	switch cmd {
	case "dial":
		if len(parts) < 3 {
			return dialResp{baseResp: failResp(errors.New("usage: dial <ip> <port> <payload>"))}, false
		}
		payloadStr := ""
		if len(parts) == 4 {
			payloadStr = parts[3]
		}
		payload, err := parsePayload(payloadStr)
		if err != nil {
			return dialResp{baseResp: failResp(err)}, false
		}
		return h.cmdDial(parts[1], parts[2], payload), false
	case "udp":
		if len(parts) < 3 {
			return udpResp{baseResp: failResp(errors.New("usage: udp <ip> <port> <payload>"))}, false
		}
		payloadStr := ""
		if len(parts) == 4 {
			payloadStr = parts[3]
		}
		payload, err := parsePayload(payloadStr)
		if err != nil {
			return udpResp{baseResp: failResp(err)}, false
		}
		return h.cmdUDP(parts[1], parts[2], payload), false
	case "http":
		if len(parts) < 3 {
			return httpResp{baseResp: failResp(errors.New("usage: http <ip> <port>"))}, false
		}
		return h.cmdHTTP(parts[1], parts[2]), false
	case "ping":
		if len(parts) < 2 {
			return pingResp{baseResp: failResp(errors.New("usage: ping <ip>"))}, false
		}
		return h.cmdPing(parts[1]), false
	case "nodes":
		return h.cmdNodes(), false
	case "status":
		return h.cmdStatus(), false
	case "block-udp":
		if len(parts) < 2 {
			return blockUDPResp{baseResp: failResp(errors.New("usage: block-udp on|off"))}, false
		}
		return h.cmdBlockUDP(parts[1]), false
	case "expire":
		if len(parts) < 2 {
			return expireResp{baseResp: failResp(errors.New("usage: expire on|off"))}, false
		}
		return h.cmdExpire(parts[1]), false
	case "require-auth":
		if len(parts) < 2 {
			return requireAuthResp{baseResp: failResp(errors.New("usage: require-auth on|off"))}, false
		}
		return h.cmdRequireAuth(parts[1]), false
	case "complete-auth":
		if len(parts) < 2 {
			return completeAuthResp{baseResp: failResp(errors.New("usage: complete-auth <url>"))}, false
		}
		return h.cmdCompleteAuth(parts[1]), false
	case "quit":
		return baseResp{OK: true}, true
	default:
		return baseResp{OK: false, Error: fmt.Sprintf("unknown command %q", cmd)}, false
	}
}
