// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
)

type cmdHandler struct {
	ln  *localNet
	p   *peer
	go2 *peer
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

type tlsDialResp struct {
	baseResp
	Reply      string `json:"reply"`
	ReplyHex   string `json:"reply_hex"`
	ReplyLen   int    `json:"reply_len"`
	Version    string `json:"version"`
	Serial     string `json:"serial"`
	NotAfter   int64  `json:"not_after"`
	ServerName string `json:"server_name"`
	ALPN       string `json:"alpn"`
}

func (h *cmdHandler) cmdTLSDial(ipStr, portStr, sni, rootPath string, payload []byte) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return tlsDialResp{baseResp: failResp(err)}
	}
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil {
		return tlsDialResp{baseResp: failResp(fmt.Errorf("read root: %w", err))}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return tlsDialResp{baseResp: failResp(errors.New("no certificates in root PEM"))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	if err != nil {
		return tlsDialResp{baseResp: failResp(fmt.Errorf("dial: %w", err))}
	}
	conn := tls.Client(raw, &tls.Config{
		RootCAs:    roots,
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	})
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		return tlsDialResp{baseResp: failResp(fmt.Errorf("handshake: %w", err))}
	}
	state := conn.ConnectionState()
	leaf := state.PeerCertificates[0]
	if _, err := conn.Write(payload); err != nil {
		return tlsDialResp{baseResp: failResp(fmt.Errorf("write: %w", err))}
	}
	if cw, ok := conn.NetConn().(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			return tlsDialResp{baseResp: failResp(fmt.Errorf("close write: %w", err))}
		}
	}
	reply, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil {
		return tlsDialResp{baseResp: failResp(fmt.Errorf("read: %w", err))}
	}
	alpn := ""
	if len(state.NegotiatedProtocol) > 0 {
		alpn = state.NegotiatedProtocol
	}
	return tlsDialResp{
		baseResp:   baseResp{OK: true},
		Reply:      string(reply),
		ReplyHex:   hex.EncodeToString(reply),
		ReplyLen:   len(reply),
		Version:    tls.VersionName(state.Version),
		Serial:     leaf.SerialNumber.Text(16),
		NotAfter:   leaf.NotAfter.Unix(),
		ServerName: state.ServerName,
		ALPN:       alpn,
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
	SSHHostKeys []string `json:"ssh_host_keys,omitempty"`
	StableID    string   `json:"stable_id"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Addresses   []string `json:"addresses"`
	AllowedIPs  []string `json:"allowed_ips,omitempty"`
	NodeKey     string   `json:"node_key"`
	MachineKey  string   `json:"machine_key,omitempty"`
	DiscoKey    string   `json:"disco_key,omitempty"`
	User        int64    `json:"user"`
	Cap         int      `json:"cap,omitempty"`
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
			Cap:         int(n.Cap),
			Online:      n.Online != nil && *n.Online,
			MachineAuth: n.MachineAuthorized,
		}
		for _, pfx := range n.Addresses {
			ni.Addresses = append(ni.Addresses, pfx.String())
		}
		for _, pfx := range n.AllowedIPs {
			ni.AllowedIPs = append(ni.AllowedIPs, pfx.String())
		}
		if n.Hostinfo.Valid() {
			ni.SSHHostKeys = append(ni.SSHHostKeys, n.Hostinfo.SSH_HostKeys().AsSlice()...)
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
	PeerRelay     string   `json:"peer_relay,omitempty"`
	Addrs         []string `json:"addrs"`
	Online        bool     `json:"online"`
	Active        bool     `json:"active"`
	Protocol      string   `json:"protocol,omitempty"`
	LastProtocol  string   `json:"last_protocol,omitempty"`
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
		PeerRelay:    ps.PeerRelay,
		Addrs:        ps.Addrs,
		Online:       ps.Online,
		Active:       ps.Active,
		Protocol:     ps.Protocol,
		LastProtocol: ps.LastProtocol,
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

type goBaselineResp struct {
	baseResp
	Direction string  `json:"direction"`
	Bytes     int64   `json:"bytes"`
	Total     int64   `json:"total"`
	MS        int64   `json:"ms"`
	MBS       float64 `json:"mb_s"`
	SHAOK     bool    `json:"sha_ok"`
	PeerIP    string  `json:"peer_ip"`
	Derp      bool    `json:"derp"`
}

// cmdGoBaseline runs the same :9/:10 100 MB pattern transfer as the Blood live
// driver, but between the two Go tsnet peers (go-peer and go-peer-2), to give a
// Go-Go baseline over the local DERP server.
func (h *cmdHandler) cmdGoBaseline(args []string) any {
	if len(args) < 2 {
		return goBaselineResp{baseResp: failResp(errors.New("usage: gobaseline <up|down> <bytes> [derp|direct]"))}
	}
	dir := args[0]
	nbytes, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || nbytes <= 0 || nbytes > sinkMaxBytes {
		return goBaselineResp{baseResp: failResp(fmt.Errorf("bad bytes %q", args[1]))}
	}
	useDerp := true
	if len(args) > 2 && args[2] == "direct" {
		useDerp = false
	}
	if h.go2 == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		p2, err := startPeer(ctx, peerConfig{
			ControlURL:     h.ln.controlURL,
			RequireAuthKey: h.ln.control.RequireAuthKey,
			Hostname:       "go-peer-2",
		})
		if err != nil {
			return goBaselineResp{baseResp: failResp(fmt.Errorf("start go-peer-2: %w", err))}
		}
		h.go2 = p2
	}
	if useDerp {
		h.cmdBlockUDP("on")
		time.Sleep(800 * time.Millisecond)
	} else {
		h.cmdBlockUDP("off")
		time.Sleep(300 * time.Millisecond)
	}
	target := h.go2.ip4
	// Wait until go-peer has the peer in its netmap.
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return goBaselineResp{baseResp: failResp(err)}
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, err := lc.Status(ctx)
		cancel()
		found := false
		if err == nil {
			for _, ps := range st.Peer {
				for _, ip := range ps.TailscaleIPs {
					if ip.String() == target {
						found = true
					}
				}
			}
		}
		if found || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	port := "9"
	if dir == "up" {
		port = "10"
	}
	conn, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(target, port))
	if err != nil {
		return goBaselineResp{baseResp: failResp(fmt.Errorf("dial %s:%s: %w", target, port, err)), Direction: dir, Bytes: nbytes, PeerIP: target, Derp: useDerp}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(170 * time.Second))
	start := time.Now()
	var total int64
	var shaOK bool
	if dir == "down" {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(nbytes))
		if _, err := conn.Write(hdr[:]); err != nil {
			return goBaselineResp{baseResp: failResp(fmt.Errorf("write hdr: %w", err)), Direction: dir, Bytes: nbytes, PeerIP: target, Derp: useDerp}
		}
		h := sha256.New()
		buf := make([]byte, 64<<10)
		for total < nbytes {
			want := int64(len(buf))
			if nbytes-total < want {
				want = nbytes - total
			}
			n, err := io.ReadFull(conn, buf[:want])
			if n > 0 {
				h.Write(buf[:n])
				total += int64(n)
			}
			if err != nil {
				return goBaselineResp{baseResp: failResp(fmt.Errorf("read: %w", err)), Direction: dir, Bytes: nbytes, Total: total, PeerIP: target, Derp: useDerp}
			}
		}
		got := make([]byte, 32)
		if _, err := io.ReadFull(conn, got); err != nil {
			return goBaselineResp{baseResp: failResp(fmt.Errorf("read digest: %w", err)), Direction: dir, Bytes: nbytes, Total: total, PeerIP: target, Derp: useDerp}
		}
		shaOK = bytes.Equal(got, h.Sum(nil))
	} else {
		h := sha256.New()
		buf := make([]byte, 64<<10)
		for total < nbytes {
			size := int64(len(buf))
			if nbytes-total < size {
				size = nbytes - total
			}
			b := buf[:size]
			for j := range b {
				i := total + int64(j)
				b[j] = byte((i*131 + 17) & 0xff)
			}
			if _, err := conn.Write(b); err != nil {
				return goBaselineResp{baseResp: failResp(fmt.Errorf("write: %w", err)), Direction: dir, Bytes: nbytes, Total: total, PeerIP: target, Derp: useDerp}
			}
			h.Write(b)
			total += size
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				return goBaselineResp{baseResp: failResp(fmt.Errorf("close write: %w", err)), Direction: dir, Bytes: nbytes, Total: total, PeerIP: target, Derp: useDerp}
			}
		}
		got := make([]byte, 32)
		if _, err := io.ReadFull(conn, got); err != nil {
			return goBaselineResp{baseResp: failResp(fmt.Errorf("read digest: %w", err)), Direction: dir, Bytes: nbytes, Total: total, PeerIP: target, Derp: useDerp}
		}
		shaOK = bytes.Equal(got, h.Sum(nil))
	}
	elapsed := time.Since(start)
	ms := elapsed.Milliseconds()
	return goBaselineResp{
		baseResp:  baseResp{OK: shaOK && total == nbytes},
		Direction: dir,
		Bytes:     nbytes,
		Total:     total,
		MS:        ms,
		MBS:       float64(nbytes) / elapsed.Seconds() / 1e6,
		SHAOK:     shaOK,
		PeerIP:    target,
		Derp:      useDerp,
	}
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

type goStatsResp struct {
	baseResp
	Stats string `json:"stats"`
}

func (h *cmdHandler) cmdGoStats() any {
	sys := h.p.s.Sys()
	if sys == nil {
		return goStatsResp{baseResp: failResp(errors.New("no sys"))}
	}
	ns, ok := sys.Netstack.GetOK()
	if !ok {
		return goStatsResp{baseResp: failResp(errors.New("no netstack"))}
	}
	ev, ok := ns.(interface{ ExpVar() expvar.Var })
	if !ok {
		return goStatsResp{baseResp: failResp(errors.New("netstack has no ExpVar"))}
	}
	return goStatsResp{baseResp: baseResp{OK: true}, Stats: ev.ExpVar().String()}
}

type derpDropsResp struct {
	baseResp
	Metrics string `json:"metrics"`
}

func (h *cmdHandler) cmdDerpDrops() any {
	var sb strings.Builder
	for _, name := range []string{"derp_packets_dropped", "derp_bytes_dropped"} {
		v := expvar.Get(name)
		if v == nil {
			continue
		}
		if w, ok := v.(interface {
			WritePrometheus(io.Writer, string)
		}); ok {
			w.WritePrometheus(&sb, name)
		}
	}
	return derpDropsResp{baseResp: baseResp{OK: true}, Metrics: sb.String()}
}

type derpBytesResp struct {
	baseResp
	BytesReceived int64 `json:"bytes_received"`
	BytesSent     int64 `json:"bytes_sent"`
}

func (h *cmdHandler) cmdDerpBytes() any {
	getter, ok := h.ln.derp.ExpVar(false).(interface{ Get(string) expvar.Var })
	if !ok {
		return derpBytesResp{baseResp: failResp(errors.New("derp expvar unavailable"))}
	}
	recv, _ := getter.Get("bytes_received").(*expvar.Int)
	sent, _ := getter.Get("bytes_sent").(*expvar.Int)
	if recv == nil || sent == nil {
		return derpBytesResp{baseResp: failResp(errors.New("derp byte counters unavailable"))}
	}
	return derpBytesResp{baseResp: baseResp{OK: true}, BytesReceived: recv.Value(), BytesSent: sent.Value()}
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

type tkaInitResp struct {
	baseResp
	Enabled       bool   `json:"enabled"`
	NodeKeySigned bool   `json:"node_key_signed"`
	Head          string `json:"head,omitempty"`
}

func (h *cmdHandler) cmdTKAInit() any {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return tkaInitResp{baseResp: failResp(fmt.Errorf("local client: %w", err))}
	}
	st, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return tkaInitResp{baseResp: failResp(fmt.Errorf("tka status: %w", err))}
	}
	key := tka.Key{
		Kind:   tka.Key25519,
		Public: st.PublicKey.Verifier(),
		Votes:  2,
	}
	secret := bytes.Repeat([]byte{0xa5}, 32)
	disablement := tka.DisablementKDF(secret)
	if _, err := lc.TailnetLockInit(ctx, []tka.Key{key}, [][]byte{disablement}, nil); err != nil {
		return tkaInitResp{baseResp: failResp(fmt.Errorf("tka init: %w", err))}
	}
	if n := h.ln.control.Node(h.p.nodeKeyPub); n != nil {
		h.ln.control.UpdateNode(n)
	}
	var st2 *ipnstate.TailnetLockStatus
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		st2, err = lc.TailnetLockStatus(ctx)
		if err == nil && st2.Enabled && st2.NodeKeySigned {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st2 == nil {
		return tkaInitResp{baseResp: failResp(fmt.Errorf("tka status after init unavailable"))}
	}
	return tkaInitResp{
		baseResp:      baseResp{OK: true},
		Enabled:       st2.Enabled,
		NodeKeySigned: st2.NodeKeySigned,
	}
}

type tkaStatusResp struct {
	baseResp
	Enabled       bool `json:"enabled"`
	NodeKeySigned bool `json:"node_key_signed"`
}

func (h *cmdHandler) cmdTKAModify() any {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("local client: %v", err)}
	}
	newKey := key.NewTLPrivate()
	add := []tka.Key{{
		Kind:   tka.Key25519,
		Public: newKey.Public().Verifier(),
		Votes:  1,
	}}
	if err := lc.TailnetLockModify(ctx, add, nil); err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("tka modify: %v", err)}
	}
	return baseResp{OK: true}
}

func (h *cmdHandler) cmdTKAStatus() any {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return tkaStatusResp{baseResp: failResp(fmt.Errorf("local client: %w", err))}
	}
	st, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return tkaStatusResp{baseResp: failResp(fmt.Errorf("tka status: %w", err))}
	}
	return tkaStatusResp{
		baseResp:      baseResp{OK: true},
		Enabled:       st.Enabled,
		NodeKeySigned: st.NodeKeySigned,
	}
}

func (h *cmdHandler) cmdTKAInvalidateGoPeer() any {
	n := h.ln.control.Node(h.p.nodeKeyPub)
	if n == nil {
		return baseResp{OK: false, Error: "go-peer node not found"}
	}
	n.KeySignature = nil
	h.ln.control.UpdateNode(n)
	return baseResp{OK: true}
}

func (h *cmdHandler) cmdTKARestoreGoPeer() any {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lc, err := h.p.s.LocalClient()
	if err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("local client: %v", err)}
	}
	if err := lc.TailnetLockSign(ctx, h.p.nodeKeyPub, nil); err != nil {
		return baseResp{OK: false, Error: fmt.Sprintf("tka sign: %v", err)}
	}
	return baseResp{OK: true}
}

func (h *cmdHandler) cmdTKAAddUnsignedPeer() any {
	h.ln.control.AddFakeNode()
	if n := h.ln.control.Node(h.p.nodeKeyPub); n != nil {
		h.ln.control.UpdateNode(n)
	}
	return baseResp{OK: true}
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

type sshResp struct {
	baseResp
	Output       string `json:"output"`
	OutputHex    string `json:"output_hex"`
	OutputLen    int    `json:"output_len"`
	OutputSHA256 string `json:"output_sha256"`
	ExitStatus   int    `json:"exit_status"`
	Stage        string `json:"stage,omitempty"`
}

// cmdSSH dials the Blood node from the Go peer and runs one command with the Go
// x/crypto/ssh client (none auth, no client keys).
func (h *cmdHandler) cmdSSH(ipStr, portStr, user, command string) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return sshResp{baseResp: failResp(err), Stage: "addr"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	raw, err := h.p.s.Dial(ctx, "tcp", addr)
	if err != nil {
		return sshResp{baseResp: failResp(fmt.Errorf("dial: %w", err)), Stage: "dial"}
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	cc, chans, reqs, err := gossh.NewClientConn(raw, addr, &gossh.ClientConfig{
		User:            user,
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	})
	if err != nil {
		return sshResp{baseResp: failResp(fmt.Errorf("handshake: %w", err)), Stage: "handshake"}
	}
	client := gossh.NewClient(cc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return sshResp{baseResp: failResp(fmt.Errorf("session: %w", err)), Stage: "session"}
	}
	defer sess.Close()
	out, runErr := sess.CombinedOutput(command)
	exit := 0
	if runErr != nil {
		var exitErr *gossh.ExitError
		if errors.As(runErr, &exitErr) {
			exit = exitErr.ExitStatus()
			runErr = nil
		}
	}
	sum := sha256.Sum256(out)
	resp := sshResp{
		baseResp:     baseResp{OK: runErr == nil},
		Output:       string(out),
		OutputHex:    hex.EncodeToString(out),
		OutputLen:    len(out),
		OutputSHA256: hex.EncodeToString(sum[:]),
		ExitStatus:   exit,
	}
	if runErr != nil {
		resp.Error = runErr.Error()
		resp.Stage = "run"
	}
	return resp
}

type sshPolicyResp struct {
	baseResp
	Mode string `json:"mode"`
}

// cmdSSHPolicy publishes a tailnet SSH policy to all nodes through testcontrol.
func (h *cmdHandler) cmdSSHPolicy(mode string) any {
	var pol *tailcfg.SSHPolicy
	now := time.Now()
	switch mode {
	case "allow-any":
		pol = &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
			Principals: []*tailcfg.SSHPrincipal{{Any: true}},
			SSHUsers:   map[string]string{"*": "="},
			Action:     &tailcfg.SSHAction{Accept: true},
		}}}
	case "deny":
		pol = &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
			Principals: []*tailcfg.SSHPrincipal{{Any: true}},
			SSHUsers:   map[string]string{"*": "="},
			Action:     &tailcfg.SSHAction{Reject: true},
		}}}
	case "check":
		pol = &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
			Principals: []*tailcfg.SSHPrincipal{{Any: true}},
			SSHUsers:   map[string]string{"*": "="},
			Action:     &tailcfg.SSHAction{HoldAndDelegate: "https://unused/ssh-action/allow"},
		}}}
	case "expired":
		past := now.Add(-time.Hour)
		pol = &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
			RuleExpires: &past,
			Principals:  []*tailcfg.SSHPrincipal{{Any: true}},
			SSHUsers:    map[string]string{"*": "="},
			Action:      &tailcfg.SSHAction{Accept: true},
		}}}
	case "empty":
		pol = &tailcfg.SSHPolicy{}
	default:
		return sshPolicyResp{baseResp: failResp(errors.New("usage: ssh-policy allow-any|deny|check|expired|empty")), Mode: mode}
	}
	h.ln.control.SetSSHPolicy(pol)
	return sshPolicyResp{baseResp: baseResp{OK: true}, Mode: mode}
}

type sshStallResp struct {
	baseResp
	Seconds int `json:"seconds"`
}

// cmdSSHStall opens a TCP connection to the Blood node and sends no SSH bytes,
// holding it open for the requested number of seconds. It simulates a stalled
// peer to check that another client can complete an SSH handshake promptly.
func (h *cmdHandler) cmdSSHStall(ipStr, portStr, secStr string) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return sshStallResp{baseResp: failResp(err)}
	}
	secs, err := strconv.Atoi(secStr)
	if err != nil || secs < 1 || secs > 120 {
		return sshStallResp{baseResp: failResp(fmt.Errorf("bad seconds %q", secStr))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	if err != nil {
		return sshStallResp{baseResp: failResp(fmt.Errorf("dial: %w", err))}
	}
	go func() {
		time.Sleep(time.Duration(secs) * time.Second)
		c.Close()
	}()
	return sshStallResp{baseResp: baseResp{OK: true}, Seconds: secs}
}

type sshKeyParseResp struct {
	baseResp
	Key   string `json:"key"`
	Type  string `json:"type"`
	Lines int    `json:"lines"`
}

// cmdSSHKeyParse parses a Go/OpenSSH private key file with x/crypto/ssh and
// returns its authorized-keys public line.
func (h *cmdHandler) cmdSSHKeyParse(path string) any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return sshKeyParseResp{baseResp: failResp(fmt.Errorf("read: %w", err))}
	}
	signer, err := gossh.ParsePrivateKey(raw)
	if err != nil {
		return sshKeyParseResp{baseResp: failResp(fmt.Errorf("parse: %w", err))}
	}
	line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))
	lines := strings.Count(string(raw), "\n")
	return sshKeyParseResp{
		baseResp: baseResp{OK: true},
		Key:      line,
		Type:     signer.PublicKey().Type(),
		Lines:    lines,
	}
}

type sshGraceResp struct {
	baseResp
	Total    int   `json:"total"`
	Closed   int   `json:"closed"`
	MaxMs    int64 `json:"max_ms"`
	Timeouts int   `json:"timeouts"`
}

// cmdSSHGraceMany opens count silent SSH TCP connections, drains until EOF, and
// reports how many the server closed within waitMs. It proves login grace starts
// at accept and queued handshakes do not outlive it.
func (h *cmdHandler) cmdSSHGraceMany(ipStr, portStr, countStr, waitStr string) any {
	ip, port, err := parseAddrPort(ipStr, portStr)
	if err != nil {
		return sshGraceResp{baseResp: failResp(err)}
	}
	count, err := strconv.Atoi(countStr)
	if err != nil || count < 1 || count > 64 {
		return sshGraceResp{baseResp: failResp(fmt.Errorf("bad count %q", countStr))}
	}
	waitMs, err := strconv.Atoi(waitStr)
	if err != nil || waitMs < 100 || waitMs > 60000 {
		return sshGraceResp{baseResp: failResp(fmt.Errorf("bad wait %q", waitStr))}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	closedCount := 0
	timeouts := 0
	var maxElapsed int64
	start := time.Now()
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := h.p.s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			if err != nil {
				mu.Lock()
				timeouts++
				mu.Unlock()
				return
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Duration(waitMs) * time.Millisecond))
			buf := make([]byte, 64)
			closed := false
			for {
				n, err := c.Read(buf)
				if err == nil && n > 0 {
					continue
				}
				if err == io.EOF {
					closed = true
				}
				break
			}
			elapsed := time.Since(start).Milliseconds()
			mu.Lock()
			if closed {
				closedCount++
			} else {
				timeouts++
			}
			if elapsed > maxElapsed {
				maxElapsed = elapsed
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return sshGraceResp{
		baseResp: baseResp{OK: true},
		Total:    count,
		Closed:   closedCount,
		MaxMs:    maxElapsed,
		Timeouts: timeouts,
	}
}

// runLine executes one stdin command line and returns the JSON-serializable
// answer and whether the server should quit.
func (h *cmdHandler) runLine(line string) (answer any, quit bool) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return baseResp{OK: false, Error: "empty command"}, false
	}
	if strings.HasPrefix(line, "ssh-grace-many ") {
		mp := strings.SplitN(line, " ", 5)
		if len(mp) < 5 {
			return sshGraceResp{baseResp: failResp(errors.New("usage: ssh-grace-many <ip> <port> <count> <wait_ms>"))}, false
		}
		return h.cmdSSHGraceMany(mp[1], mp[2], mp[3], mp[4]), false
	}
	if strings.HasPrefix(line, "ssh-stall ") {
		mp := strings.SplitN(line, " ", 4)
		if len(mp) < 4 {
			return sshStallResp{baseResp: failResp(errors.New("usage: ssh-stall <ip> <port> <seconds>"))}, false
		}
		return h.cmdSSHStall(mp[1], mp[2], mp[3]), false
	}
	if strings.HasPrefix(line, "ssh-key-parse ") {
		mp := strings.SplitN(line, " ", 2)
		if len(mp) < 2 || mp[1] == "" {
			return sshKeyParseResp{baseResp: failResp(errors.New("usage: ssh-key-parse <path>"))}, false
		}
		return h.cmdSSHKeyParse(mp[1]), false
	}
	if strings.HasPrefix(line, "ssh ") {
		mp := strings.SplitN(line, " ", 5)
		if len(mp) < 5 {
			return sshResp{baseResp: failResp(errors.New("usage: ssh <ip> <port> <user> <command>"))}, false
		}
		return h.cmdSSH(mp[1], mp[2], mp[3], mp[4]), false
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
	if strings.HasPrefix(line, "tls-dial ") {
		mp := strings.SplitN(line, " ", 6)
		if len(mp) < 5 {
			return tlsDialResp{baseResp: failResp(errors.New("usage: tls-dial <ip> <port> <sni> <root_pem_path> <payload>"))}, false
		}
		payloadStr := ""
		if len(mp) == 6 {
			payloadStr = mp[5]
		}
		payload, err := parsePayload(payloadStr)
		if err != nil {
			return tlsDialResp{baseResp: failResp(err)}, false
		}
		return h.cmdTLSDial(mp[1], mp[2], mp[3], mp[4], payload), false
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
	case "tka-init":
		return h.cmdTKAInit(), false
	case "tka-add-unsigned-peer":
		return h.cmdTKAAddUnsignedPeer(), false
	case "tka-status":
		return h.cmdTKAStatus(), false
	case "tka-modify":
		return h.cmdTKAModify(), false
	case "tka-invalidate-go-peer":
		return h.cmdTKAInvalidateGoPeer(), false
	case "tka-restore-go-peer":
		return h.cmdTKARestoreGoPeer(), false
	case "ssh-policy":
		if len(parts) < 2 {
			return sshPolicyResp{baseResp: failResp(errors.New("usage: ssh-policy allow-any|deny|check|expired|empty"))}, false
		}
		return h.cmdSSHPolicy(parts[1]), false
	case "gobaseline":
		return h.cmdGoBaseline(parts[1:]), false
	case "derp-drops":
		return h.cmdDerpDrops(), false
	case "derp-bytes":
		return h.cmdDerpBytes(), false
	case "go-stats":
		return h.cmdGoStats(), false
	case "relay-enable":
		return h.cmdRelayEnable(), false
	case "relay-disable":
		return h.cmdRelayDisable(), false
	case "relay-sessions":
		return h.cmdRelaySessions(), false
	case "never-direct-udp":
		if len(parts) < 2 {
			return blockUDPResp{baseResp: failResp(errors.New("usage: never-direct-udp on|off"))}, false
		}
		return h.cmdNeverDirectUDP(parts[1]), false
	case "quit":
		return baseResp{OK: true}, true
	default:
		return baseResp{OK: false, Error: fmt.Sprintf("unknown command %q", cmd)}, false
	}
}
