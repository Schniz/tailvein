// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
)

const testAuthKey = "testnet-auth-key-not-a-real-secret"

type readyJSON struct {
	Event            string `json:"event"`
	ControlURL       string `json:"control_url"`
	DERPRegionID     int    `json:"derp_region_id"`
	DERPURL          string `json:"derp_url"`
	DERPScheme       string `json:"derp_scheme"`
	DERPPort         int    `json:"derp_port"`
	STUNPort         int    `json:"stun_port"`
	CAPEMPath        string `json:"ca_pem_path"`
	GoPeerHostname   string `json:"go_peer_hostname"`
	GoPeerIPv4       string `json:"go_peer_ipv4"`
	GoPeerIPv6       string `json:"go_peer_ipv6"`
	GoPeerNodeKey    string `json:"go_peer_node_key"`
	GoPeerMachineKey string `json:"go_peer_machine_key"`
	DERPServerKey    string `json:"derp_server_key"`
	NoLogsNoSupport  bool   `json:"no_logs_no_support"`
}

type testnetProc struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	stderr bytes.Buffer
	ready  readyJSON
	mu     sync.Mutex
	closed bool
}

func buildTestnet(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "testnet")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testnet")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build testnet: %v\n%s", err, out)
	}
	return bin
}

func startTestnet(t *testing.T, bin string, extraArgs ...string) *testnetProc {
	t.Helper()
	args := append([]string{"-require-auth-key=" + testAuthKey}, extraArgs...)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "TS_NO_LOGS_NO_SUPPORT=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &testnetProc{t: t, cmd: cmd, stdin: stdin, lines: make(chan string, 16)}
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start testnet: %v", err)
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			p.lines <- sc.Text()
		}
		close(p.lines)
	}()
	line, ok := p.readLine(45 * time.Second)
	if !ok {
		t.Fatalf("testnet exited before ready; stderr:\n%s", p.stderr.String())
	}
	if err := json.Unmarshal([]byte(line), &p.ready); err != nil {
		t.Fatalf("ready JSON: %v\nline: %s", err, line)
	}
	if p.ready.Event != "ready" {
		t.Fatalf("first line event=%q, want ready: %s", p.ready.Event, line)
	}
	if testing.Verbose() {
		t.Logf("ready => %s", line)
	}
	t.Cleanup(p.stop)
	return p
}

func (p *testnetProc) readLine(timeout time.Duration) (string, bool) {
	select {
	case line, ok := <-p.lines:
		return line, ok
	case <-time.After(timeout):
		return "", false
	}
}

func (p *testnetProc) stop() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	p.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		p.cmd.Process.Kill()
		<-done
		p.t.Errorf("testnet did not exit after stdin EOF; stderr:\n%s", p.stderr.String())
	}
}

func (p *testnetProc) sendRaw(cmd string) map[string]any {
	p.t.Helper()
	p.mu.Lock()
	_, err := io.WriteString(p.stdin, cmd+"\n")
	p.mu.Unlock()
	if err != nil {
		p.t.Fatalf("write command %q: %v; stderr:\n%s", cmd, err, p.stderr.String())
	}
	line, ok := p.readLine(30 * time.Second)
	if !ok {
		p.t.Fatalf("no answer to %q; stderr:\n%s", cmd, p.stderr.String())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(line), &out); err != nil {
		p.t.Fatalf("answer to %q is not JSON: %v\nline: %s", cmd, err, line)
	}
	if testing.Verbose() {
		p.t.Logf("command %q => %s", cmd, line)
	}
	if okv, _ := out["ok"].(bool); !okv {
		errStr, _ := out["error"].(string)
		if cmd != "status" && !strings.HasPrefix(cmd, "ping") && !strings.HasPrefix(cmd, "dial") && !strings.HasPrefix(cmd, "udp") && !strings.HasPrefix(cmd, "http") {
			p.t.Fatalf("command %q failed: %s", cmd, errStr)
		}
	}
	return out
}

type secondNode struct {
	s       *tsnet.Server
	ip4     string
	ip6     string
	tcpPort uint16
	udpPort uint16
	httpURL string
}

func startSecondNode(t *testing.T, controlURL string) *secondNode {
	t.Helper()
	dir := t.TempDir()
	s := &tsnet.Server{
		Dir:        dir,
		ControlURL: controlURL,
		Hostname:   "node2",
		AuthKey:    testAuthKey,
		Ephemeral:  true,
		Store:      new(mem.Store),
	}
	t.Cleanup(func() { s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := s.Up(ctx)
	if err != nil {
		t.Fatalf("node2 Up: %v", err)
	}
	n := &secondNode{s: s}
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() && n.ip4 == "" {
			n.ip4 = ip.String()
		}
		if ip.Is6() && n.ip6 == "" {
			n.ip6 = ip.String()
		}
	}

	// TCP echo server on :8081: read until EOF (client half-close), then reply.
	tcpLn, err := s.Listen("tcp", ":8081")
	if err != nil {
		t.Fatalf("node2 listen tcp :8081: %v", err)
	}
	n.tcpPort = 8081
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(15 * time.Second))
				b, _ := io.ReadAll(io.LimitReader(c, 1<<20))
				c.Write(append([]byte("echo:"), b...))
			}(c)
		}
	}()

	// HTTP server on :8080.
	httpLn, err := s.Listen("tcp", ":8080")
	if err != nil {
		t.Fatalf("node2 listen tcp :8080: %v", err)
	}
	go func() {
		for {
			c, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(15 * time.Second))
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				body := "hello from node2"
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	n.httpURL = "http://" + net.JoinHostPort(n.ip4, "8080") + "/"

	// UDP echo on :8082 (needs concrete IP).
	udpPC, err := s.ListenPacket("udp", net.JoinHostPort(n.ip4, "8082"))
	if err != nil {
		t.Fatalf("node2 listen udp :8082: %v", err)
	}
	n.udpPort = 8082
	go func() {
		defer udpPC.Close()
		buf := make([]byte, 64<<10)
		for {
			nn, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			udpPC.WriteTo(buf[:nn], addr)
		}
	}()
	return n
}

func (p *testnetProc) waitForStatusPeer(name string, timeout time.Duration) map[string]any {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	var last map[string]any
	for {
		st := p.sendRaw("status")
		if okv, _ := st["ok"].(bool); okv {
			last = st
			if peers, ok := st["peers"].([]any); ok {
				for _, pi := range peers {
					pm, _ := pi.(map[string]any)
					if pm["hostname"] == name {
						return pm
					}
				}
			}
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("peer %q did not appear in status; last=%v; stderr:\n%s", name, last, p.stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitNodeSeesPeer(t *testing.T, s *tsnet.Server, peerIP string, timeout time.Duration) {
	t.Helper()
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	deadline := time.Now().Add(timeout)
	for {
		st, err := lc.Status(ctx)
		if err == nil {
			for _, peer := range st.Peer {
				for _, ip := range peer.TailscaleIPs {
					if ip.String() == peerIP && (peer.Online || len(peer.Addrs) > 0 || peer.Relay != "") {
						return
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("node2 did not see peer %s in status", peerIP)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestTestnetHarness(t *testing.T) {
	bin := buildTestnet(t)
	p := startTestnet(t, bin)
	r := p.ready
	if !r.NoLogsNoSupport {
		t.Errorf("ready.no_logs_no_support=false, want true")
	}
	if r.ControlURL == "" || !strings.HasPrefix(r.ControlURL, "http://127.0.0.1:") {
		t.Errorf("bad control URL %q", r.ControlURL)
	}
	if r.DERPRegionID != 1 || r.DERPURL == "" {
		t.Errorf("bad DERP info: %+v", r)
	}
	if r.DERPScheme != "https" || r.CAPEMPath == "" {
		t.Errorf("bad TLS DERP info: %+v", r)
	}
	if _, err := os.Stat(r.CAPEMPath); err != nil {
		t.Errorf("CA PEM path %q: %v", r.CAPEMPath, err)
	}
	if r.GoPeerIPv4 == "" || r.GoPeerIPv6 == "" || r.GoPeerHostname != "go-peer" {
		t.Errorf("bad go-peer info: %+v", r)
	}

	node2 := startSecondNode(t, r.ControlURL)
	waitNodeSeesPeer(t, node2.s, r.GoPeerIPv4, 20*time.Second)

	// nodes: both go-peer and node2 must be known to control.
	deadline := time.Now().Add(20 * time.Second)
	for {
		nodesResp := p.sendRaw("nodes")
		nodes, _ := nodesResp["nodes"].([]any)
		var sawGo, sawNode2 bool
		for _, ni := range nodes {
			nm, _ := ni.(map[string]any)
			if nm["hostname"] == "go-peer" {
				sawGo = true
			}
			if nm["hostname"] == "node2" {
				sawNode2 = true
			}
		}
		if sawGo && sawNode2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nodes missing peers: %v", nodesResp)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// status: node2 peer must show up with a DERP relay.
	ps := p.waitForStatusPeer("node2", 20*time.Second)
	if relay, _ := ps["relay"].(string); relay != "test" {
		t.Errorf("status peer relay = %q, want %q (peer=%v)", relay, "test", ps)
	}

	// http command: go-peer fetches go-peer's own HTTP and node2's HTTP.
	selfHTTP := p.sendRaw(fmt.Sprintf("http %s 80", r.GoPeerIPv4))
	if okv, _ := selfHTTP["ok"].(bool); !okv || selfHTTP["body"] != "hello from go-peer" {
		t.Errorf("http to go-peer = %v, want hello from go-peer", selfHTTP)
	}
	otherHTTP := p.sendRaw(fmt.Sprintf("http %s 8080", node2.ip4))
	if okv, _ := otherHTTP["ok"].(bool); !okv || otherHTTP["body"] != "hello from node2" {
		t.Errorf("http to node2 = %v, want hello from node2", otherHTTP)
	}

	// dial command: go-peer dials node2's TCP echo, sends payload, half-closes.
	dial := p.sendRaw(fmt.Sprintf("dial %s %d hello-via-go-peer", node2.ip4, node2.tcpPort))
	if okv, _ := dial["ok"].(bool); !okv || dial["reply"] != "echo:hello-via-go-peer" {
		t.Errorf("dial = %v, want echo:hello-via-go-peer", dial)
	}

	// dial command to go-peer's own TCP echo on :7 (go-peer -> node2? use node2 -> go-peer below).
	dialSelf := p.sendRaw(fmt.Sprintf("dial %s 7 ping", r.GoPeerIPv4))
	if okv, _ := dialSelf["ok"].(bool); !okv || dialSelf["reply"] != "ping" {
		t.Errorf("dial go-peer echo = %v, want ping", dialSelf)
	}

	// udp command: go-peer sends UDP to node2's echo server.
	udp := p.sendRaw(fmt.Sprintf("udp %s %d hello-udp", node2.ip4, node2.udpPort))
	if okv, _ := udp["ok"].(bool); !okv || udp["reply"] != "hello-udp" {
		t.Errorf("udp = %v, want hello-udp", udp)
	}

	// UDP echo on go-peer :7, tested from node2.
	udpConn, err := node2.s.Dial(context.Background(), "udp", net.JoinHostPort(r.GoPeerIPv4, "7"))
	if err != nil {
		t.Fatalf("node2 dial go-peer udp: %v", err)
	}
	udpConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := udpConn.Write([]byte("echo-me-udp")); err != nil {
		t.Fatalf("node2 udp write: %v", err)
	}
	ubuf := make([]byte, 1024)
	n, err := udpConn.Read(ubuf)
	udpConn.Close()
	if err != nil || string(ubuf[:n]) != "echo-me-udp" {
		t.Errorf("go-peer udp echo = %q, err=%v; want echo-me-udp", ubuf[:n], err)
	}

	// TCP :9 sink/source from node2: stream N bytes, verify SHA-256.
	if err := checkSinkSource(node2.s, r.GoPeerIPv4, 9, 100000); err != nil {
		t.Errorf("sink/source :9: %v", err)
	}

	// ping: disco + TSMP to node2.
	// Give WireGuard a moment after the TCP dials above.
	time.Sleep(300 * time.Millisecond)
	ping := p.sendRaw(fmt.Sprintf("ping %s", node2.ip4))
	disco, _ := ping["disco"].(map[string]any)
	if okv, _ := disco["ok"].(bool); !okv {
		t.Errorf("disco ping failed: %v", ping)
	} else {
		if ep, _ := disco["endpoint"].(string); ep == "" {
			if rid, _ := disco["derp_region_id"].(float64); rid == 0 {
				t.Errorf("disco ping has neither endpoint nor DERP region: %v", disco)
			}
		}
	}
	tsmp, _ := ping["tsmp"].(map[string]any)
	if okv, _ := tsmp["ok"].(bool); !okv {
		t.Errorf("TSMP ping failed: %v", ping)
	}

	// status after traffic: peer fields must be populated.
	ps = p.waitForStatusPeer("node2", 10*time.Second)
	if _, has := ps["public_key"]; !has {
		t.Errorf("status peer missing public_key: %v", ps)
	}
}

func checkSinkSource(s *tsnet.Server, ip string, port uint16, n uint32) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], n)
	if _, err := c.Write(hdr[:]); err != nil {
		return fmt.Errorf("write N: %w", err)
	}
	h := sha256.New()
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read stream: %w", err)
	}
	h.Write(got)
	var wantDigest [32]byte
	if _, err := io.ReadFull(c, wantDigest[:]); err != nil {
		return fmt.Errorf("read digest: %w", err)
	}
	for i := range got {
		want := byte((uint32(i)*131 + 17) & 0xff)
		if got[i] != want {
			return fmt.Errorf("stream byte %d = %d, want %d", i, got[i], want)
		}
	}
	gotDigest := h.Sum(nil)
	if !bytes.Equal(gotDigest, wantDigest[:]) {
		return fmt.Errorf("digest mismatch: got %x want %x", gotDigest, wantDigest)
	}
	return nil
}

func TestTestnetBlockUDPDERPOnly(t *testing.T) {
	bin := buildTestnet(t)
	p := startTestnet(t, bin)
	r := p.ready

	// Force DERP-only before the second node appears.
	bu := p.sendRaw("block-udp on")
	if okv, _ := bu["ok"].(bool); !okv {
		t.Fatalf("block-udp on: %v", bu)
	}

	node2 := startSecondNode(t, r.ControlURL)
	waitNodeSeesPeer(t, node2.s, r.GoPeerIPv4, 20*time.Second)
	p.waitForStatusPeer("node2", 20*time.Second)

	// Wait until node2 is reachable and send a disco ping. With direct UDP
	// disabled, the ping must be relayed over DERP.
	time.Sleep(500 * time.Millisecond)
	var lastPing map[string]any
	deadline := time.Now().Add(15 * time.Second)
	for {
		lastPing = p.sendRaw(fmt.Sprintf("ping %s", node2.ip4))
		disco, _ := lastPing["disco"].(map[string]any)
		if okv, _ := disco["ok"].(bool); okv {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("disco ping never succeeded with block-udp on: %v; stderr:\n%s", lastPing, p.stderr.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	disco, _ := lastPing["disco"].(map[string]any)
	if ep, _ := disco["endpoint"].(string); ep != "" {
		t.Errorf("block-udp on: disco ping used direct endpoint %q, want DERP", ep)
	}
	if rid, _ := disco["derp_region_id"].(float64); rid != 1 {
		t.Errorf("block-udp on: disco ping derp_region_id=%v, want 1", disco["derp_region_id"])
	}
	ps := p.waitForStatusPeer("node2", 10*time.Second)
	if cur, _ := ps["cur_addr"].(string); cur != "" {
		t.Errorf("block-udp on: status cur_addr=%q, want empty (DERP only); peer=%v", cur, ps)
	}
	if relay, _ := ps["relay"].(string); relay != "test" {
		t.Errorf("block-udp on: status relay=%q, want test", relay)
	}

	// Turn direct UDP back on and verify the peer can still talk.
	if bu := p.sendRaw("block-udp off"); bu["ok"] != true {
		t.Fatalf("block-udp off: %v", bu)
	}
	dial := p.sendRaw(fmt.Sprintf("dial %s %d after-derp-only", node2.ip4, node2.tcpPort))
	if okv, _ := dial["ok"].(bool); !okv || dial["reply"] != "echo:after-derp-only" {
		t.Errorf("dial after block-udp off = %v", dial)
	}
}

func TestTestnetSIGTERM(t *testing.T) {
	bin := buildTestnet(t)
	p := startTestnet(t, bin)
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	done := make(chan struct{})
	go func() {
		// Consume any remaining output so the scanner goroutine can finish.
		for range p.lines {
		}
		close(done)
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- p.cmd.Wait() }()
	select {
	case err := <-waitCh:
		if err != nil {
			t.Errorf("testnet exit after SIGTERM: %v; stderr:\n%s", err, p.stderr.String())
		}
	case <-time.After(10 * time.Second):
		p.cmd.Process.Kill()
		t.Errorf("testnet did not exit after SIGTERM; stderr:\n%s", p.stderr.String())
	}
	<-done
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.stdin.Close()
}
