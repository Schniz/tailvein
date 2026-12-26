// Throughput benchmark peer for tailscale.com/tsnet. See benchmark/README.md.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"syscall"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	chunkSize = 64 * 1024
	upA, upB  = 131, 17
	dnA, dnB  = 73, 5
	readWait  = 120 * time.Second
	latWarmup = 200
	latCount  = 5000
	latMsg    = 64
)

type cfg struct {
	controlURL, authKey, ca, dir, hostname, target, op string
	port                                               int
	n                                                  uint64
	load                                               bool
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bench-go: "+format+"\n", args...)
	os.Exit(1)
}

func parse() (string, cfg) {
	if len(os.Args) < 2 || (os.Args[1] != "serve" && os.Args[1] != "client") {
		die("usage: bench-go serve|client --control-url=URL --auth-key=KEY --ca=PATH --dir=PATH --hostname=NAME --port=N [--target=IP --op=up|down --bytes=N]")
	}
	var c cfg
	fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.controlURL, "control-url", "", "")
	fs.StringVar(&c.authKey, "auth-key", "", "")
	fs.StringVar(&c.ca, "ca", "", "")
	fs.StringVar(&c.dir, "dir", "", "")
	fs.StringVar(&c.hostname, "hostname", "", "")
	fs.StringVar(&c.target, "target", "", "")
	fs.StringVar(&c.op, "op", "up", "")
	fs.IntVar(&c.port, "port", 18080, "")
	fs.Uint64Var(&c.n, "bytes", 256_000_000, "")
	fs.BoolVar(&c.load, "load", false, "")
	if err := fs.Parse(os.Args[2:]); err != nil || fs.NArg() != 0 || c.controlURL == "" || c.authKey == "" || c.dir == "" || c.hostname == "" || c.port <= 0 || c.port > 65535 {
		die("bad flags")
	}
	return os.Args[1], c
}

func pattern(a, b int) []byte {
	buf := make([]byte, chunkSize)
	for i := range buf {
		buf[i] = byte((i*a + b) & 0xff)
	}
	return buf
}

func readFull(c net.Conn, b []byte) error {
	_ = c.SetReadDeadline(time.Now().Add(readWait))
	_, err := io.ReadFull(c, b)
	return err
}

func writeAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// sendPayload writes n pattern bytes in 64 KiB chunks. Returns elapsed seconds.
func sendPayload(c net.Conn, pat []byte, n uint64) (float64, error) {
	t0 := time.Now()
	for rem := n; rem > 0; {
		want := uint64(chunkSize)
		if rem < want {
			want = rem
		}
		if err := writeAll(c, pat[:want]); err != nil {
			return 0, err
		}
		rem -= want
	}
	return time.Since(t0).Seconds(), nil
}

// recvPayload reads and verifies n pattern bytes in 64 KiB chunks. Returns seconds, exact, CPU ns.
func recvPayload(c net.Conn, pat []byte, n uint64) (float64, bool, int64, error) {
	buf := make([]byte, chunkSize)
	exact := true
	var t0 time.Time
	var cpu0 int64
	for rem := n; rem > 0; {
		want := uint64(chunkSize)
		if rem < want {
			want = rem
		}
		if t0.IsZero() {
			t0 = time.Now()
			cpu0 = cpuNs()
		}
		if err := readFull(c, buf[:want]); err != nil {
			return 0, false, 0, err
		}
		if !bytes.Equal(buf[:want], pat[:want]) {
			exact = false
		}
		rem -= want
	}
	secs := 0.0
	cpu := int64(0)
	if !t0.IsZero() {
		secs = time.Since(t0).Seconds()
		cpu = cpuNs() - cpu0
	}
	return secs, exact, cpu, nil
}

func printReady(ip string, port int) {
	fmt.Printf("{\"event\":\"ready\",\"ip\":\"%s\",\"port\":%d}\n", ip, port)
}

func printResult(op, role, via string, n uint64, secs float64, exact bool, cpuNs int64) {
	fmt.Printf("{\"event\":\"result\",\"op\":\"%s\",\"role\":\"%s\",\"via\":\"%s\",\"bytes\":%d,\"seconds\":%.6f,\"exact\":%t,\"cpu_ns\":%d,\"crosscheck_rss_bytes\":null,\"crosscheck_peak_rss_bytes\":null}\n", op, role, via, n, secs, exact, cpuNs)
}

func remoteIP(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	return host
}

func viaFrom(ps *ipnstate.PeerStatus) string {
	if ps == nil {
		return ""
	}
	if ps.CurAddr != "" {
		return "direct:" + ps.CurAddr
	}
	if ps.Relay != "" {
		return "derp:" + ps.Relay
	}
	return ""
}

func peerVia(s *tsnet.Server, ip, hostname string) string {
	lc, err := s.LocalClient()
	if err != nil {
		return "unknown"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil {
		return "unknown"
	}
	for _, ps := range st.Peer {
		for _, a := range ps.TailscaleIPs {
			if a.String() == ip {
				if v := viaFrom(ps); v != "" {
					return v
				}
			}
		}
	}
	for _, ps := range st.Peer {
		if ps.HostName == hostname {
			if v := viaFrom(ps); v != "" {
				return v
			}
		}
	}
	if len(st.Peer) == 1 {
		for _, ps := range st.Peer {
			if v := viaFrom(ps); v != "" {
				return v
			}
		}
	}
	return "unknown"
}

func cpuNs() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		die("getrusage: %v", err)
	}
	return ru.Utime.Sec*1_000_000_000 + int64(ru.Utime.Usec)*1_000 + ru.Stime.Sec*1_000_000_000 + int64(ru.Stime.Usec)*1_000
}

func printReadyClient() {
	fmt.Printf("{\"event\":\"ready\",\"role\":\"client\"}\n")
}

func waitForStart() {
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err != nil {
		die("read start: %v", err)
	}
}

func startNode(c cfg) (*tsnet.Server, string) {
	if c.ca != "" {
		if _, err := os.ReadFile(c.ca); err != nil {
			die("read CA: %v", err)
		}
	}
	s := &tsnet.Server{Dir: c.dir, Hostname: c.hostname, AuthKey: c.authKey, ControlURL: c.controlURL,
		Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := s.Up(ctx)
	if err != nil {
		die("up: %v", err)
	}
	ip := ""
	for _, a := range st.TailscaleIPs {
		if a.Is4() {
			ip = a.String()
			break
		}
	}
	return s, ip
}

func printLatency(p50, p99, max float64, via string) {
	fmt.Printf("{\"event\":\"result\",\"op\":\"latency\",\"role\":\"client\",\"via\":\"%s\",\"p50_us\":%.3f,\"p99_us\":%.3f,\"max_us\":%.3f}\n", via, p50, p99, max)
}

func printLoad(n uint64, secs float64) {
	fmt.Printf("{\"event\":\"load\",\"bytes\":%d,\"seconds\":%.6f,\"mbps\":%.2f}\n", n, secs, (float64(n)/1e6)/secs)
}

func percentile(samples []int64, p int) float64 {
	idx := (p*len(samples)+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	return float64(samples[idx]) / 1000.0
}

func serveLoad(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, chunkSize)
	var first, last time.Time
	var total uint64
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			now := time.Now()
			if first.IsZero() {
				first = now
			}
			last = now
			total += uint64(n)
		}
		if err != nil {
			break
		}
	}
	if !first.IsZero() && last.After(first) {
		printLoad(total, last.Sub(first).Seconds())
	} else if total > 0 {
		printLoad(total, 0.000001)
	}
}

func serveLatency(c cfg, ln net.Listener) {
	conn, err := ln.Accept()
	if err != nil {
		die("accept latency: %v", err)
	}
	defer conn.Close()
	loadDone := make(chan struct{})
	if c.load {
		lconn, err := ln.Accept()
		if err != nil {
			die("accept load: %v", err)
		}
		go func() {
			serveLoad(lconn)
			close(loadDone)
		}()
	}
	buf := make([]byte, latMsg)
	for i := 0; i < latWarmup+latCount; i++ {
		if err := readFull(conn, buf); err != nil {
			die("latency read: %v", err)
		}
		if err := writeAll(conn, buf); err != nil {
			die("latency write: %v", err)
		}
	}
	var done [1]byte
	if err := readFull(conn, done[:]); err != nil {
		die("latency done: %v", err)
	}
	if c.load {
		<-loadDone
	}
}

func clientLatency(c cfg, server *tsnet.Server, conn net.Conn) {
	msg := make([]byte, latMsg)
	for i := range msg {
		msg[i] = byte((i*131 + 17) & 0xff)
	}
	buf := make([]byte, latMsg)
	loadDone := make(chan struct{})
	if c.load {
		addr := net.JoinHostPort(c.target, fmt.Sprintf("%d", c.port))
		lconn, err := server.Dial(context.Background(), "tcp", addr)
		if err != nil {
			die("dial load: %v", err)
		}
		go func() {
			pat := pattern(upA, upB)
			for {
				select {
				case <-loadDone:
					lconn.Close()
					return
				default:
				}
				if err := writeAll(lconn, pat); err != nil {
					lconn.Close()
					return
				}
			}
		}()
	}
	samples := make([]int64, 0, latCount)
	for i := 0; i < latWarmup+latCount; i++ {
		t0 := time.Now()
		if err := writeAll(conn, msg); err != nil {
			die("latency write: %v", err)
		}
		if err := readFull(conn, buf); err != nil {
			die("latency read: %v", err)
		}
		dt := time.Since(t0).Nanoseconds()
		if i >= latWarmup {
			samples = append(samples, dt)
		}
	}
	if c.load {
		close(loadDone)
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	if err := writeAll(conn, []byte{'A'}); err != nil {
		die("latency done: %v", err)
	}
	printLatency(percentile(samples, 50), percentile(samples, 99), float64(samples[len(samples)-1])/1000.0, peerVia(server, c.target, "bench-srv"))
}

func serve(c cfg) {
	s, ip := startNode(c)
	defer s.Close()
	ln, err := s.Listen("tcp", fmt.Sprintf(":%d", c.port))
	if err != nil {
		die("listen: %v", err)
	}
	defer ln.Close()
	printReady(ip, c.port)
	if c.op == "latency" {
		serveLatency(c, ln)
		return
	}
	conn, err := ln.Accept()
	if err != nil {
		die("accept: %v", err)
	}
	defer conn.Close()
	var hdr [9]byte
	if err := readFull(conn, hdr[:]); err != nil {
		die("read header: %v", err)
	}
	n := binary.BigEndian.Uint64(hdr[1:])
	switch hdr[0] {
	case 'U':
		secs, exact, cpu, err := recvPayload(conn, pattern(upA, upB), n)
		if err != nil {
			die("read payload: %v", err)
		}
		ack := byte('K')
		if !exact {
			ack = 'E'
		}
		if err := writeAll(conn, []byte{ack}); err != nil {
			die("write ack: %v", err)
		}
		var done [1]byte
		if err := readFull(conn, done[:]); err != nil {
			die("wait done: %v", err)
		}
		printResult("up", "receiver", peerVia(s, remoteIP(conn.RemoteAddr()), "bench-cli"), n, secs, exact, cpu)
		if !exact {
			os.Exit(1)
		}
	case 'D':
		cpu0 := cpuNs()
		secs, err := sendPayload(conn, pattern(dnA, dnB), n)
		if err != nil {
			die("write payload: %v", err)
		}
		var ack [1]byte
		if err := readFull(conn, ack[:]); err != nil {
			die("wait ack: %v", err)
		}
		exact := ack[0] == 'K'
		printResult("down", "sender", peerVia(s, remoteIP(conn.RemoteAddr()), "bench-cli"), n, secs, exact, cpuNs()-cpu0)
		if !exact {
			os.Exit(1)
		}
	default:
		die("bad opcode %q", hdr[0])
	}
}

func client(c cfg) {
	s, _ := startNode(c)
	defer s.Close()
	conn, err := s.Dial(context.Background(), "tcp", net.JoinHostPort(c.target, fmt.Sprintf("%d", c.port)))
	if err != nil {
		die("dial: %v", err)
	}
	defer conn.Close()
	printReadyClient()
	waitForStart()
	if c.op == "latency" {
		clientLatency(c, s, conn)
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	var hdr [9]byte
	switch c.op {
	case "up":
		hdr[0] = 'U'
	case "down":
		hdr[0] = 'D'
	default:
		die("bad op %q", c.op)
	}
	binary.BigEndian.PutUint64(hdr[1:], c.n)
	if err := writeAll(conn, hdr[:]); err != nil {
		die("write header: %v", err)
	}
	if c.op == "up" {
		cpu0 := cpuNs()
		if _, err := sendPayload(conn, pattern(upA, upB), c.n); err != nil {
			die("write payload: %v", err)
		}
		var ack [1]byte
		if err := readFull(conn, ack[:]); err != nil {
			die("read ack: %v", err)
		}
		exact := ack[0] == 'K'
		cpu := cpuNs() - cpu0
		if err := writeAll(conn, []byte{'A'}); err != nil {
			die("write done: %v", err)
		}
		printResult("up", "sender", peerVia(s, c.target, "bench-srv"), c.n, 0, exact, cpu)
		if !exact {
			os.Exit(1)
		}
	} else {
		secs, exact, cpu, err := recvPayload(conn, pattern(dnA, dnB), c.n)
		if err != nil {
			die("read payload: %v", err)
		}
		ack := byte('K')
		if !exact {
			ack = 'E'
		}
		if err := writeAll(conn, []byte{ack}); err != nil {
			die("write ack: %v", err)
		}
		printResult("down", "receiver", peerVia(s, c.target, "bench-srv"), c.n, secs, exact, cpu)
		if !exact {
			os.Exit(1)
		}
	}
	// Keep this node alive until the runner has seen the server finish. Exiting right after
	// the final control byte can drop it: tsnet teardown does not drain queued sends.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func main() {
	envknob.SetNoLogsNoSupport()
	role, c := parse()
	if role == "serve" {
		serve(c)
	} else {
		client(c)
	}
}
