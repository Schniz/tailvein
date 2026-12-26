// Benchmark peer for tailscale.com/tsnet. See benchmark/README.md for the CLI and protocol.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

const (
	chunkSize = 64 * 1024
	upA, upB = 131, 17
	dnA, dnB = 73, 5
	msgA, msgB = 19, 7
	latencyWarmup = 20
)

type cfg struct {
	controlURL, authKey, caPath, dir, hostname string
	port                                       int
	target, op                                 string
	bytes, messages, msgSize                   uint64
}

func parseFlags(args []string) (cfg, error) {
	var c cfg
	c.bytes = 1 << 30
	c.messages = 500
	c.msgSize = 1024
	c.port = 18080
	c.op = "up"
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.controlURL, "control-url", "", "")
	fs.StringVar(&c.authKey, "auth-key", "", "")
	fs.StringVar(&c.caPath, "ca", "", "")
	fs.StringVar(&c.dir, "dir", "", "")
	fs.StringVar(&c.hostname, "hostname", "", "")
	fs.IntVar(&c.port, "port", c.port, "")
	fs.StringVar(&c.target, "target", "", "")
	fs.StringVar(&c.op, "op", c.op, "")
	fs.Uint64Var(&c.bytes, "bytes", c.bytes, "")
	fs.Uint64Var(&c.messages, "messages", c.messages, "")
	fs.Uint64Var(&c.msgSize, "msg-size", c.msgSize, "")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() != 0 || c.controlURL == "" || c.authKey == "" || c.dir == "" || c.hostname == "" || c.port <= 0 || c.port > 65535 {
		return c, errors.New("usage: bench serve|client --control-url=URL --auth-key=KEY --ca=PATH --dir=PATH --hostname=NAME --port=N [--target=IP --op=up|down|latency --bytes=N --messages=N --msg-size=N]")
	}
	return c, nil
}

func fillPattern(buf []byte, a, b int) {
	for i := range buf {
		buf[i] = byte((i*a + b) & 0xff)
	}
}

func printReady(role, ip string, startMS float64, port int) {
	if role == "server" {
		fmt.Printf("{\"event\":\"ready\",\"role\":\"server\",\"ip\":\"%s\",\"node_start_ms\":%.3f,\"port\":%d}\n", ip, startMS, port)
	} else {
		fmt.Printf("{\"event\":\"ready\",\"role\":\"client\",\"node_start_ms\":%.3f}\n", startMS)
	}
}

func printResult(op, role string, n uint64, secs, connectMS float64, exact bool) {
	fmt.Printf("{\"event\":\"result\",\"op\":\"%s\",\"role\":\"%s\",\"bytes\":%d,\"seconds\":%.6f,\"connect_ms\":%.3f,\"exact\":%t}\n", op, role, n, secs, connectMS, exact)
}

func printLatency(messages, msgSize uint64, connectMS, p50, p99 float64, exact bool) {
	fmt.Printf("{\"event\":\"result\",\"op\":\"latency\",\"role\":\"client\",\"messages\":%d,\"msg_size\":%d,\"connect_ms\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"exact\":%t}\n", messages, msgSize, connectMS, p50, p99, exact)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bench: "+format+"\n", args...)
	os.Exit(1)
}

func readFull(r io.Reader, buf []byte) error {
	_, err := io.ReadFull(r, buf)
	return err
}

func serve(c cfg) int {
	t0 := time.Now()
	s := &tsnet.Server{
		Dir: c.dir, Hostname: c.hostname, AuthKey: c.authKey, ControlURL: c.controlURL,
		Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := s.Up(ctx)
	if err != nil {
		fatalf("up: %v", err)
	}
	startMS := time.Since(t0).Seconds() * 1000
	defer s.Close()
	ip := ""
	for _, a := range st.TailscaleIPs {
		if a.Is4() {
			ip = a.String()
			break
		}
	}
	ln, err := s.Listen("tcp", fmt.Sprintf(":%d", c.port))
	if err != nil {
		fatalf("listen: %v", err)
	}
	defer ln.Close()
	printReady("server", ip, startMS, c.port)
	conn, err := ln.Accept()
	if err != nil {
		fatalf("accept: %v", err)
	}
	defer conn.Close()
	var hdr [9]byte
	if err := readFull(conn, hdr[:]); err != nil {
		fatalf("read header: %v", err)
	}
	n := binary.BigEndian.Uint64(hdr[1:])
	buf := make([]byte, chunkSize)
	switch hdr[0] {
	case 'U':
		pat := make([]byte, chunkSize)
		fillPattern(pat, upA, upB)
		exact := true
		var t0 time.Time
		rem := n
		for rem > 0 {
			want := uint64(chunkSize)
			if rem < want {
				want = rem
			}
			if t0.IsZero() {
				t0 = time.Now()
			}
			if err := readFull(conn, buf[:want]); err != nil {
				fatalf("read payload: %v", err)
			}
			if !bytes.Equal(buf[:want], pat[:want]) {
				exact = false
			}
			rem -= want
		}
		secs := 0.0
		if !t0.IsZero() {
			secs = time.Since(t0).Seconds()
		}
		ack := byte('K')
		if !exact {
			ack = 'E'
		}
		_, _ = conn.Write([]byte{ack})
		var done [1]byte
		if err := readFull(conn, done[:]); err != nil {
			fatalf("up close ack: %v", err)
		}
		printResult("up", "receiver", n, secs, 0, exact)
		if !exact {
			return 1
		}
	case 'D':
		pat := make([]byte, chunkSize)
		fillPattern(pat, dnA, dnB)
		t0 := time.Now()
		rem := n
		for rem > 0 {
			want := uint64(chunkSize)
			if rem < want {
				want = rem
			}
			if _, err := conn.Write(pat[:want]); err != nil {
				fatalf("write payload: %v", err)
			}
			rem -= want
		}
		secs := time.Since(t0).Seconds()
		var ack [1]byte
		exact := false
		if err := readFull(conn, ack[:]); err == nil {
			exact = ack[0] == 'K'
		}
		printResult("down", "sender", n, secs, 0, exact)
		if !exact {
			return 1
		}
	case 'L':
		frame := make([]byte, 4+c.msgSize)
		total := latencyWarmup + c.messages
		for i := uint64(0); i < total; i++ {
			if err := readFull(conn, frame[:4]); err != nil {
				fatalf("latency header: %v", err)
			}
			m := binary.BigEndian.Uint32(frame[:4])
			if uint64(m) != c.msgSize {
				fatalf("latency bad size %d", m)
			}
			if err := readFull(conn, frame[4:]); err != nil {
				fatalf("latency payload: %v", err)
			}
			if _, err := conn.Write(frame); err != nil {
				fatalf("latency echo: %v", err)
			}
		}
		var done [1]byte
		if err := readFull(conn, done[:]); err != nil {
			fatalf("latency close ack: %v", err)
		}
	default:
		fatalf("bad opcode %q", hdr[0])
	}
	return 0
}

func client(c cfg) int {
	t0 := time.Now()
	s := &tsnet.Server{
		Dir: c.dir, Hostname: c.hostname, AuthKey: c.authKey, ControlURL: c.controlURL,
		Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		fatalf("up: %v", err)
	}
	startMS := time.Since(t0).Seconds() * 1000
	defer s.Close()
	printReady("client", "", startMS, c.port)
	addr := net.JoinHostPort(c.target, strconv.Itoa(c.port))
	td := time.Now()
	conn, err := s.Dial(ctx, "tcp", addr)
	if err != nil {
		fatalf("dial: %v", err)
	}
	connectMS := time.Since(td).Seconds() * 1000
	defer conn.Close()
	var hdr [9]byte
	var buf []byte
	switch c.op {
	case "up":
		hdr[0] = 'U'
		binary.BigEndian.PutUint64(hdr[1:], c.bytes)
		if _, err := conn.Write(hdr[:]); err != nil {
			fatalf("write header: %v", err)
		}
		pat := make([]byte, chunkSize)
		fillPattern(pat, upA, upB)
		ts := time.Now()
		rem := c.bytes
		for rem > 0 {
			want := uint64(chunkSize)
			if rem < want {
				want = rem
			}
			if _, err := conn.Write(pat[:want]); err != nil {
				fatalf("write payload: %v", err)
			}
			rem -= want
		}
		var ack [1]byte
		if err := readFull(conn, ack[:]); err != nil {
			fatalf("read ack: %v", err)
		}
		exact := ack[0] == 'K'
		if _, err := conn.Write([]byte{'A'}); err != nil {
			fatalf("up done ack: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
		printResult("up", "sender", c.bytes, time.Since(ts).Seconds(), connectMS, exact)
		if !exact {
			return 1
		}
	case "down":
		hdr[0] = 'D'
		binary.BigEndian.PutUint64(hdr[1:], c.bytes)
		if _, err := conn.Write(hdr[:]); err != nil {
			fatalf("write header: %v", err)
		}
		pat := make([]byte, chunkSize)
		fillPattern(pat, dnA, dnB)
		buf = make([]byte, chunkSize)
		exact := true
		var ts time.Time
		rem := c.bytes
		for rem > 0 {
			want := uint64(chunkSize)
			if rem < want {
				want = rem
			}
			if ts.IsZero() {
				ts = time.Now()
			}
			if err := readFull(conn, buf[:want]); err != nil {
				fatalf("read payload: %v", err)
			}
			if !bytes.Equal(buf[:want], pat[:want]) {
				exact = false
			}
			rem -= want
		}
		secs := 0.0
		if !ts.IsZero() {
			secs = time.Since(ts).Seconds()
		}
		ack := byte('K')
		if !exact {
			ack = 'E'
		}
		if _, err := conn.Write([]byte{ack}); err != nil {
			fatalf("write ack: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
		printResult("down", "receiver", c.bytes, secs, connectMS, exact)
		if !exact {
			return 1
		}
	case "latency":
		hdr[0] = 'L'
		if _, err := conn.Write(hdr[:]); err != nil {
			fatalf("write header: %v", err)
		}
		frame := make([]byte, 4+c.msgSize)
		binary.BigEndian.PutUint32(frame[:4], uint32(c.msgSize))
		fillPattern(frame[4:], msgA, msgB)
		echo := make([]byte, len(frame))
		for i := uint64(0); i < latencyWarmup; i++ {
			if _, err := conn.Write(frame); err != nil {
				fatalf("warmup write: %v", err)
			}
			if err := readFull(conn, echo); err != nil {
				fatalf("warmup read: %v", err)
			}
			if !bytes.Equal(echo, frame) {
				fatalf("warmup mismatch")
			}
		}
		samples := make([]int64, 0, c.messages)
		exact := true
		for i := uint64(0); i < c.messages; i++ {
			start := time.Now()
			if _, err := conn.Write(frame); err != nil {
				fatalf("latency write: %v", err)
			}
			if err := readFull(conn, echo); err != nil {
				fatalf("latency read: %v", err)
			}
			samples = append(samples, time.Since(start).Nanoseconds())
			if !bytes.Equal(echo, frame) {
				exact = false
			}
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		pct := func(p int) float64 {
			if len(samples) == 0 {
				return 0
			}
			idx := (p*len(samples)+99)/100 - 1
			if idx < 0 {
				idx = 0
			}
			return float64(samples[idx]) / 1e6
		}
		if _, err := conn.Write([]byte{'A'}); err != nil {
			fatalf("latency done ack: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
		printLatency(c.messages, c.msgSize, connectMS, pct(50), pct(99), exact)
		if !exact {
			return 1
		}
	default:
		fatalf("bad op %q", c.op)
	}
	return 0
}

func main() {
	envknob.SetNoLogsNoSupport()
	if len(os.Args) < 2 || (os.Args[1] != "serve" && os.Args[1] != "client") {
		fmt.Fprintln(os.Stderr, "usage: bench serve|client --control-url=URL --auth-key=KEY --ca=PATH --dir=PATH --hostname=NAME --port=N [--target=IP --op=up|down|latency --bytes=N --messages=N --msg-size=N]")
		os.Exit(2)
	}
	c, err := parseFlags(os.Args[2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "bench: %v\n", err)
		os.Exit(2)
	}
	// The local testnet DERP map marks nodes InsecureForTests. Go needs no extra
	// trust roots there. Read the path anyway so both programs do the same startup work.
	if c.caPath != "" {
		if _, err := os.ReadFile(c.caPath); err != nil {
			fatalf("read CA: %v", err)
		}
	}
	if os.Args[1] == "serve" {
		os.Exit(serve(c))
	}
	os.Exit(client(c))
}
