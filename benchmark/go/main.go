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
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

const (
	chunkSize = 64 * 1024
	upA, upB  = 131, 17
	dnA, dnB  = 73, 5
	readWait  = 120 * time.Second
)

type cfg struct {
	controlURL, authKey, ca, dir, hostname, target, op string
	port                                               int
	n                                                  uint64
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

// recvPayload reads and verifies n pattern bytes in 64 KiB chunks. Returns seconds, exact.
func recvPayload(c net.Conn, pat []byte, n uint64) (float64, bool, error) {
	buf := make([]byte, chunkSize)
	exact := true
	var t0 time.Time
	for rem := n; rem > 0; {
		want := uint64(chunkSize)
		if rem < want {
			want = rem
		}
		if t0.IsZero() {
			t0 = time.Now()
		}
		if err := readFull(c, buf[:want]); err != nil {
			return 0, false, err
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
	return secs, exact, nil
}

func printReady(ip string, port int) {
	fmt.Printf("{\"event\":\"ready\",\"ip\":\"%s\",\"port\":%d}\n", ip, port)
}

func printResult(op, role string, n uint64, secs float64, exact bool) {
	fmt.Printf("{\"event\":\"result\",\"op\":\"%s\",\"role\":\"%s\",\"bytes\":%d,\"seconds\":%.6f,\"exact\":%t}\n", op, role, n, secs, exact)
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

func serve(c cfg) {
	s, ip := startNode(c)
	defer s.Close()
	ln, err := s.Listen("tcp", fmt.Sprintf(":%d", c.port))
	if err != nil {
		die("listen: %v", err)
	}
	defer ln.Close()
	printReady(ip, c.port)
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
		secs, exact, err := recvPayload(conn, pattern(upA, upB), n)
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
		printResult("up", "receiver", n, secs, exact)
		if !exact {
			os.Exit(1)
		}
	case 'D':
		secs, err := sendPayload(conn, pattern(dnA, dnB), n)
		if err != nil {
			die("write payload: %v", err)
		}
		var ack [1]byte
		if err := readFull(conn, ack[:]); err != nil {
			die("wait ack: %v", err)
		}
		exact := ack[0] == 'K'
		printResult("down", "sender", n, secs, exact)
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
		if _, err := sendPayload(conn, pattern(upA, upB), c.n); err != nil {
			die("write payload: %v", err)
		}
		var ack [1]byte
		if err := readFull(conn, ack[:]); err != nil {
			die("read ack: %v", err)
		}
		exact := ack[0] == 'K'
		if err := writeAll(conn, []byte{'A'}); err != nil {
			die("write done: %v", err)
		}
		printResult("up", "sender", c.n, 0, exact)
		if !exact {
			os.Exit(1)
		}
	} else {
		secs, exact, err := recvPayload(conn, pattern(dnA, dnB), c.n)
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
		printResult("down", "receiver", c.n, secs, exact)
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
