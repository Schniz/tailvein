// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Ported from tailscale.com/tsnet/tsnet_test.go (startServer and
// waitForHomeDERPConnected), adapted to run without testing.TB.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const sinkMaxBytes = 512 << 20

type peer struct {
	s          *tsnet.Server
	stateDir   string
	httpSrv    *http.Server
	ip4, ip6   string
	nodeKey    string
	nodeKeyPub key.NodePublic
	machineKey string
	hostname   string
}

type peerConfig struct {
	ControlURL     string
	RequireAuthKey string
	Verbose        bool
	Hostname       string
}

func startPeer(ctx context.Context, cfg peerConfig) (*peer, error) {
	dir, err := os.MkdirTemp("", "tsnet-go-peer-*")
	if err != nil {
		return nil, fmt.Errorf("peer state dir: %w", err)
	}
	logf := logger.Discard
	if cfg.Verbose {
		logf = log.Printf
	}
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "go-peer"
	}
	s := &tsnet.Server{
		Dir:        dir,
		ControlURL: cfg.ControlURL,
		Hostname:   hostname,
		AuthKey:    cfg.RequireAuthKey,
		Ephemeral:  true,
		Store:      new(mem.Store),
		Logf:       logf,
		UserLogf:   logf,
	}
	p := &peer{s: s, stateDir: dir, hostname: hostname}

	upCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	status, err := s.Up(upCtx)
	if err != nil {
		p.close()
		return nil, fmt.Errorf("go-peer Up: %w", err)
	}
	for _, ip := range status.TailscaleIPs {
		if ip.Is4() && p.ip4 == "" {
			p.ip4 = ip.String()
		}
		if ip.Is6() && p.ip6 == "" {
			p.ip6 = ip.String()
		}
	}
	if status.Self != nil {
		p.nodeKeyPub = status.Self.PublicKey
		p.nodeKey = status.Self.PublicKey.String()
		if status.Self.HostName != "" {
			p.hostname = status.Self.HostName
		}
	}

	if err := waitHomeDERPConnected(ctx, s, 15*time.Second); err != nil {
		// Not fatal: peer can still work, but report it.
		logf("go-peer: %v", err)
	}

	if err := p.startListeners(); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func waitHomeDERPConnected(ctx context.Context, s *tsnet.Server, timeout time.Duration) error {
	ms := s.Sys().MagicSock.Get()
	h := s.Sys().HealthTracker.Get()
	if ms == nil || h == nil {
		return nil
	}
	deadline := time.Now().Add(timeout)
	for {
		if r := ms.GetLastNetcheckReport(ctx); r != nil && r.PreferredDERP != 0 &&
			!h.GetDERPRegionReceivedTime(r.PreferredDERP).IsZero() {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for home DERP connection")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (p *peer) startListeners() error {
	// TCP echo on :7.
	echoLn, err := p.s.Listen("tcp", ":7")
	if err != nil {
		return fmt.Errorf("listen tcp :7: %w", err)
	}
	go serveTCPAccept(echoLn, func(c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	})

	// HTTP on :80.
	httpLn, err := p.s.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("listen tcp :80: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "hello from go-peer")
	})
	p.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := p.httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("go-peer http serve: %v", err)
			}
		}
	}()

	// TCP sink/source on :9.
	sinkLn, err := p.s.Listen("tcp", ":9")
	if err != nil {
		return fmt.Errorf("listen tcp :9: %w", err)
	}
	go serveTCPAccept(sinkLn, handleSinkSource)

	// TCP sink on :10: read until EOF, reply with the SHA-256 of the received stream.
	recvLn, err := p.s.Listen("tcp", ":10")
	if err != nil {
		return fmt.Errorf("listen tcp :10: %w", err)
	}
	go serveTCPAccept(recvLn, handleSink)

	// UDP echo on :7. tsnet.ListenPacket needs a concrete local IP.
	if p.ip4 != "" {
		udpPC, err := p.s.ListenPacket("udp", net.JoinHostPort(p.ip4, "7"))
		if err != nil {
			return fmt.Errorf("listen udp %s:7: %w", p.ip4, err)
		}
		go serveUDPEcho(udpPC)
	}
	if p.ip6 != "" {
		udpPC6, err := p.s.ListenPacket("udp", net.JoinHostPort(p.ip6, "7"))
		if err != nil {
			return fmt.Errorf("listen udp [%s]:7: %w", p.ip6, err)
		}
		go serveUDPEcho(udpPC6)
	}
	return nil
}

func serveUDPEcho(pc net.PacketConn) {
	defer pc.Close()
	buf := make([]byte, 64<<10)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if _, err := pc.WriteTo(buf[:n], addr); err != nil {
			return
		}
	}
}

func serveTCPAccept(ln net.Listener, fn func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go fn(c)
	}
}

// handleSinkSource implements the :9 protocol:
//
//	client -> server: 4-byte big-endian uint32 N
//	server -> client: N bytes of pattern byte((i*131+17) & 0xff)
//	server -> client: 32-byte SHA-256 of the N streamed bytes
//	server closes the connection.
func handleSinkSource(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > sinkMaxBytes {
		return
	}
	c.SetWriteDeadline(time.Now().Add(120 * time.Second))
	h := sha256.New()
	chunk := make([]byte, 32<<10)
	var written uint32
	for written < n {
		size := min(uint32(len(chunk)), n-written)
		b := chunk[:size]
		for j := range b {
			i := written + uint32(j)
			b[j] = byte((i*131 + 17) & 0xff)
		}
		if _, err := c.Write(b); err != nil {
			return
		}
		h.Write(b)
		written += size
	}
	if _, err := c.Write(h.Sum(nil)); err != nil {
		return
	}
}

// handleSink implements the :10 protocol: the client writes bytes and half-closes;
// the server replies with the 32-byte SHA-256 of the received bytes and closes.
func handleSink(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(120 * time.Second))
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var total uint64
	for {
		n, err := c.Read(buf)
		if n > 0 {
			total += uint64(n)
			if total > sinkMaxBytes {
				return
			}
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, _ = c.Write(h.Sum(nil))
}

func (p *peer) close() {
	if p.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		p.httpSrv.Shutdown(ctx)
		cancel()
	}
	if p.s != nil {
		p.s.Close()
	}
	if p.stateDir != "" {
		os.RemoveAll(p.stateDir)
	}
}
