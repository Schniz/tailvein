// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Ported from tailscale.com/tstest/integration: RunDERPAndSTUN and
// tsnet/tsnet_test.go: startControl. Reimplemented without testing.TB so it
// can run in a standalone long-running process.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/acmetest"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailvein/interop/internal/testcontrol"
)

type localNet struct {
	control      *testcontrol.Server
	controlSrv   *httptest.Server
	controlURL   string
	derp         *derpserver.Server
	derpSrv      *http.Server
	derpLn       net.Listener
	derpURL      string
	derpScheme   string
	derpPort     int
	derpKey      key.NodePublic
	stunPC       *net.UDPConn
	stunPort     int
	caPEMPath    string
	stateDir     string
	logf         logger.Logf
	acmeSrv      *http.Server
	acmeLn       net.Listener
	acmeDirURL   string
	acmeRootPath string
	acmeMu       sync.Mutex
	acmeTXT      map[string][]string
}

type localNetConfig struct {
	RequireAuthKey string
	RequireAuth    bool
	Verbose        bool
	DERPHTTP       bool
}

func startLocalNet(cfg localNetConfig) (*localNet, error) {
	logf := logger.Discard
	if cfg.Verbose {
		logf = log.Printf
	}
	ln := &localNet{logf: logf}

	// STUN server on 127.0.0.1 (minimal reimplementation of stuntest).
	stunPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, fmt.Errorf("stun listen: %w", err)
	}
	ln.stunPC = stunPC
	ln.stunPort = stunPC.LocalAddr().(*net.UDPAddr).Port
	go ln.serveSTUN()

	// Test CA and server certificate for DERP TLS and the local ACME HTTPS server.
	dir, err := os.MkdirTemp("", "tsnet-testnet-*")
	if err != nil {
		ln.close()
		return nil, fmt.Errorf("state dir: %w", err)
	}
	ln.stateDir = dir
	caPath, cert, err := makeTestCert(dir)
	if err != nil {
		ln.close()
		return nil, fmt.Errorf("test cert: %w", err)
	}
	ln.caPEMPath = caPath

	// DERP server.
	d := derpserver.New(key.NewNode(), logf)
	ln.derp = d
	ln.derpKey = d.PublicKey()
	handler := derpserver.AddWebSocketSupport(d, derpserver.Handler(d))

	derpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ln.close()
		return nil, fmt.Errorf("derp listen: %w", err)
	}
	ln.derpLn = derpLn
	ln.derpPort = derpLn.Addr().(*net.TCPAddr).Port
	httpSrv := &http.Server{
		Handler:           handler,
		ErrorLog:          logger.StdLogger(logf),
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln.derpSrv = httpSrv

	if cfg.DERPHTTP {
		ln.derpScheme = "http"
		ln.derpURL = fmt.Sprintf("http://127.0.0.1:%d/derp", ln.derpPort)
		go func() {
			if err := httpSrv.Serve(derpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logf("derp http serve: %v", err)
			}
		}()
	} else {
		ln.derpScheme = "https"
		ln.derpURL = fmt.Sprintf("https://127.0.0.1:%d/derp", ln.derpPort)
		tlsConf := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		}
		tlsLn := tls.NewListener(derpLn, tlsConf)
		go func() {
			if err := httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logf("derp https serve: %v", err)
			}
		}()
	}

	// Control server (testcontrol) over plain HTTP on 127.0.0.1.
	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "t1",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						IPv6:             "none",
						STUNPort:         ln.stunPort,
						DERPPort:         ln.derpPort,
						InsecureForTests: true,
						STUNTestIP:       "127.0.0.1",
					},
				},
			},
		},
	}
	ln.acmeTXT = map[string][]string{}
	control := &testcontrol.Server{
		DERPMap: derpMap,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
		},
		MagicDNSDomain: "tail-scale.ts.net",
		Logf:           logf,
		RequireAuthKey: cfg.RequireAuthKey,
		RequireAuth:    cfg.RequireAuth,
		Verbose:        cfg.Verbose,
		OnSetDNS: func(req *tailcfg.SetDNSRequest) error {
			ln.acmeMu.Lock()
			ln.acmeTXT[req.Name] = append(ln.acmeTXT[req.Name], req.Value)
			ln.acmeMu.Unlock()
			return nil
		},
		DefaultNodeCapabilities: &tailcfg.NodeCapMap{
			nodecap.TailnetLock: nil,
		},
	}
	controlSrv := httptest.NewUnstartedServer(control)
	// Keep the control listener on loopback only.
	controlSrv.Listener.Close()
	cLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ln.close()
		return nil, fmt.Errorf("control listen: %w", err)
	}
	controlSrv.Listener = cLn
	controlSrv.Start()
	control.ExplicitBaseURL = controlSrv.URL
	ln.control = control
	ln.controlSrv = controlSrv
	ln.controlURL = controlSrv.URL

	// Local ACME v2 test CA served over HTTPS on 127.0.0.1. It validates dns-01 challenges
	// against the TXT records recorded from testcontrol's /machine/set-dns hook.
	acmeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ln.close()
		return nil, fmt.Errorf("acme listen: %w", err)
	}
	acmePort := acmeLn.Addr().(*net.TCPAddr).Port
	acmeBase := fmt.Sprintf("https://127.0.0.1:%d", acmePort)
	acmeSrvImpl := acmetest.New(acmeBase)
	acmeSrvImpl.LookupTXT = func(name string) []string {
		ln.acmeMu.Lock()
		defer ln.acmeMu.Unlock()
		return append([]string(nil), ln.acmeTXT[name]...)
	}
	acmeRootPath := filepath.Join(dir, "acme-root.pem")
	if err := os.WriteFile(acmeRootPath, acmeSrvImpl.RootPEM(), 0o644); err != nil {
		acmeLn.Close()
		ln.close()
		return nil, fmt.Errorf("acme root pem: %w", err)
	}
	ln.acmeRootPath = acmeRootPath
	ln.acmeDirURL = acmeSrvImpl.DirectoryURL()
	acmeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logf("acme: %s %s", r.Method, r.URL.Path)
		acmeSrvImpl.ServeHTTP(w, r)
	})
	acmeHTTP := &http.Server{
		Handler:           acmeHandler,
		ErrorLog:          logger.StdLogger(logf),
		ReadHeaderTimeout: 10 * time.Second,
	}
	acmeTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	ln.acmeLn = acmeLn
	ln.acmeSrv = acmeHTTP
	go func() {
		if err := acmeHTTP.Serve(tls.NewListener(acmeLn, acmeTLS)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logf("acme https serve: %v", err)
		}
	}()
	return ln, nil
}

func (ln *localNet) serveSTUN() {
	buf := make([]byte, 64<<10)
	for {
		n, src, err := ln.stunPC.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		pkt := buf[:n]
		if !stun.Is(pkt) {
			continue
		}
		txid, err := stun.ParseBindingRequest(pkt)
		if err != nil {
			continue
		}
		if _, err := ln.stunPC.WriteToUDPAddrPort(stun.Response(txid, src), src); err != nil && !errors.Is(err, net.ErrClosed) {
			ln.logf("stun write: %v", err)
		}
	}
}

// makeTestCert creates a local CA and a TLS server cert for 127.0.0.1.
// It writes the CA certificate PEM to dir/ca.pem and returns its path and the
// server certificate.
func makeTestCert(dir string) (caPath string, cert tls.Certificate, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tsnet-testnet-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	caPath = filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		return "", tls.Certificate{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"127.0.0.1", "localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	cert = tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return caPath, cert, nil
}

func (ln *localNet) close() {
	if ln.controlSrv != nil {
		ln.controlSrv.CloseClientConnections()
		ln.controlSrv.Close()
	}
	if ln.acmeSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ln.acmeSrv.Shutdown(ctx)
		cancel()
	}
	if ln.acmeLn != nil {
		ln.acmeLn.Close()
	}
	if ln.derpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ln.derpSrv.Shutdown(ctx)
		cancel()
	}
	if ln.derpLn != nil {
		ln.derpLn.Close()
	}
	if ln.derp != nil {
		ln.derp.Close()
	}
	if ln.stunPC != nil {
		ln.stunPC.Close()
	}
	if ln.stateDir != "" {
		os.RemoveAll(ln.stateDir)
	}
}
