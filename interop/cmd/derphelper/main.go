// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Command derphelper runs a local DERP relay and, unless --no-stun is set, a
// local STUN server, plus an HTTP server that serves the matching DERP map.
// It prints one JSON line when ready. Nothing listens off 127.0.0.1 and no
// request leaves the machine.
//
// With --no-stun the DERP map has no STUN port, so tailcat cannot learn a
// public UDP endpoint through STUN. To make a direct path impossible as well,
// start the tailcat processes with TS_DEBUG_ALWAYS_USE_DERP=1 and
// TS_DEBUG_NEVER_DIRECT_UDP=1 in their environment. Those are the magicsock
// knobs tailscale's own integration tests use (see
// wgengine/magicsock/debugknobs.go).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func makeTestCert(dir string) (string, tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", tls.Certificate{}, err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tailcat-local-ca"},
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
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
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
	return caPath, tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, nil
}

func main() {
	noSTUN := flag.Bool("no-stun", false, "do not start a STUN server; the DERP map node has no STUN port")
	regionID := flag.Int("region-id", 1, "DERP region ID for this helper")
	regionCode := flag.String("region-code", "test", "DERP region code for this helper")
	regionName := flag.String("region-name", "local test", "DERP region name for this helper")
	stunDelayMS := flag.Int("stun-delay-ms", 0, "delay each STUN response by this many milliseconds")
	flag.Parse()
	if *regionID <= 0 {
		panic("region-id must be positive")
	}
	nodeName := fmt.Sprintf("t%d", *regionID)
	stunDelay := time.Duration(*stunDelayMS) * time.Millisecond

	dir, err := os.MkdirTemp("", "tailcat-local-derp-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	caPath, cert, err := makeTestCert(dir)
	if err != nil {
		panic(err)
	}

	var stunPC *net.UDPConn
	stunPort := 0
	if !*noSTUN {
		stunPC, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			panic(err)
		}
		stunPort = stunPC.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, src, err := stunPC.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
				txid, err := stun.ParseBindingRequest(buf[:n])
				if err != nil {
					continue
				}
				go func(txid stun.TxID, src netip.AddrPort) {
					if stunDelay > 0 {
						time.Sleep(stunDelay)
					}
					_, _ = stunPC.WriteToUDPAddrPort(stun.Response(txid, src), src)
				}(txid, src)
			}
		}()
	}

	d := derpserver.New(key.NewNode(), func(string, ...any) {})
	derpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	derpHS := &http.Server{
		Handler:           derpserver.Handler(d),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := derpHS.Serve(tls.NewListener(derpLn, tlsConf)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		}
	}()

	rid := tailcfg.DERPRegionID(*regionID)
	derpNode := &tailcfg.DERPNode{
		Name:             nodeName,
		RegionID:         rid,
		HostName:         "127.0.0.1",
		IPv4:             "127.0.0.1",
		IPv6:             "none",
		STUNPort:         stunPort,
		DERPPort:         derpLn.Addr().(*net.TCPAddr).Port,
		InsecureForTests: true,
	}
	if !*noSTUN {
		derpNode.STUNTestIP = "127.0.0.1"
	}
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		rid: {
			RegionID:   rid,
			RegionCode: *regionCode,
			RegionName: *regionName,
			Nodes:      []*tailcfg.DERPNode{derpNode},
		},
	}}
	body, err := json.Marshal(dm)
	if err != nil {
		panic(err)
	}
	mapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	mapSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = mapSrv.Serve(mapLn) }()

	info := map[string]any{
		"event":       "ready",
		"derpmap_url": fmt.Sprintf("http://%s/derpmap.json", mapLn.Addr()),
		"ca_pem_path": caPath,
		"derp_port":   derpLn.Addr().(*net.TCPAddr).Port,
		"stun_port":   stunPort,
		"no_stun":     *noSTUN,
		"region_id":   *regionID,
		"region_code": *regionCode,
		"region_name": *regionName,
		"derp_url":    fmt.Sprintf("https://%s/derp", derpLn.Addr()),
		"state_dir":   dir,
	}
	b, _ := json.Marshal(info)
	_, _ = os.Stdout.Write(append(b, '\n'))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = derpHS.Close()
	_ = mapSrv.Close()
	if stunPC != nil {
		_ = stunPC.Close()
	}
}
