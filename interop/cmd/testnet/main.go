// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Command testnet runs a self-contained local tailnet for interop tests:
// STUN, a DERP server, a testcontrol control server, and one real Go
// tsnet.Server peer named "go-peer".
//
// Nothing here talks to tailscale.com or the internet. Log uploads are
// disabled with TS_NO_LOGS_NO_SUPPORT.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"tailscale.com/envknob"
)

type readyInfo struct {
	Event                    string `json:"event"`
	ControlURL               string `json:"control_url"`
	DERPRegionID             int    `json:"derp_region_id"`
	DERPNodeName             string `json:"derp_node_name"`
	DERPURL                  string `json:"derp_url"`
	DERPScheme               string `json:"derp_scheme"`
	DERPPort                 int    `json:"derp_port"`
	STUNPort                 int    `json:"stun_port"`
	STUNTestIP               string `json:"stun_test_ip"`
	DERPNodeInsecureForTests bool   `json:"derp_node_insecure_for_tests"`
	CAPEMPath                string `json:"ca_pem_path,omitempty"`
	GoPeerHostname           string `json:"go_peer_hostname"`
	GoPeerIPv4               string `json:"go_peer_ipv4"`
	GoPeerIPv6               string `json:"go_peer_ipv6"`
	GoPeerNodeKey            string `json:"go_peer_node_key"`
	GoPeerMachineKey         string `json:"go_peer_machine_key,omitempty"`
	DERPServerKey            string `json:"derp_server_key"`
	NoLogsNoSupport          bool   `json:"no_logs_no_support"`
	AcmeDirectoryURL         string `json:"acme_directory_url,omitempty"`
	AcmeRootPEMPath          string `json:"acme_root_pem_path,omitempty"`
}

func main() {
	requireAuthKey := flag.String("require-auth-key", "", "if set, control requires this auth key for every node")
	requireAuth := flag.Bool("require-auth", false, "if set, control requires interactive login for every node")
	verbose := flag.Bool("verbose", false, "log verbose diagnostics to stderr")
	derpHTTP := flag.Bool("derp-http", false, "serve DERP over plain HTTP instead of TLS")
	flag.Parse()

	// Make sure nothing uploads logs to log.tailscale.com.
	envknob.SetNoLogsNoSupport()
	if *derpHTTP {
		envknob.Setenv("TS_DEBUG_USE_DERP_HTTP", "true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	ln, err := startLocalNet(localNetConfig{
		RequireAuthKey: *requireAuthKey,
		RequireAuth:    *requireAuth,
		Verbose:        *verbose,
		DERPHTTP:       *derpHTTP,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "testnet: %v\n", err)
		os.Exit(1)
	}

	p, err := startPeer(ctx, peerConfig{
		ControlURL:     ln.controlURL,
		RequireAuthKey: *requireAuthKey,
		Verbose:        *verbose,
	})
	if err != nil {
		ln.close()
		fmt.Fprintf(os.Stderr, "testnet: %v\n", err)
		os.Exit(1)
	}

	ready := readyInfo{
		Event:                    "ready",
		ControlURL:               ln.controlURL,
		DERPRegionID:             1,
		DERPNodeName:             "t1",
		DERPURL:                  ln.derpURL,
		DERPScheme:               ln.derpScheme,
		DERPPort:                 ln.derpPort,
		STUNPort:                 ln.stunPort,
		STUNTestIP:               "127.0.0.1",
		DERPNodeInsecureForTests: true,
		CAPEMPath:                ln.caPEMPath,
		GoPeerHostname:           p.hostname,
		GoPeerIPv4:               p.ip4,
		GoPeerIPv6:               p.ip6,
		GoPeerNodeKey:            p.nodeKey,
		GoPeerMachineKey:         p.machineKey,
		DERPServerKey:            ln.derpKey.String(),
		NoLogsNoSupport:          envknob.NoLogsNoSupport(),
		AcmeDirectoryURL:         ln.acmeDirURL,
		AcmeRootPEMPath:          ln.acmeRootPath,
	}
	if n := ln.control.Node(p.nodeKeyPub); n != nil {
		ready.GoPeerMachineKey = n.Machine.String()
	}
	b, err := json.Marshal(ready)
	if err != nil {
		p.close()
		ln.close()
		fmt.Fprintf(os.Stderr, "testnet: marshal ready: %v\n", err)
		os.Exit(1)
	}
	os.Stdout.Write(append(b, '\n'))

	h := &cmdHandler{ln: ln, p: p}
	lines := make(chan string)
	eof := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
		close(eof)
	}()

	writeAnswer := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			b = []byte(`{"ok":false,"error":"marshal answer"}`)
		}
		os.Stdout.Write(append(b, '\n'))
	}

	shutdown := func() {
		p.close()
		ln.close()
	}

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-eof:
			break loop
		case line := <-lines:
			answer, quit := h.runLine(line)
			writeAnswer(answer)
			if quit {
				break loop
			}
		}
	}
	shutdown()
}
