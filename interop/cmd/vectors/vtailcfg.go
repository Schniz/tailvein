// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"go4.org/mem"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/util/zstdframe"
	"tailscale.com/wgengine/filter"
)

type zstdVector struct {
	JSONHex       string `json:"json_hex"`
	CompressedHex string `json:"compressed_hex"`
	FramedHex     string `json:"framed_hex"`
	FrameLen      uint32 `json:"frame_len"`
}

type filterCase struct {
	Name    string `json:"name"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Port    uint16 `json:"dst_port"`
	Proto   string `json:"proto"`
	Verdict string `json:"verdict"`
}

type packetFilterVectors struct {
	Rules    []tailcfg.FilterRule `json:"rules"`
	LocalIPs []string             `json:"local_ips"`
	LogIPs   []string             `json:"log_ips"`
	Cases    []filterCase         `json:"cases"`
}

type tailcfgFile struct {
	RegisterRequest  json.RawMessage       `json:"register_request"`
	RegisterResponse json.RawMessage       `json:"register_response"`
	MapRequest       json.RawMessage       `json:"map_request"`
	MapResponse      json.RawMessage       `json:"map_response"`
	MapResponseDelta json.RawMessage       `json:"map_response_delta"`
	Zstd             map[string]zstdVector `json:"zstd"`
	PacketFilter     packetFilterVectors   `json:"packet_filter"`
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func makeNodeVectors(id int64, hostname, ip4, ip6 string, nk key.NodePublic, mk key.MachinePublic, dk key.DiscoPublic) *tailcfg.Node {
	v4 := netip.MustParsePrefix(ip4 + "/32")
	v6 := netip.MustParsePrefix(ip6 + "/128")
	hi := &tailcfg.Hostinfo{
		IPNVersion:      "1.107.0-pre.0.20261225165619-b3c6c8175794",
		OS:              "linux",
		OSVersion:       "6.8.0-vectors",
		Hostname:        hostname,
		GoArch:          "arm64",
		GoVersion:       "go1.27.5",
		Machine:         "arm64",
		NoLogsNoSupport: true,
		Userspace:       opt.True,
	}
	online := true
	return &tailcfg.Node{
		ID:                tailcfg.NodeID(id),
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("TESTCTRL%08x", id)),
		Name:              hostname + ".tail-scale.ts.net.",
		User:              1,
		Key:               nk,
		KeyExpiry:         time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		Machine:           mk,
		DiscoKey:          dk,
		Addresses:         []netip.Prefix{v4, v6},
		AllowedIPs:        []netip.Prefix{v4, v6},
		Endpoints:         []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641"), netip.MustParseAddrPort("[2001:db8::1]:41641")},
		HomeDERP:          1,
		Hostinfo:          hi.View(),
		Created:           time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		Cap:               tailcfg.CurrentCapabilityVersion,
		Online:            &online,
		MachineAuthorized: true,
		CapMap: tailcfg.NodeCapMap{
			nodecap.HTTPS:       {},
			nodecap.Funnel:      {},
			nodecap.FileSharing: {},
		},
	}
}

func genTailcfg() (any, error) {
	selfNodeKeyRaw := clamp25519(derive32("tailcfg/self-node-key"))
	selfNodePriv := key.NodePrivateFromRaw32(mem.B(selfNodeKeyRaw[:]))
	selfNodePub := selfNodePriv.Public()
	peerNodeKeyRaw := clamp25519(derive32("tailcfg/peer-node-key"))
	peerNodePriv := key.NodePrivateFromRaw32(mem.B(peerNodeKeyRaw[:]))
	peerNodePub := peerNodePriv.Public()
	thirdNodeKeyRaw := clamp25519(derive32("tailcfg/third-node-key"))
	thirdNodePriv := key.NodePrivateFromRaw32(mem.B(thirdNodeKeyRaw[:]))
	thirdNodePub := thirdNodePriv.Public()

	selfMachRaw := clamp25519(derive32("tailcfg/self-machine-key"))
	var selfMachPriv key.MachinePrivate
	if err := selfMachPriv.UnmarshalText([]byte("privkey:" + hex32(selfMachRaw))); err != nil {
		return nil, err
	}
	selfMachPub := selfMachPriv.Public()
	peerMachRaw := clamp25519(derive32("tailcfg/peer-machine-key"))
	var peerMachPriv key.MachinePrivate
	if err := peerMachPriv.UnmarshalText([]byte("privkey:" + hex32(peerMachRaw))); err != nil {
		return nil, err
	}
	peerMachPub := peerMachPriv.Public()
	thirdMachRaw := clamp25519(derive32("tailcfg/third-machine-key"))
	var thirdMachPriv key.MachinePrivate
	if err := thirdMachPriv.UnmarshalText([]byte("privkey:" + hex32(thirdMachRaw))); err != nil {
		return nil, err
	}
	thirdMachPub := thirdMachPriv.Public()

	selfDiscoRaw := clamp25519(derive32("tailcfg/self-disco-key"))
	selfDiscoPub := key.DiscoPrivateFromRaw32(mem.B(selfDiscoRaw[:])).Public()
	peerDiscoRaw := clamp25519(derive32("tailcfg/peer-disco-key"))
	peerDiscoPub := key.DiscoPrivateFromRaw32(mem.B(peerDiscoRaw[:])).Public()
	thirdDiscoRaw := clamp25519(derive32("tailcfg/third-disco-key"))
	thirdDiscoPub := key.DiscoPrivateFromRaw32(mem.B(thirdDiscoRaw[:])).Public()

	selfNode := makeNodeVectors(1, "blood-client", "100.64.0.1", "fd7a:115c:a1e0:ab12:4843:cd96:6240:1", selfNodePub, selfMachPub, selfDiscoPub)
	peerNode := makeNodeVectors(2, "go-peer", "100.64.0.2", "fd7a:115c:a1e0:ab12:4843:cd96:6240:2", peerNodePub, peerMachPub, peerDiscoPub)
	thirdNode := makeNodeVectors(3, "node-three", "100.64.0.3", "fd7a:115c:a1e0:ab12:4843:cd96:6240:3", thirdNodePub, thirdMachPub, thirdDiscoPub)

	hiPtr := &tailcfg.Hostinfo{
		IPNVersion:      "1.107.0-pre.0.20261225165619-b3c6c8175794",
		OS:              "linux",
		OSVersion:       "6.8.0-vectors",
		Hostname:        "blood-client",
		GoArch:          "arm64",
		GoVersion:       "go1.27.5",
		Machine:         "arm64",
		NoLogsNoSupport: true,
		Userspace:       opt.True,
	}
	regReq := tailcfg.RegisterRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   selfNodePub,
		Hostinfo:  hiPtr,
		Ephemeral: true,
	}
	regResp := tailcfg.RegisterResponse{
		User: tailcfg.User{
			ID:          1,
			DisplayName: "User 1",
			Created:     time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		Login: tailcfg.Login{
			ID:          1,
			Provider:    "testcontrol",
			LoginName:   "user-1",
			DisplayName: "User 1",
		},
		MachineAuthorized: true,
	}
	mapReq := tailcfg.MapRequest{
		Version:       tailcfg.CurrentCapabilityVersion,
		Compress:      "zstd",
		KeepAlive:     true,
		NodeKey:       selfNodePub,
		DiscoKey:      selfDiscoPub,
		Stream:        true,
		Hostinfo:      hiPtr,
		Endpoints:     []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641"), netip.MustParseAddrPort("[2001:db8::1]:41641")},
		EndpointTypes: []tailcfg.EndpointType{tailcfg.EndpointLocal, tailcfg.EndpointSTUN},
	}

	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{{
					Name:             "t1",
					RegionID:         1,
					HostName:         "127.0.0.1",
					IPv4:             "127.0.0.1",
					IPv6:             "none",
					STUNPort:         3478,
					DERPPort:         3340,
					InsecureForTests: true,
					STUNTestIP:       "127.0.0.1",
				}},
			},
		},
	}
	controlTime := time.Date(2024, 1, 1, 0, 0, 0, 1, time.UTC)
	allowAll := tailcfg.FilterRule{
		SrcIPs: []string{"*"},
		DstPorts: []tailcfg.NetPortRange{{
			IP:    "*",
			Ports: tailcfg.PortRange{First: 0, Last: 65535},
		}},
	}
	sshRule := tailcfg.FilterRule{
		SrcIPs: []string{"100.64.0.1"},
		DstPorts: []tailcfg.NetPortRange{{
			IP:    "100.64.0.2",
			Ports: tailcfg.PortRange{First: 22, Last: 22},
		}},
		IPProto: []int{int(ipproto.TCP)},
	}
	dnsCfg := &tailcfg.DNSConfig{
		Proxied: true,
		Domains: []string{"tail-scale.ts.net"},
		Resolvers: []*dnstype.Resolver{
			{Addr: "100.100.100.100"},
			{Addr: "8.8.8.8"},
		},
		CertDomains: []string{"blood-client.tail-scale.ts.net"},
		ExtraRecords: []tailcfg.DNSRecord{
			{Name: "extra.tail-scale.ts.net", Type: "A", Value: "100.64.0.2"},
		},
	}
	mapResp := tailcfg.MapResponse{
		MapSessionHandle: "session-1",
		Node:             selfNode,
		DERPMap:          derpMap,
		Domain:           "tail-scale.ts.net",
		CollectServices:  opt.True,
		PacketFilter:     []tailcfg.FilterRule{sshRule, allowAll},
		DNSConfig:        dnsCfg,
		UserProfiles: []tailcfg.UserProfile{{
			ID:          1,
			LoginName:   "user-1",
			DisplayName: "User 1",
		}},
		ControlTime: &controlTime,
		Peers:       []*tailcfg.Node{peerNode, thirdNode},
	}
	secondOnline := true
	mapDelta := tailcfg.MapResponse{
		MapSessionHandle: "session-1",
		Seq:              2,
		PeersChangedPatch: []*tailcfg.PeerChange{{
			NodeID:     peerNode.ID,
			DERPRegion: 1,
			Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:41641")},
			Online:     &secondOnline,
		}},
		PeersRemoved:   []tailcfg.NodeID{99},
		OnlineChange:   map[tailcfg.NodeID]bool{3: true},
		PeerSeenChange: map[tailcfg.NodeID]bool{3: false},
		PacketFilters: map[string][]tailcfg.FilterRule{
			"base": {allowAll},
		},
		ControlTime: &controlTime,
	}

	regReqJSON := mustJSON(regReq)
	regRespJSON := mustJSON(regResp)
	mapReqJSON := mustJSON(mapReq)
	mapRespJSON := mustJSON(mapResp)
	mapDeltaJSON := mustJSON(mapDelta)

	// zstd framed vectors.
	makeZstd := func(jsonBytes []byte) (zstdVector, error) {
		comp := zstdframe.AppendEncode(nil, jsonBytes, zstdframe.FastestCompression)
		dec, err := zstdframe.AppendDecode(nil, comp)
		if err != nil {
			return zstdVector{}, err
		}
		if string(dec) != string(jsonBytes) {
			return zstdVector{}, fmt.Errorf("zstd roundtrip mismatch")
		}
		framed := make([]byte, 4+len(comp))
		binary.LittleEndian.PutUint32(framed[:4], uint32(len(comp)))
		copy(framed[4:], comp)
		return zstdVector{
			JSONHex:       hexBytes(jsonBytes),
			CompressedHex: hexBytes(comp),
			FramedHex:     hexBytes(framed),
			FrameLen:      uint32(len(comp)),
		}, nil
	}
	zstdFull, err := makeZstd(mapRespJSON)
	if err != nil {
		return nil, err
	}
	zstdDelta, err := makeZstd(mapDeltaJSON)
	if err != nil {
		return nil, err
	}
	zstdKeepAlive, err := makeZstd([]byte(`{"KeepAlive":true}`))
	if err != nil {
		return nil, err
	}
	zstdMap := map[string]zstdVector{
		"map_response":       zstdFull,
		"map_response_delta": zstdDelta,
		"keep_alive":         zstdKeepAlive,
	}

	// Packet filter vectors from wgengine/filter.
	rules := []tailcfg.FilterRule{
		{
			SrcIPs: []string{"100.64.0.1", "100.64.0.2"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "100.64.0.3",
				Ports: tailcfg.PortRange{First: 22, Last: 22},
			}},
			IPProto: []int{int(ipproto.TCP)},
		},
		{
			SrcIPs: []string{"100.64.0.1"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "100.64.0.3",
				Ports: tailcfg.PortRange{First: 80, Last: 80},
			}},
			IPProto: []int{int(ipproto.TCP)},
		},
		{
			SrcIPs: []string{"100.64.0.1"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "*",
				Ports: tailcfg.PortRange{First: 53, Last: 53},
			}},
			IPProto: []int{int(ipproto.UDP)},
		},
		{
			SrcIPs: []string{"*"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "100.64.0.3",
				Ports: tailcfg.PortRange{First: 443, Last: 443},
			}},
			IPProto: []int{int(ipproto.TCP)},
		},
		{
			SrcIPs: []string{"fd7a:115c:a1e0:ab12:4843:cd96:6240:1"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "fd7a:115c:a1e0:ab12:4843:cd96:6240:3",
				Ports: tailcfg.PortRange{First: 8080, Last: 8080},
			}},
			IPProto: []int{int(ipproto.TCP)},
		},
	}
	localIPs := []string{"100.64.0.3/32", "fd7a:115c:a1e0:ab12:4843:cd96:6240:3/128"}
	logIPs := localIPs
	var localSet, logSet netipx.IPSetBuilder
	for _, s := range localIPs {
		localSet.AddPrefix(netip.MustParsePrefix(s))
	}
	for _, s := range logIPs {
		logSet.AddPrefix(netip.MustParsePrefix(s))
	}
	localIPSet, err := localSet.IPSet()
	if err != nil {
		return nil, err
	}
	logIPSet, err := logSet.IPSet()
	if err != nil {
		return nil, err
	}
	matches, err := filter.MatchesFromFilterRules(rules)
	if err != nil {
		return nil, err
	}
	f := filter.New(matches, nil, localIPSet, logIPSet, nil, logger.Discard)
	type caseDef struct {
		name  string
		src   string
		dst   string
		port  uint16
		proto ipproto.Proto
	}
	cases := []caseDef{
		{"ssh_allowed_src1", "100.64.0.1", "100.64.0.3", 22, ipproto.TCP},
		{"ssh_allowed_src2", "100.64.0.2", "100.64.0.3", 22, ipproto.TCP},
		{"ssh_denied_src3", "100.64.0.4", "100.64.0.3", 22, ipproto.TCP},
		{"http_allowed_src1", "100.64.0.1", "100.64.0.3", 80, ipproto.TCP},
		{"http_denied_src2", "100.64.0.2", "100.64.0.3", 80, ipproto.TCP},
		{"dns_udp_allowed", "100.64.0.1", "100.64.0.3", 53, ipproto.UDP},
		{"dns_tcp_denied", "100.64.0.1", "100.64.0.3", 53, ipproto.TCP},
		{"https_allowed_any_src", "100.64.0.4", "100.64.0.3", 443, ipproto.TCP},
		{"nonlocal_dst_denied", "100.64.0.1", "100.64.0.5", 22, ipproto.TCP},
		{"ssh_udp_denied", "100.64.0.1", "100.64.0.3", 22, ipproto.UDP},
		{"ipv6_allowed", "fd7a:115c:a1e0:ab12:4843:cd96:6240:1", "fd7a:115c:a1e0:ab12:4843:cd96:6240:3", 8080, ipproto.TCP},
		{"ipv6_denied_src2", "fd7a:115c:a1e0:ab12:4843:cd96:6240:2", "fd7a:115c:a1e0:ab12:4843:cd96:6240:3", 8080, ipproto.TCP},
		{"ipv6_wrong_port", "fd7a:115c:a1e0:ab12:4843:cd96:6240:1", "fd7a:115c:a1e0:ab12:4843:cd96:6240:3", 8081, ipproto.TCP},
		{"default_drop_other_port", "100.64.0.1", "100.64.0.3", 9999, ipproto.TCP},
	}
	pf := packetFilterVectors{
		Rules:    rules,
		LocalIPs: localIPs,
		LogIPs:   logIPs,
		Cases:    make([]filterCase, 0, len(cases)),
	}
	protoNames := map[ipproto.Proto]string{
		ipproto.TCP: "TCP",
		ipproto.UDP: "UDP",
	}
	for _, c := range cases {
		resp := f.Check(netip.MustParseAddr(c.src), netip.MustParseAddr(c.dst), c.port, c.proto)
		pf.Cases = append(pf.Cases, filterCase{
			Name:    c.name,
			Src:     c.src,
			Dst:     c.dst,
			Port:    c.port,
			Proto:   protoNames[c.proto],
			Verdict: resp.String(),
		})
	}

	return tailcfgFile{
		RegisterRequest:  regReqJSON,
		RegisterResponse: regRespJSON,
		MapRequest:       mapReqJSON,
		MapResponse:      mapRespJSON,
		MapResponseDelta: mapDeltaJSON,
		Zstd:             zstdMap,
		PacketFilter:     pf,
	}, nil
}
