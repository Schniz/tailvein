// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"go4.org/mem"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/disco"
	"tailscale.com/net/packet"
	"tailscale.com/types/key"
)

type geneveHeaderVector struct {
	Name       string `json:"name"`
	Version    uint8  `json:"version"`
	Control    bool   `json:"control"`
	Protocol   uint16 `json:"protocol"`
	VNI        uint32 `json:"vni"`
	EncodedHex string `json:"encoded_hex"`
}

type bindMACVector struct {
	Name         string `json:"name"`
	MACSecretHex string `json:"mac_secret_hex"`
	Src          string `json:"src"`
	VNI          uint32 `json:"vni"`
	Generation   uint32 `json:"generation"`
	RemoteKeyHex string `json:"remote_key_hex"`
	InputHex     string `json:"input_hex"`
	MACHex       string `json:"mac_hex"`
}

type bindHandshakeVector struct {
	ServerDiscoPrivateHex  string `json:"server_disco_private_hex"`
	ServerDiscoPublicHex   string `json:"server_disco_public_hex"`
	ClientADiscoPrivateHex string `json:"client_a_disco_private_hex"`
	ClientADiscoPublicHex  string `json:"client_a_disco_public_hex"`
	ClientBDiscoPrivateHex string `json:"client_b_disco_private_hex"`
	ClientBDiscoPublicHex  string `json:"client_b_disco_public_hex"`
	MACSecretHex           string `json:"mac_secret_hex"`
	ClientASrc             string `json:"client_a_src"`
	VNI                    uint32 `json:"vni"`
	Generation             uint32 `json:"generation"`
	BindNonceHex           string `json:"bind_nonce_hex"`
	BindPacketHex          string `json:"bind_packet_hex"`
	ChallengeNonceHex      string `json:"challenge_nonce_hex"`
	ChallengeMACHex        string `json:"challenge_mac_hex"`
	ChallengePacketHex     string `json:"challenge_packet_hex"`
	AnswerNonceHex         string `json:"answer_nonce_hex"`
	AnswerPacketHex        string `json:"answer_packet_hex"`
}

type udpRelayFile struct {
	GeneveHeaders []geneveHeaderVector `json:"geneve_headers"`
	BindMACs      []bindMACVector      `json:"bind_macs"`
	BindHandshake bindHandshakeVector  `json:"bind_handshake"`
}

func computeBindMAC(blakeKey [blake2s.Size]byte, src netip.AddrPort, msg disco.BindUDPRelayEndpointCommon) ([]byte, [blake2s.Size]byte, error) {
	input := make([]byte, 8, 4+4+32+18)
	binary.BigEndian.PutUint32(input[0:4], msg.VNI)
	binary.BigEndian.PutUint32(input[4:8], msg.Generation)
	input = msg.RemoteKey.AppendTo(input)
	input, err := src.AppendBinary(input)
	if err != nil {
		return nil, [blake2s.Size]byte{}, err
	}
	h, err := blake2s.New256(blakeKey[:])
	if err != nil {
		return nil, [blake2s.Size]byte{}, err
	}
	if _, err := h.Write(input); err != nil {
		return nil, [blake2s.Size]byte{}, err
	}
	var out [blake2s.Size]byte
	h.Sum(out[:0])
	return input, out, nil
}

func sealGeneveDiscoPacket(vni uint32, senderPub key.DiscoPublic, shared [32]byte, nonce [24]byte, msg disco.Message) ([]byte, error) {
	var gh packet.GeneveHeader
	gh.Version = 0
	gh.Control = true
	gh.Protocol = packet.GeneveProtocolDisco
	gh.VNI.Set(vni)
	pkt := make([]byte, packet.GeneveFixedHeaderLength, 256)
	if err := gh.Encode(pkt); err != nil {
		return nil, err
	}
	pkt = append(pkt, disco.Magic...)
	pkt = senderPub.AppendTo(pkt)
	pkt = append(pkt, nonce[:]...)
	pt := msg.AppendMarshal(nil)
	pkt = box.SealAfterPrecomputation(pkt, pt, &nonce, &shared)
	return pkt, nil
}

func genUDPRelay() (any, error) {
	var out udpRelayFile

	headerSpecs := []struct {
		name     string
		version  uint8
		control  bool
		protocol uint16
		vni      uint32
	}{
		{"disco_control_vni1", 0, true, packet.GeneveProtocolDisco, 1},
		{"disco_data_vni42", 0, false, packet.GeneveProtocolDisco, 42},
		{"wireguard_data_max_vni", 0, false, packet.GeneveProtocolWireGuard, (1 << 24) - 1},
		{"version3_control_max_vni", 3, true, packet.GeneveProtocolDisco, (1 << 24) - 1},
		{"zero_vni_set", 0, false, packet.GeneveProtocolWireGuard, 0},
	}
	for _, spec := range headerSpecs {
		gh := packet.GeneveHeader{
			Version:  spec.version,
			Control:  spec.control,
			Protocol: spec.protocol,
		}
		gh.VNI.Set(spec.vni)
		buf := make([]byte, packet.GeneveFixedHeaderLength)
		if err := gh.Encode(buf); err != nil {
			return nil, fmt.Errorf("encode %s: %w", spec.name, err)
		}
		var dec packet.GeneveHeader
		if err := dec.Decode(buf); err != nil {
			return nil, fmt.Errorf("decode %s: %w", spec.name, err)
		}
		if dec.Version != spec.version || dec.Control != spec.control || dec.Protocol != spec.protocol || dec.VNI.Get() != spec.vni {
			return nil, fmt.Errorf("roundtrip mismatch for %s", spec.name)
		}
		out.GeneveHeaders = append(out.GeneveHeaders, geneveHeaderVector{
			Name:       spec.name,
			Version:    spec.version,
			Control:    spec.control,
			Protocol:   spec.protocol,
			VNI:        spec.vni,
			EncodedHex: hexBytes(buf),
		})
	}

	macSecret := derive32("udprelay/mac-secret")
	remoteKeyARaw := derive32("udprelay/mac-remote-a")
	remoteKeyBRaw := derive32("udprelay/mac-remote-b")
	remoteKeyCRaw := derive32("udprelay/mac-remote-c")

	macSpecs := []struct {
		name       string
		src        string
		vni        uint32
		generation uint32
		remoteRaw  [32]byte
	}{
		{"ipv4_bind", "192.0.2.10:41641", 42, 7, remoteKeyARaw},
		{"ipv6_bind", "[2001:db8::1]:7", 1, 1, remoteKeyBRaw},
		{"ipv4_high_port_max_vni", "198.51.100.99:65535", (1 << 24) - 1, 0xFFFFFFFF, remoteKeyCRaw},
	}
	for _, spec := range macSpecs {
		src := netip.MustParseAddrPort(spec.src)
		remote := key.DiscoPublicFromRaw32(mem.B(spec.remoteRaw[:]))
		common := disco.BindUDPRelayEndpointCommon{
			VNI:        spec.vni,
			Generation: spec.generation,
			RemoteKey:  remote,
		}
		input, mac, err := computeBindMAC(macSecret, src, common)
		if err != nil {
			return nil, fmt.Errorf("mac %s: %w", spec.name, err)
		}
		out.BindMACs = append(out.BindMACs, bindMACVector{
			Name:         spec.name,
			MACSecretHex: hex32(macSecret),
			Src:          spec.src,
			VNI:          spec.vni,
			Generation:   spec.generation,
			RemoteKeyHex: hex32(spec.remoteRaw),
			InputHex:     hexBytes(input),
			MACHex:       hex32(mac),
		})
	}

	serverPrivRaw := clamp25519(derive32("udprelay/server-disco"))
	clientAPrivRaw := clamp25519(derive32("udprelay/client-a-disco"))
	clientBPrivRaw := clamp25519(derive32("udprelay/client-b-disco"))
	serverPriv := key.DiscoPrivateFromRaw32(mem.B(serverPrivRaw[:]))
	clientAPriv := key.DiscoPrivateFromRaw32(mem.B(clientAPrivRaw[:]))
	clientBPriv := key.DiscoPrivateFromRaw32(mem.B(clientBPrivRaw[:]))
	serverPub := serverPriv.Public()
	clientAPub := clientAPriv.Public()
	clientBPub := clientBPriv.Public()

	serverPubRaw := serverPub.Raw32()
	var sharedAS [32]byte
	box.Precompute(&sharedAS, (*[32]byte)(&serverPubRaw), &clientAPrivRaw)

	clientASrcStr := "198.51.100.10:41641"
	clientASrc := netip.MustParseAddrPort(clientASrcStr)
	const vni uint32 = 42
	const gen uint32 = 7

	common := disco.BindUDPRelayEndpointCommon{
		VNI:        vni,
		Generation: gen,
		RemoteKey:  clientBPub,
	}
	_, challengeMAC, err := computeBindMAC(macSecret, clientASrc, common)
	if err != nil {
		return nil, fmt.Errorf("handshake mac: %w", err)
	}

	bindNonceRaw := derive32("udprelay/bind-nonce")
	challengeNonceRaw := derive32("udprelay/challenge-nonce")
	answerNonceRaw := derive32("udprelay/answer-nonce")
	var bindNonce, challengeNonce, answerNonce [24]byte
	copy(bindNonce[:], bindNonceRaw[:24])
	copy(challengeNonce[:], challengeNonceRaw[:24])
	copy(answerNonce[:], answerNonceRaw[:24])

	bindPkt, err := sealGeneveDiscoPacket(vni, clientAPub, sharedAS, bindNonce, &disco.BindUDPRelayEndpoint{
		BindUDPRelayEndpointCommon: common,
	})
	if err != nil {
		return nil, fmt.Errorf("bind packet: %w", err)
	}
	chalCommon := common
	chalCommon.Challenge = challengeMAC
	challengePkt, err := sealGeneveDiscoPacket(vni, serverPub, sharedAS, challengeNonce, &disco.BindUDPRelayEndpointChallenge{
		BindUDPRelayEndpointCommon: chalCommon,
	})
	if err != nil {
		return nil, fmt.Errorf("challenge packet: %w", err)
	}
	answerPkt, err := sealGeneveDiscoPacket(vni, clientAPub, sharedAS, answerNonce, &disco.BindUDPRelayEndpointAnswer{
		BindUDPRelayEndpointCommon: chalCommon,
	})
	if err != nil {
		return nil, fmt.Errorf("answer packet: %w", err)
	}

	out.BindHandshake = bindHandshakeVector{
		ServerDiscoPrivateHex:  hex32(serverPrivRaw),
		ServerDiscoPublicHex:   hex32(serverPub.Raw32()),
		ClientADiscoPrivateHex: hex32(clientAPrivRaw),
		ClientADiscoPublicHex:  hex32(clientAPub.Raw32()),
		ClientBDiscoPrivateHex: hex32(clientBPrivRaw),
		ClientBDiscoPublicHex:  hex32(clientBPub.Raw32()),
		MACSecretHex:           hex32(macSecret),
		ClientASrc:             clientASrcStr,
		VNI:                    vni,
		Generation:             gen,
		BindNonceHex:           hexBytes(bindNonce[:]),
		BindPacketHex:          hexBytes(bindPkt),
		ChallengeNonceHex:      hexBytes(challengeNonce[:]),
		ChallengeMACHex:        hex32(challengeMAC),
		ChallengePacketHex:     hexBytes(challengePkt),
		AnswerNonceHex:         hexBytes(answerNonce[:]),
		AnswerPacketHex:        hexBytes(answerPkt),
	}

	return out, nil
}
