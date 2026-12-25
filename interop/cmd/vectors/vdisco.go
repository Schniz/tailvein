// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"time"

	"go4.org/mem"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

type discoMessageVector struct {
	Name         string `json:"name"`
	Type         int    `json:"type"`
	NonceHex     string `json:"nonce_hex"`
	PlaintextHex string `json:"plaintext_hex"`
	SealedHex    string `json:"sealed_hex"`
}

type discoFile struct {
	MagicHex                string               `json:"magic_hex"`
	SenderDiscoPrivateHex   string               `json:"sender_disco_private_hex"`
	SenderDiscoPublicHex    string               `json:"sender_disco_public_hex"`
	ReceiverDiscoPrivateHex string               `json:"receiver_disco_private_hex"`
	ReceiverDiscoPublicHex  string               `json:"receiver_disco_public_hex"`
	Messages                []discoMessageVector `json:"messages"`
}

func genDisco() (any, error) {
	senderPrivRaw := clamp25519(derive32("disco/sender-private"))
	receiverPrivRaw := clamp25519(derive32("disco/receiver-private"))
	senderPriv := key.DiscoPrivateFromRaw32(mem.B(senderPrivRaw[:]))
	receiverPriv := key.DiscoPrivateFromRaw32(mem.B(receiverPrivRaw[:]))
	senderPub := senderPriv.Public()
	receiverPub := receiverPriv.Public()
	senderPubRaw := senderPub.Raw32()
	receiverPubRaw := receiverPub.Raw32()
	var shared [32]byte
	box.Precompute(&shared, (*[32]byte)(&senderPubRaw), (*[32]byte)(&receiverPrivRaw))

	txid := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	nodeKeyRaw := derive32("disco/node-key")
	nodeKey := key.NodePublicFromRaw32(mem.B(nodeKeyRaw[:]))

	serverDiscoRaw := derive32("disco/relay-server")
	clientDiscoARaw := derive32("disco/relay-client-a")
	clientDiscoBRaw := derive32("disco/relay-client-b")
	serverDisco := key.DiscoPublicFromRaw32(mem.B(serverDiscoRaw[:]))
	clientDiscoA := key.DiscoPublicFromRaw32(mem.B(clientDiscoARaw[:]))
	clientDiscoB := key.DiscoPublicFromRaw32(mem.B(clientDiscoBRaw[:]))

	relayEndpoint := disco.UDPRelayEndpoint{
		ServerDisco:         serverDisco,
		ClientDisco:         [2]key.DiscoPublic{clientDiscoA, clientDiscoB},
		LamportID:           123456789,
		VNI:                 42,
		BindLifetime:        30 * time.Second,
		SteadyStateLifetime: 2 * time.Minute,
		AddrPorts: []netip.AddrPort{
			netip.MustParseAddrPort("192.0.2.10:41641"),
			netip.MustParseAddrPort("[2001:db8::10]:41641"),
		},
	}
	common := disco.BindUDPRelayEndpointCommon{
		VNI:        42,
		Generation: 7,
		RemoteKey:  clientDiscoB,
		Challenge:  derive32("disco/relay-challenge"),
	}

	msgs := []struct {
		name string
		typ  int
		m    disco.Message
	}{
		{
			name: "Ping",
			typ:  int(disco.TypePing),
			m:    &disco.Ping{TxID: txid, NodeKey: nodeKey},
		},
		{
			name: "PingNoNodeKey",
			typ:  int(disco.TypePing),
			m:    &disco.Ping{TxID: txid},
		},
		{
			name: "PingPadding",
			typ:  int(disco.TypePing),
			m:    &disco.Ping{TxID: txid, NodeKey: nodeKey, Padding: 37},
		},
		{
			name: "Pong",
			typ:  int(disco.TypePong),
			m:    &disco.Pong{TxID: txid, Src: netip.MustParseAddrPort("192.0.2.1:41641")},
		},
		{
			name: "PongIPv6",
			typ:  int(disco.TypePong),
			m:    &disco.Pong{TxID: txid, Src: netip.MustParseAddrPort("[2001:db8::1]:41641")},
		},
		{
			name: "CallMeMaybe",
			typ:  int(disco.TypeCallMeMaybe),
			m: &disco.CallMeMaybe{MyNumber: []netip.AddrPort{
				netip.MustParseAddrPort("192.0.2.20:41641"),
				netip.MustParseAddrPort("[2001:db8::20]:41641"),
			}},
		},
		{
			name: "BindUDPRelayEndpoint",
			typ:  int(disco.TypeBindUDPRelayEndpoint),
			m:    &disco.BindUDPRelayEndpoint{BindUDPRelayEndpointCommon: common},
		},
		{
			name: "BindUDPRelayEndpointChallenge",
			typ:  int(disco.TypeBindUDPRelayEndpointChallenge),
			m:    &disco.BindUDPRelayEndpointChallenge{BindUDPRelayEndpointCommon: common},
		},
		{
			name: "BindUDPRelayEndpointAnswer",
			typ:  int(disco.TypeBindUDPRelayEndpointAnswer),
			m:    &disco.BindUDPRelayEndpointAnswer{BindUDPRelayEndpointCommon: common},
		},
		{
			name: "CallMeMaybeVia",
			typ:  int(disco.TypeCallMeMaybeVia),
			m:    &disco.CallMeMaybeVia{UDPRelayEndpoint: relayEndpoint},
		},
		{
			name: "AllocateUDPRelayEndpointRequest",
			typ:  int(disco.TypeAllocateUDPRelayEndpointRequest),
			m: &disco.AllocateUDPRelayEndpointRequest{
				ClientDisco: [2]key.DiscoPublic{clientDiscoA, clientDiscoB},
				Generation:  9,
			},
		},
		{
			name: "AllocateUDPRelayEndpointResponse",
			typ:  int(disco.TypeAllocateUDPRelayEndpointResponse),
			m: &disco.AllocateUDPRelayEndpointResponse{
				Generation:       9,
				UDPRelayEndpoint: relayEndpoint,
			},
		},
	}

	var out discoFile
	out.MagicHex = hexBytes([]byte(disco.Magic))
	out.SenderDiscoPrivateHex = hex32(senderPrivRaw)
	out.SenderDiscoPublicHex = hex32(senderPubRaw)
	out.ReceiverDiscoPrivateHex = hex32(receiverPrivRaw)
	out.ReceiverDiscoPublicHex = hex32(receiverPubRaw)

	// Verify our shared secret matches the real DiscoShared value.
	realShared := senderPriv.Shared(receiverPub)
	realShared2 := receiverPriv.Shared(senderPub)
	if !realShared.Equal(realShared2) {
		return nil, fmt.Errorf("disco shared mismatch")
	}

	for i, item := range msgs {
		pt := item.m.AppendMarshal(nil)
		if len(pt) < 2 || int(pt[0]) != item.typ || pt[1] != 0 {
			return nil, fmt.Errorf("%s: bad header %x", item.name, pt[:min(2, len(pt))])
		}
		parsed, err := disco.Parse(pt)
		if err != nil {
			return nil, fmt.Errorf("%s: parse: %w", item.name, err)
		}
		rt := parsed.AppendMarshal(nil)
		if !bytes.Equal(rt, pt) {
			return nil, fmt.Errorf("%s: parse roundtrip mismatch: got %x want %x", item.name, rt, pt)
		}
		nr := derive32(fmt.Sprintf("disco/nonce/%d", i))
		var nonce [24]byte
		copy(nonce[:], nr[:24])
		sealed := make([]byte, 0, len(disco.Magic)+32+24+len(pt)+16)
		sealed = append(sealed, disco.Magic...)
		sealed = append(sealed, senderPubRaw[:]...)
		sealed = append(sealed, nonce[:]...)
		sealed = box.SealAfterPrecomputation(sealed, pt, &nonce, &shared)
		if !disco.LooksLikeDiscoWrapper(sealed) {
			return nil, fmt.Errorf("%s: sealed not disco wrapper", item.name)
		}
		// Validate using the real receiver DiscoShared.Open.
		boxPart := sealed[len(disco.Magic)+32:]
		got, ok := realShared2.Open(boxPart)
		if !ok || !bytes.Equal(got, pt) {
			return nil, fmt.Errorf("%s: real DiscoShared.Open failed", item.name)
		}
		out.Messages = append(out.Messages, discoMessageVector{
			Name:         item.name,
			Type:         item.typ,
			NonceHex:     hexBytes(nonce[:]),
			PlaintextHex: hexBytes(pt),
			SealedHex:    hexBytes(sealed),
		})
	}
	return out, nil
}
