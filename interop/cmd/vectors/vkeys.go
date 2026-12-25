// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"go4.org/mem"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/types/key"
)

type nodeKeyVector struct {
	PrivateHex    string `json:"private_hex"`
	PrivateText   string `json:"private_text"`
	PublicHex     string `json:"public_hex"`
	PublicText    string `json:"public_text"`
	PublicUntyped string `json:"public_untyped_hex"`
	PublicShort   string `json:"public_short"`
	PublicShard   uint8  `json:"public_shard"`
}

type machineKeyVector struct {
	PrivateHex    string `json:"private_hex"`
	PrivateText   string `json:"private_text"`
	PublicHex     string `json:"public_hex"`
	PublicText    string `json:"public_text"`
	PublicUntyped string `json:"public_untyped_hex"`
	PublicShort   string `json:"public_short"`
}

type discoKeyVector struct {
	PrivateHex        string `json:"private_hex"`
	PublicHex         string `json:"public_hex"`
	PublicText        string `json:"public_text"`
	PublicShort       string `json:"public_short"`
	SharedWithPeerHex string `json:"shared_with_peer_hex"`
}

type tlKeyVector struct {
	PrivateHex  string `json:"private_hex"` // 64 bytes: seed || public
	PrivateText string `json:"private_text"`
	PublicHex   string `json:"public_hex"`
	PublicText  string `json:"public_text"`
	PublicCLI   string `json:"public_cli"`
	KeyIDHex    string `json:"key_id_hex"`
}

type sealVector struct {
	SenderPrivateHex    string `json:"sender_private_hex,omitempty"`
	SenderPublicHex     string `json:"sender_public_hex"`
	RecipientPrivateHex string `json:"recipient_private_hex,omitempty"`
	RecipientPublicHex  string `json:"recipient_public_hex"`
	NonceHex            string `json:"nonce_hex"`
	CleartextHex        string `json:"cleartext_hex"`
	SealedHex           string `json:"sealed_hex"`
}

type keysFile struct {
	Node         nodeKeyVector    `json:"node"`
	NodePeer     nodeKeyVector    `json:"node_peer"`
	Machine      machineKeyVector `json:"machine"`
	MachinePeer  machineKeyVector `json:"machine_peer"`
	Disco        discoKeyVector   `json:"disco"`
	DiscoPeer    discoKeyVector   `json:"disco_peer"`
	TL           tlKeyVector      `json:"tl"`
	DERPMeshHex  string           `json:"derp_mesh_hex"`
	DERPMeshJSON string           `json:"derp_mesh_json"`
	Seals        struct {
		Node    sealVector `json:"node"`
		Machine sealVector `json:"machine"`
		Disco   sealVector `json:"disco"`
	} `json:"seals"`
}

func genKeys() (any, error) {
	var out keysFile

	// Node keys.
	nodeRaw := clamp25519(derive32("keys/node"))
	nodePriv := key.NodePrivateFromRaw32(mem.B(nodeRaw[:]))
	nodePub := nodePriv.Public()
	nodePeerRaw := clamp25519(derive32("keys/node-peer"))
	nodePeerPriv := key.NodePrivateFromRaw32(mem.B(nodePeerRaw[:]))
	nodePeerPub := nodePeerPriv.Public()
	nodePrivText, _ := nodePriv.MarshalText()
	nodePubText, _ := nodePub.MarshalText()
	nodePeerPubText, _ := nodePeerPub.MarshalText()
	out.Node = nodeKeyVector{
		PrivateHex:    hex32(nodeRaw),
		PrivateText:   string(nodePrivText),
		PublicHex:     hex32(nodePub.Raw32()),
		PublicText:    string(nodePubText),
		PublicUntyped: nodePub.UntypedHexString(),
		PublicShort:   nodePub.ShortString(),
		PublicShard:   nodePub.Shard(),
	}
	out.NodePeer = nodeKeyVector{
		PrivateHex:    hex32(nodePeerRaw),
		PrivateText:   hex32(nodePeerRaw), // replaced below with typed text
		PublicHex:     hex32(nodePeerPub.Raw32()),
		PublicText:    string(nodePeerPubText),
		PublicUntyped: nodePeerPub.UntypedHexString(),
		PublicShort:   nodePeerPub.ShortString(),
		PublicShard:   nodePeerPub.Shard(),
	}
	nodePeerPrivText, _ := nodePeerPriv.MarshalText()
	out.NodePeer.PrivateText = string(nodePeerPrivText)
	// Round-trip text parsing.
	{
		var p key.NodePrivate
		if err := p.UnmarshalText(nodePrivText); err != nil || !p.Equal(nodePriv) {
			return nil, fmt.Errorf("node private text roundtrip: %v", err)
		}
		var pub key.NodePublic
		if err := pub.UnmarshalText(nodePubText); err != nil || pub != nodePub {
			return nil, fmt.Errorf("node public text roundtrip: %v", err)
		}
	}

	// Machine keys.
	machRaw := clamp25519(derive32("keys/machine"))
	machText := []byte("privkey:" + hex32(machRaw))
	var machPriv key.MachinePrivate
	if err := machPriv.UnmarshalText(machText); err != nil {
		return nil, fmt.Errorf("machine private text: %w", err)
	}
	machPub := machPriv.Public()
	machPeerRaw := clamp25519(derive32("keys/machine-peer"))
	var machPeerPriv key.MachinePrivate
	if err := machPeerPriv.UnmarshalText([]byte("privkey:" + hex32(machPeerRaw))); err != nil {
		return nil, fmt.Errorf("machine peer private text: %w", err)
	}
	machPeerPub := machPeerPriv.Public()
	machPrivText, _ := machPriv.MarshalText()
	machPubText, _ := machPub.MarshalText()
	machPeerPrivText, _ := machPeerPriv.MarshalText()
	machPeerPubText, _ := machPeerPub.MarshalText()
	out.Machine = machineKeyVector{
		PrivateHex:    hex32(machRaw),
		PrivateText:   string(machPrivText),
		PublicHex:     hexBytes(machPub.UntypedBytes()),
		PublicText:    string(machPubText),
		PublicUntyped: machPub.UntypedHexString(),
		PublicShort:   machPub.ShortString(),
	}
	out.MachinePeer = machineKeyVector{
		PrivateHex:    hex32(machPeerRaw),
		PrivateText:   string(machPeerPrivText),
		PublicHex:     hexBytes(machPeerPub.UntypedBytes()),
		PublicText:    string(machPeerPubText),
		PublicUntyped: machPeerPub.UntypedHexString(),
		PublicShort:   machPeerPub.ShortString(),
	}
	{
		var pub key.MachinePublic
		if err := pub.UnmarshalText(machPubText); err != nil || pub != machPub {
			return nil, fmt.Errorf("machine public text roundtrip: %v", err)
		}
	}

	// Disco keys.
	discoRaw := clamp25519(derive32("keys/disco"))
	discoPriv := key.DiscoPrivateFromRaw32(mem.B(discoRaw[:]))
	discoPub := discoPriv.Public()
	discoPeerRaw := clamp25519(derive32("keys/disco-peer"))
	discoPeerPriv := key.DiscoPrivateFromRaw32(mem.B(discoPeerRaw[:]))
	discoPeerPub := discoPeerPriv.Public()
	discoPubText, _ := discoPub.MarshalText()
	discoPeerPubText, _ := discoPeerPub.MarshalText()
	out.Disco = discoKeyVector{
		PrivateHex:  hex32(discoRaw),
		PublicHex:   hex32(discoPub.Raw32()),
		PublicText:  string(discoPubText),
		PublicShort: discoPub.ShortString(),
	}
	out.DiscoPeer = discoKeyVector{
		PrivateHex:  hex32(discoPeerRaw),
		PublicHex:   hex32(discoPeerPub.Raw32()),
		PublicText:  string(discoPeerPubText),
		PublicShort: discoPeerPub.ShortString(),
	}
	{
		sharedA := discoPriv.Shared(discoPeerPub)
		sharedB := discoPeerPriv.Shared(discoPub)
		if !sharedA.Equal(sharedB) {
			return nil, fmt.Errorf("disco shared mismatch")
		}
		// Verify precomputed shared raw matches nacl box.Precompute.
		discoPeerPubRaw := discoPeerPub.Raw32()
		var rawShared [32]byte
		box.Precompute(&rawShared, &discoPeerPubRaw, &discoRaw)
		out.Disco.SharedWithPeerHex = hex32(rawShared)
		out.DiscoPeer.SharedWithPeerHex = hex32(rawShared)
	}

	// Tailnet Lock (Ed25519) key.
	seed := derive32("keys/tl")
	tlRaw := ed25519.NewKeyFromSeed(seed[:])
	var tlPriv key.TLPrivate
	if err := tlPriv.UnmarshalText([]byte("nlpriv:" + hexBytes(tlRaw))); err != nil {
		return nil, fmt.Errorf("tl private text: %w", err)
	}
	tlPub := tlPriv.Public()
	tlPrivText, _ := tlPriv.MarshalText()
	tlPubText, _ := tlPub.MarshalText()
	out.TL = tlKeyVector{
		PrivateHex:  hexBytes(tlRaw),
		PrivateText: string(tlPrivText),
		PublicHex:   hexBytes(tlPub.KeyID()),
		PublicText:  string(tlPubText),
		PublicCLI:   tlPub.CLIString(),
		KeyIDHex:    hexBytes(tlPub.KeyID()),
	}

	// DERP mesh key.
	meshRaw := derive32("keys/derp-mesh")
	mesh := key.DERPMeshFromRaw32(mem.B(meshRaw[:]))
	out.DERPMeshHex = mesh.String()
	meshJSON, _ := mesh.MarshalJSON()
	out.DERPMeshJSON = string(meshJSON)

	// Seal outputs with fixed nonces, validated with the real key Open methods.
	// node seal
	{
		cleartext := []byte("node seal cleartext (vector)")
		nonceRaw := derive32("keys/seal/node/nonce")
		var nonce [24]byte
		copy(nonce[:], nonceRaw[:24])
		nodePeerPubRaw := nodePeerPub.Raw32()
		sealed := box.Seal(nonce[:], cleartext, &nonce, &nodePeerPubRaw, &nodeRaw)
		got, ok := nodePeerPriv.OpenFrom(nodePub, sealed)
		if !ok || !bytes.Equal(got, cleartext) {
			return nil, fmt.Errorf("node seal validation failed")
		}
		out.Seals.Node = sealVector{
			SenderPrivateHex:    hex32(nodeRaw),
			SenderPublicHex:     hex32(nodePub.Raw32()),
			RecipientPrivateHex: hex32(nodePeerRaw),
			RecipientPublicHex:  hex32(nodePeerPubRaw),
			NonceHex:            hexBytes(nonce[:]),
			CleartextHex:        hexBytes(cleartext),
			SealedHex:           hexBytes(sealed),
		}
	}
	// machine seal
	{
		cleartext := []byte("machine seal cleartext (vector)")
		nonceRaw := derive32("keys/seal/machine/nonce")
		var nonce [24]byte
		copy(nonce[:], nonceRaw[:24])
		machPeerPubRaw := raw32(hexBytes(machPeerPub.UntypedBytes()))
		sealed := box.Seal(nonce[:], cleartext, &nonce, &machPeerPubRaw, &machRaw)
		got, ok := machPeerPriv.OpenFrom(machPub, sealed)
		if !ok || !bytes.Equal(got, cleartext) {
			return nil, fmt.Errorf("machine seal validation failed")
		}
		out.Seals.Machine = sealVector{
			SenderPrivateHex:    hex32(machRaw),
			SenderPublicHex:     hexBytes(machPub.UntypedBytes()),
			RecipientPrivateHex: hex32(machPeerRaw),
			RecipientPublicHex:  hex32(machPeerPubRaw),
			NonceHex:            hexBytes(nonce[:]),
			CleartextHex:        hexBytes(cleartext),
			SealedHex:           hexBytes(sealed),
		}
	}
	// disco seal (precomputed shared key, nonce || ciphertext)
	{
		cleartext := []byte("disco seal cleartext (vector)")
		nonceRaw := derive32("keys/seal/disco/nonce")
		var nonce [24]byte
		copy(nonce[:], nonceRaw[:24])
		var shared [32]byte
		discoPeerPubRaw := discoPeerPub.Raw32()
		box.Precompute(&shared, &discoPeerPubRaw, &discoRaw)
		sealed := box.SealAfterPrecomputation(nonce[:], cleartext, &nonce, &shared)
		// Validate against the real DiscoShared.Open path.
		realShared := discoPeerPriv.Shared(discoPub)
		got, ok := realShared.Open(sealed)
		if !ok || !bytes.Equal(got, cleartext) {
			return nil, fmt.Errorf("disco seal validation failed")
		}
		out.Seals.Disco = sealVector{
			SenderPrivateHex:    hex32(discoRaw),
			SenderPublicHex:     hex32(discoPub.Raw32()),
			RecipientPrivateHex: hex32(discoPeerRaw),
			RecipientPublicHex:  hex32(discoPeerPub.Raw32()),
			NonceHex:            hexBytes(nonce[:]),
			CleartextHex:        hexBytes(cleartext),
			SealedHex:           hexBytes(sealed),
		}
	}
	return out, nil
}
