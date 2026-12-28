// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/tkatype"
)

type tkaKeyVec struct {
	PrivateHex  string `json:"private_hex"`
	PrivateText string `json:"private_text"`
	PublicHex   string `json:"public_hex"`
	PublicText  string `json:"public_text"`
	KeyIDHex    string `json:"key_id_hex"`
}

type tkaAUMVec struct {
	Name       string `json:"name"`
	CBORHex    string `json:"cbor_hex"`
	HashHex    string `json:"hash_hex"`
	HashText   string `json:"hash_text"`
	SigHashHex string `json:"sig_hash_hex"`
}

type tkaNKSVec struct {
	Name       string `json:"name"`
	NodePubHex string `json:"node_pub_hex"`
	CBORHex    string `json:"cbor_hex"`
	SigHashHex string `json:"sig_hash_hex"`
	SignedOK   bool   `json:"signed_ok"`
}

type tkaForkVec struct {
	Name       string `json:"name"`
	ParentHex  string `json:"parent_hex"`
	A1CBORHex  string `json:"a1_cbor_hex"`
	A1HashHex  string `json:"a1_hash_hex"`
	A2CBORHex  string `json:"a2_cbor_hex"`
	A2HashHex  string `json:"a2_hash_hex"`
	WinnerHex  string `json:"winner_hex"`
	WinnerText string `json:"winner_text"`
}

type tkaVectors struct {
	K1                  tkaKeyVec         `json:"k1"`
	K2                  tkaKeyVec         `json:"k2"`
	K3                  tkaKeyVec         `json:"k3"`
	RotationKey         tkaKeyVec         `json:"rotation_key"`
	CredentialKey       tkaKeyVec         `json:"credential_key"`
	Node1PubHex         string            `json:"node1_pub_hex"`
	Node2PubHex         string            `json:"node2_pub_hex"`
	Node3PubHex         string            `json:"node3_pub_hex"`
	DisablementA5Hex    string            `json:"disablement_a5_hex"`
	Disablement123Hex   string            `json:"disablement_123_hex"`
	AUMs                []tkaAUMVec       `json:"aums"`
	HistoricalGenesis   tkaAUMVec         `json:"historical_genesis"`
	NKS                 []tkaNKSVec       `json:"nks"`
	WrappedAuthKey      string            `json:"wrapped_auth_key"`
	WrappedAuthKeyPlain string            `json:"wrapped_auth_key_plain"`
	WrappedNodeSigHex   string            `json:"wrapped_node_sig_hex"`
	Forks               []tkaForkVec      `json:"forks"`
	SyncOfferHeadText   string            `json:"sync_offer_head_text"`
	SyncOfferAncestors  []string          `json:"sync_offer_ancestors"`
	MissingAUMHexes     []string          `json:"missing_aum_hexes"`
	JSON                map[string]string `json:"json"`
}

func makeTLKey(label string) (key.TLPrivate, tkaKeyVec, error) {
	seed := derive32(label)
	raw := ed25519.NewKeyFromSeed(seed[:])
	var priv key.TLPrivate
	if err := priv.UnmarshalText([]byte("nlpriv:" + hexBytes(raw))); err != nil {
		return key.TLPrivate{}, tkaKeyVec{}, err
	}
	pub := priv.Public()
	privText, _ := priv.MarshalText()
	pubText, _ := pub.MarshalText()
	return priv, tkaKeyVec{
		PrivateHex:  hexBytes(raw),
		PrivateText: string(privText),
		PublicHex:   hexBytes(pub.KeyID()),
		PublicText:  string(pubText),
		KeyIDHex:    hexBytes(pub.KeyID()),
	}, nil
}

func aumVec(name string, a tka.AUM) tkaAUMVec {
	cborBytes := a.Serialize()
	h := a.Hash()
	sh := a.SigHash()
	return tkaAUMVec{
		Name:       name,
		CBORHex:    hexBytes(cborBytes),
		HashHex:    hex32(h),
		HashText:   h.String(),
		SigHashHex: hex32(sh),
	}
}

func genTKA() (any, error) {
	var out tkaVectors

	k1Priv, k1Vec, err := makeTLKey("tka/k1")
	if err != nil {
		return nil, err
	}
	k2Priv, k2Vec, err := makeTLKey("tka/k2")
	if err != nil {
		return nil, err
	}
	_, k3Vec, err := makeTLKey("tka/k3")
	if err != nil {
		return nil, err
	}
	rPriv, rVec, err := makeTLKey("tka/rot")
	if err != nil {
		return nil, err
	}
	cPriv, cVec, err := makeTLKey("tka/cred")
	if err != nil {
		return nil, err
	}
	out.K1, out.K2, out.K3 = k1Vec, k2Vec, k3Vec
	out.RotationKey, out.CredentialKey = rVec, cVec

	n1Raw := clamp25519(derive32("tka/node1"))
	n2Raw := clamp25519(derive32("tka/node2"))
	n3Raw := clamp25519(derive32("tka/node3"))
	n1Pub := key.NodePrivateFromRaw32(mem.B(n1Raw[:])).Public()
	n2Pub := key.NodePrivateFromRaw32(mem.B(n2Raw[:])).Public()
	n3Pub := key.NodePrivateFromRaw32(mem.B(n3Raw[:])).Public()
	n1R := n1Pub.Raw32()
	n2R := n2Pub.Raw32()
	n3R := n3Pub.Raw32()
	out.Node1PubHex = hex32(n1R)
	out.Node2PubHex = hex32(n2R)
	out.Node3PubHex = hex32(n3R)

	dsA5 := bytes.Repeat([]byte{0xa5}, 32)
	ds123 := []byte{1, 2, 3}
	dvA5 := tka.DisablementKDF(dsA5)
	dv123 := tka.DisablementKDF(ds123)
	out.DisablementA5Hex = hexBytes(dvA5)
	out.Disablement123Hex = hexBytes(dv123)

	// Minimal serialization cases (mirrors tka/aum_test.go).
	uint2 := uint(2)
	var zeroHash tka.AUMHash
	out.AUMs = append(out.AUMs,
		aumVec("minimal_add_key", tka.AUM{MessageKind: tka.AUMAddKey, Key: &tka.Key{}}),
		aumVec("minimal_remove_key", tka.AUM{MessageKind: tka.AUMRemoveKey, KeyID: []byte{1, 2}}),
		aumVec("minimal_update_key", tka.AUM{MessageKind: tka.AUMUpdateKey, Votes: &uint2, KeyID: []byte{1, 2}, Meta: map[string]string{"a": "b"}}),
		aumVec("minimal_checkpoint", tka.AUM{MessageKind: tka.AUMCheckpoint, PrevAUMHash: []byte{1, 2}, State: &tka.State{
			LastAUMHash: &zeroHash,
			Keys:        []tka.Key{{Kind: tka.Key25519, Public: []byte{5, 6}}},
		}}),
		aumVec("minimal_noop", tka.AUM{MessageKind: tka.AUMNoOp}),
		aumVec("update_key_meta_ctap2_sort", tka.AUM{
			MessageKind: tka.AUMUpdateKey,
			KeyID:       k1Priv.KeyID(),
			Meta:        map[string]string{"aa": "long", "b": "short", "a": "first", "bb": "longer"},
		}),
	)

	// Historical genesis AUM from tailscale.com/tka/aum_test.go.
	histBytes, err := base64.StdEncoding.DecodeString("pAEFAvYFpQH2AopYII0sLaLSEZU3W5DT1dG2WYnzjCBr4tXtVbCT2LvA9LS6WCAQhwVGDiUGRiu3P63gucZ/8otjt2DXyk+OBjbh5iWx1Fgg5VU4oRQiMoq5qK00McfpwtmjcheVammLCRwzdp2Zje9YIHDoOXe4ogPSy7lfA/veyPCKM6iZe3PTgzhQZ4W5Sh7wWCBYQtiQ6NcRlyVARJxgAj1BbbvdJQ0t4m+vHqU1J02oDlgg2sksJA+COfsBkrohwHBWlbKrpS8Mvigpl+enuHw9rIJYIB/+CUBBBLUz0KeHu7NKrg5ZEhjjPUWhNcf9QTNHjuNWWCCJuxqPZ6/IASPTmAERaoKnBNH/D+zY4p4TUGHR4fACjFggMtDAipPutgcxKnU9Tg2663gP3KlTQfztV3hBwiePZdRYIGYeD2erBkRouSL20lOnWHHlRq5kmNfN6xFb2CTaPjnXA4KjAQECAQNYIADftG3yaitV/YMoKSBP45zgyeodClumN9ZaeQg/DmCEowEBAgEDWCBRKbmWSzOyHXbHJuYn8s7dmMPDzxmIjgBoA80cBYgItAQbEWOrxfqJzIkFG/5uNUp0s/ScF4GiAVggAN+0bfJqK1X9gygpIE/jnODJ6h0KW6Y31lp5CD8OYIQCWEAENvzblKV2qx6PED5YdGy8kWa7nxEnaeuMmS5Wkx0n7CXs0XxD5f2NIE+pSv9cOsNkfYNndQkYD7ne33hQOsQM")
	if err != nil {
		return nil, err
	}
	var histAUM tka.AUM
	if err := histAUM.Unserialize(histBytes); err != nil {
		return nil, fmt.Errorf("historical genesis unserialize: %w", err)
	}
	out.HistoricalGenesis = aumVec("genesis_2025_11_07", histAUM)

	// Authority state transitions: genesis -> addK2 -> updateK2 -> removeK2.
	k1Key := tka.Key{Kind: tka.Key25519, Votes: 2, Public: k1Priv.Public().Verifier()}
	k2Key := tka.Key{Kind: tka.Key25519, Votes: 1, Public: k2Priv.Public().Verifier(), Meta: map[string]string{"name": "k2", "aa": "v"}}
	genState := tka.State{
		Keys:              []tka.Key{k1Key},
		DisablementValues: [][]byte{dvA5},
		StateID1:          1234567890,
		StateID2:          9876543210,
	}
	chonk1 := tka.ChonkMem()
	auth1, genesis, err := tka.Create(chonk1, genState, k1Priv)
	if err != nil {
		return nil, err
	}
	out.AUMs = append(out.AUMs, aumVec("chain_genesis", genesis))

	chonkEarly := tka.ChonkMem()
	authEarly, err := tka.Bootstrap(chonkEarly, genesis)
	if err != nil {
		return nil, err
	}
	offerEarly, err := authEarly.SyncOffer(chonkEarly)
	if err != nil {
		return nil, err
	}

	u1 := auth1.NewUpdater(k1Priv)
	if err := u1.AddKey(k2Key); err != nil {
		return nil, err
	}
	addAUMs, err := u1.Finalize(chonk1)
	if err != nil {
		return nil, err
	}
	if err := auth1.Inform(chonk1, addAUMs); err != nil {
		return nil, err
	}
	out.AUMs = append(out.AUMs, aumVec("chain_add_k2", addAUMs[0]))

	u2 := auth1.NewUpdater(k1Priv)
	if err := u2.SetKeyVote(k2Key.MustID(), 3); err != nil {
		return nil, err
	}
	updAUMs, err := u2.Finalize(chonk1)
	if err != nil {
		return nil, err
	}
	if err := auth1.Inform(chonk1, updAUMs); err != nil {
		return nil, err
	}
	out.AUMs = append(out.AUMs, aumVec("chain_update_k2", updAUMs[0]))

	u3 := auth1.NewUpdater(k1Priv)
	if err := u3.RemoveKey(k2Key.MustID()); err != nil {
		return nil, err
	}
	remAUMs, err := u3.Finalize(chonk1)
	if err != nil {
		return nil, err
	}
	if err := auth1.Inform(chonk1, remAUMs); err != nil {
		return nil, err
	}
	out.AUMs = append(out.AUMs, aumVec("chain_remove_k2", remAUMs[0]))

	// SyncOffer & MissingAUMs vectors.
	offerFull, err := auth1.SyncOffer(chonk1)
	if err != nil {
		return nil, err
	}
	headText, ancTexts, err := tka.FromSyncOffer(offerFull)
	if err != nil {
		return nil, err
	}
	out.SyncOfferHeadText = headText
	out.SyncOfferAncestors = ancTexts
	missing, err := auth1.MissingAUMs(chonk1, offerEarly)
	if err != nil {
		return nil, err
	}
	for _, m := range missing {
		out.MissingAUMHexes = append(out.MissingAUMHexes, hexBytes(m.Serialize()))
	}

	// Fork resolution vectors (weight, RemoveKey tiebreak, lowest-hash tiebreak).
	forkBaseChonk := tka.ChonkMem()
	forkState := tka.State{
		Keys: []tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: k1Priv.Public().Verifier()},
			{Kind: tka.Key25519, Votes: 1, Public: k2Priv.Public().Verifier()},
		},
		DisablementValues: [][]byte{dv123},
		StateID1:          42,
		StateID2:          99,
	}
	_, forkGen, err := tka.Create(forkBaseChonk, forkState, k1Priv)
	if err != nil {
		return nil, err
	}
	fgHash := forkGen.Hash()
	mkSignedNoOp := func(seed byte, signer key.TLPrivate) tka.AUM {
		a := tka.AUM{MessageKind: tka.AUMNoOp, PrevAUMHash: fgHash[:], KeyID: []byte{seed}}
		sigs, err := signer.SignAUM(a.SigHash())
		if err != nil {
			panic(err)
		}
		a.Signatures = sigs
		return a
	}
	// Rule 1: higher signature weight (k1=2 vs k2=1).
	fw1 := mkSignedNoOp(1, k2Priv)
	fw2 := mkSignedNoOp(2, k1Priv)
	out.Forks = append(out.Forks, tkaForkVec{
		Name:       "weight_wins",
		ParentHex:  hex32(fgHash),
		A1CBORHex:  hexBytes(fw1.Serialize()),
		A1HashHex:  hex32(fw1.Hash()),
		A2CBORHex:  hexBytes(fw2.Serialize()),
		A2HashHex:  hex32(fw2.Hash()),
		WinnerHex:  hex32(fw2.Hash()),
		WinnerText: fw2.Hash().String(),
	})
	// Rule 2: equal weight, RemoveKey beats NoOp.
	fr1 := mkSignedNoOp(3, k2Priv)
	fr2 := tka.AUM{MessageKind: tka.AUMRemoveKey, PrevAUMHash: fgHash[:], KeyID: k2Priv.KeyID()}
	fr2.Signatures, err = k2Priv.SignAUM(fr2.SigHash())
	if err != nil {
		return nil, err
	}
	out.Forks = append(out.Forks, tkaForkVec{
		Name:       "remove_key_tiebreak",
		ParentHex:  hex32(fgHash),
		A1CBORHex:  hexBytes(fr1.Serialize()),
		A1HashHex:  hex32(fr1.Hash()),
		A2CBORHex:  hexBytes(fr2.Serialize()),
		A2HashHex:  hex32(fr2.Hash()),
		WinnerHex:  hex32(fr2.Hash()),
		WinnerText: fr2.Hash().String(),
	})
	// Rule 3: equal weight, same kind, lowest hash wins.
	fh1 := mkSignedNoOp(4, k2Priv)
	fh2 := mkSignedNoOp(5, k2Priv)
	win := fh1.Hash()
	fh2Hash := fh2.Hash()
	if bytes.Compare(fh2Hash[:], win[:]) < 0 {
		win = fh2Hash
	}
	out.Forks = append(out.Forks, tkaForkVec{
		Name:       "lowest_hash_tiebreak",
		ParentHex:  hex32(fgHash),
		A1CBORHex:  hexBytes(fh1.Serialize()),
		A1HashHex:  hex32(fh1.Hash()),
		A2CBORHex:  hexBytes(fh2.Serialize()),
		A2HashHex:  hex32(fh2.Hash()),
		WinnerHex:  hex32(win),
		WinnerText: win.String(),
	})

	// All 3 NodeKeySignature kinds.
	n1Bin, _ := n1Pub.MarshalBinary()
	n3Bin, _ := n3Pub.MarshalBinary()

	sigDirect := tka.NodeKeySignature{
		SigKind:        tka.SigDirect,
		KeyID:          k1Priv.KeyID(),
		Pubkey:         n1Bin,
		WrappingPubkey: rPriv.Public().Verifier(),
	}
	sigDirect.Signature, err = k1Priv.SignNKS(sigDirect.SigHash())
	if err != nil {
		return nil, err
	}
	if err := auth1.NodeKeyAuthorized(n1Pub, sigDirect.Serialize()); err != nil {
		return nil, fmt.Errorf("direct verify: %w", err)
	}
	out.NKS = append(out.NKS, tkaNKSVec{
		Name:       "direct",
		NodePubHex: out.Node1PubHex,
		CBORHex:    hexBytes(sigDirect.Serialize()),
		SigHashHex: hex32(sigDirect.SigHash()),
		SignedOK:   true,
	})

	// SigRotation (1-deep) via ResignNKS.
	rot1Bytes, err := tka.ResignNKS(rPriv, n2Pub, sigDirect.Serialize())
	if err != nil {
		return nil, err
	}
	var sigRot1 tka.NodeKeySignature
	if err := sigRot1.Unserialize(rot1Bytes); err != nil {
		return nil, err
	}
	if err := auth1.NodeKeyAuthorized(n2Pub, rot1Bytes); err != nil {
		return nil, fmt.Errorf("rot1 verify: %w", err)
	}
	out.NKS = append(out.NKS, tkaNKSVec{
		Name:       "rotation_1deep",
		NodePubHex: out.Node2PubHex,
		CBORHex:    hexBytes(rot1Bytes),
		SigHashHex: hex32(sigRot1.SigHash()),
		SignedOK:   true,
	})

	// SigRotation (2-deep) via ResignNKS.
	rot2Bytes, err := tka.ResignNKS(rPriv, n3Pub, rot1Bytes)
	if err != nil {
		return nil, err
	}
	var sigRot2 tka.NodeKeySignature
	if err := sigRot2.Unserialize(rot2Bytes); err != nil {
		return nil, err
	}
	if err := auth1.NodeKeyAuthorized(n3Pub, rot2Bytes); err != nil {
		return nil, fmt.Errorf("rot2 verify: %w", err)
	}
	out.NKS = append(out.NKS, tkaNKSVec{
		Name:       "rotation_2deep",
		NodePubHex: out.Node3PubHex,
		CBORHex:    hexBytes(rot2Bytes),
		SigHashHex: hex32(sigRot2.SigHash()),
		SignedOK:   true,
	})

	// SigCredential (standalone must NOT authorize a node; wrapped in SigRotation via SignByCredential MUST authorize).
	sigCred := tka.NodeKeySignature{
		SigKind:        tka.SigCredential,
		KeyID:          k1Priv.KeyID(),
		WrappingPubkey: cPriv.Public().Verifier(),
	}
	sigCred.Signature, err = k1Priv.SignNKS(sigCred.SigHash())
	if err != nil {
		return nil, err
	}
	if err := auth1.NodeKeyAuthorized(n1Pub, sigCred.Serialize()); err == nil {
		return nil, fmt.Errorf("credential unexpectedly authorized alone")
	}
	out.NKS = append(out.NKS, tkaNKSVec{
		Name:       "credential_alone",
		NodePubHex: out.Node1PubHex,
		CBORHex:    hexBytes(sigCred.Serialize()),
		SigHashHex: hex32(sigCred.SigHash()),
		SignedOK:   false,
	})

	cSeed := derive32("tka/cred")
	cRaw := ed25519.NewKeyFromSeed(cSeed[:])
	wrappedBytes, err := tka.SignByCredential(cRaw, &sigCred, n2Pub)
	if err != nil {
		return nil, err
	}
	if err := auth1.NodeKeyAuthorized(n2Pub, wrappedBytes); err != nil {
		return nil, fmt.Errorf("credential rotation verify: %w", err)
	}
	var sigCredRot tka.NodeKeySignature
	if err := sigCredRot.Unserialize(wrappedBytes); err != nil {
		return nil, err
	}
	out.NKS = append(out.NKS, tkaNKSVec{
		Name:       "credential_wrapped_rotation",
		NodePubHex: out.Node2PubHex,
		CBORHex:    hexBytes(wrappedBytes),
		SigHashHex: hex32(sigCredRot.SigHash()),
		SignedOK:   true,
	})
	_ = n3Bin

	// Fake key for tests only. Tailscale did not issue it, and the private key after
	// "--TL" derives from a public label. Secret scanners can ignore it.
	plainAK := "tskey-auth-tka-wrapped-test"
	wrappedAK := plainAK + "--TL" + base64.RawStdEncoding.EncodeToString(sigCred.Serialize()) + "-" + base64.RawStdEncoding.EncodeToString(cRaw)
	gotPlain, isW, gotSig, gotPriv := tka.DecodeWrappedAuthkey(wrappedAK, logger.Discard)
	if !isW || gotPlain != plainAK || gotSig == nil || !bytes.Equal(gotPriv, cRaw) {
		return nil, fmt.Errorf("DecodeWrappedAuthkey roundtrip failed")
	}
	out.WrappedAuthKeyPlain = plainAK
	out.WrappedAuthKey = wrappedAK
	out.WrappedNodeSigHex = hexBytes(wrappedBytes)

	// tailcfg JSON wire vectors.
	out.JSON = make(map[string]string)
	mustJSON := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		out.JSON[name] = string(b)
	}
	mustJSON("bootstrap_req", tailcfg.TKABootstrapRequest{
		Version: 119,
		NodeKey: n1Pub,
		Head:    headText,
	})
	mustJSON("bootstrap_resp", tailcfg.TKABootstrapResponse{
		GenesisAUM:        genesis.Serialize(),
		DisablementSecret: dsA5,
	})
	mustJSON("sync_offer_req", tailcfg.TKASyncOfferRequest{
		Version:   119,
		NodeKey:   n1Pub,
		Head:      headText,
		Ancestors: ancTexts,
	})
	mustJSON("sync_offer_resp", tailcfg.TKASyncOfferResponse{
		Head:        headText,
		Ancestors:   ancTexts,
		MissingAUMs: []tkatype.MarshaledAUM{addAUMs[0].Serialize()},
	})
	mustJSON("sync_send_req", tailcfg.TKASyncSendRequest{
		Version:     119,
		NodeKey:     n1Pub,
		Head:        headText,
		MissingAUMs: []tkatype.MarshaledAUM{addAUMs[0].Serialize()},
		Interactive: true,
	})
	mustJSON("sync_send_resp", tailcfg.TKASyncSendResponse{Head: headText})
	mustJSON("submit_sig_req", tailcfg.TKASubmitSignatureRequest{
		Version:   119,
		NodeKey:   n1Pub,
		Signature: sigDirect.Serialize(),
	})
	mustJSON("init_begin_req", tailcfg.TKAInitBeginRequest{
		Version:    119,
		NodeKey:    n1Pub,
		GenesisAUM: genesis.Serialize(),
	})
	mustJSON("init_begin_resp", tailcfg.TKAInitBeginResponse{
		NeedSignatures: []tailcfg.TKASignInfo{{
			NodeID:         tailcfg.NodeID(7),
			NodePublic:     n1Pub,
			RotationPubkey: rPriv.Public().Verifier(),
		}},
	})
	mustJSON("init_finish_req", tailcfg.TKAInitFinishRequest{
		Version:            119,
		NodeKey:            n1Pub,
		Signatures:         map[tailcfg.NodeID]tkatype.MarshaledSignature{7: sigDirect.Serialize()},
		SupportDisablement: ds123,
	})
	mustJSON("disable_req", tailcfg.TKADisableRequest{
		Version:           119,
		NodeKey:           n1Pub,
		Head:              headText,
		DisablementSecret: dsA5,
	})
	return out, nil
}
