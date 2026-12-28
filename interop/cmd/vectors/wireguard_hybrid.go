// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// ML-KEM-768 and hybrid Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s
// vectors validated against crypto/mlkem and real github.com/tailscale/wireguard-go
// devices configured with hybrid=true.

package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	wgHybridNoiseConstruction = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s"
	wgHybridInitiationSize    = 148 + mlkem.EncapsulationKeySize768 + 16
	wgHybridResponseSize      = 92 + mlkem.CiphertextSize768 + 16
)

var (
	wgHybridInitialChainKey [32]byte
	wgHybridInitialHash     [32]byte
	wgOneNonce              [12]byte
)

func init() {
	wgHybridInitialChainKey = blake2s.Sum256([]byte(wgHybridNoiseConstruction))
	wgHybridInitialHash = wgMixHash(wgHybridInitialChainKey, []byte(wgIdentifier))
	wgOneNonce[4] = 1
}

type wgHybridInitState struct {
	hash, ck       [32]byte
	initStaticPriv [32]byte
	initStaticPub  [32]byte
	initEphPriv    [32]byte
	initKEMDK      *mlkem.DecapsulationKey768
	respStaticPub  [32]byte
	psk            [32]byte
	senderIndex    uint32
}

type wgHybridRespState struct {
	hash, ck        [32]byte
	respStaticPriv  [32]byte
	respStaticPub   [32]byte
	remoteStaticPub [32]byte
	remoteEphPub    [32]byte
	remoteKEM       *mlkem.EncapsulationKey768
	remoteIndex     uint32
	psk             [32]byte
}

func wgHybridBuildInitiation(
	initStaticPriv, initEphPriv, respStaticPub, psk [32]byte,
	kemSeed []byte,
	senderIndex uint32,
	timestamp [12]byte,
) ([]byte, *wgHybridInitState, error) {
	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		return nil, nil, err
	}
	initStaticPub := wgPublicFromPrivate(initStaticPriv)
	initEphPub := wgPublicFromPrivate(initEphPriv)
	h := wgHybridInitialHash
	ck := wgHybridInitialChainKey
	h = wgMixHash(h, respStaticPub[:])
	ck = wgKDF1(ck[:], initEphPub[:])
	h = wgMixHash(h, initEphPub[:])
	ss := wgDH(initEphPriv, respStaticPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)
	ctKEM := aead.Seal(nil, wgZeroNonce[:], dk.EncapsulationKey().Bytes(), h[:])
	h = wgMixHash(h, ctKEM)
	ctStatic := aead.Seal(nil, wgOneNonce[:], initStaticPub[:], h[:])
	h = wgMixHash(h, ctStatic)
	ssStatic := wgDH(initStaticPriv, respStaticPub)
	ck, key = wgKDF2(ck[:], ssStatic[:])
	aead = wgChacha(key)
	ctTimestamp := aead.Seal(nil, wgZeroNonce[:], timestamp[:], h[:])
	h = wgMixHash(h, ctTimestamp)

	msg := make([]byte, wgHybridInitiationSize)
	binary.LittleEndian.PutUint32(msg[0:4], wgMsgInitiation)
	binary.LittleEndian.PutUint32(msg[4:8], senderIndex)
	copy(msg[8:40], initEphPub[:])
	off := 40
	copy(msg[off:off+len(ctKEM)], ctKEM)
	off += len(ctKEM)
	copy(msg[off:off+len(ctStatic)], ctStatic)
	off += len(ctStatic)
	copy(msg[off:off+len(ctTimestamp)], ctTimestamp)
	off += len(ctTimestamp)
	mac1Key := wgMAC1Key(respStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:off])
	copy(msg[off:off+16], mac1[:])

	st := &wgHybridInitState{
		hash:           h,
		ck:             ck,
		initStaticPriv: initStaticPriv,
		initStaticPub:  initStaticPub,
		initEphPriv:    initEphPriv,
		initKEMDK:      dk,
		respStaticPub:  respStaticPub,
		psk:            psk,
		senderIndex:    senderIndex,
	}
	return msg, st, nil
}

func wgHybridConsumeInitiation(msg []byte, respStaticPriv, respStaticPub, psk [32]byte) (*wgHybridRespState, error) {
	if len(msg) != wgHybridInitiationSize {
		return nil, fmt.Errorf("hybrid initiation length %d, want %d", len(msg), wgHybridInitiationSize)
	}
	if binary.LittleEndian.Uint32(msg[0:4])&0x7fffffff != wgMsgInitiation {
		return nil, errors.New("not an initiation")
	}
	smac2 := len(msg) - 16
	smac1 := smac2 - 16
	mac1Key := wgMAC1Key(respStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:smac1])
	if subtle.ConstantTimeCompare(mac1[:], msg[smac1:smac2]) != 1 {
		return nil, errors.New("bad hybrid initiation mac1")
	}
	sender := binary.LittleEndian.Uint32(msg[4:8])
	var ephPub [32]byte
	copy(ephPub[:], msg[8:40])
	h := wgMixHash(wgHybridInitialHash, respStaticPub[:])
	ck := wgKDF1(wgHybridInitialChainKey[:], ephPub[:])
	h = wgMixHash(h, ephPub[:])
	ss := wgDH(respStaticPriv, ephPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)

	off := 40
	kemEnd := off + mlkem.EncapsulationKeySize768 + 16
	ptKEM, err := aead.Open(nil, wgZeroNonce[:], msg[off:kemEnd], h[:])
	if err != nil {
		return nil, errors.New("hybrid initiation kem decrypt failed")
	}
	remoteKEM, err := mlkem.NewEncapsulationKey768(ptKEM)
	if err != nil {
		return nil, fmt.Errorf("hybrid initiation kem parse failed: %w", err)
	}
	h = wgMixHash(h, msg[off:kemEnd])
	off = kemEnd

	staticEnd := off + 48
	ptStatic, err := aead.Open(nil, wgOneNonce[:], msg[off:staticEnd], h[:])
	if err != nil || len(ptStatic) != 32 {
		return nil, errors.New("hybrid initiation static decrypt failed")
	}
	h = wgMixHash(h, msg[off:staticEnd])
	off = staticEnd
	var remoteStatic [32]byte
	copy(remoteStatic[:], ptStatic)

	ssStatic := wgDH(respStaticPriv, remoteStatic)
	ck, key = wgKDF2(ck[:], ssStatic[:])
	aead = wgChacha(key)
	tsEnd := off + 28
	timestamp, err := aead.Open(nil, wgZeroNonce[:], msg[off:tsEnd], h[:])
	if err != nil || len(timestamp) != 12 {
		return nil, errors.New("hybrid initiation timestamp decrypt failed")
	}
	h = wgMixHash(h, msg[off:tsEnd])

	return &wgHybridRespState{
		hash:            h,
		ck:              ck,
		respStaticPriv:  respStaticPriv,
		respStaticPub:   respStaticPub,
		remoteStaticPub: remoteStatic,
		remoteEphPub:    ephPub,
		remoteKEM:       remoteKEM,
		remoteIndex:     sender,
		psk:             psk,
	}, nil
}

func wgHybridBuildResponse(st *wgHybridRespState, respEphPriv [32]byte, kemM [32]byte, respSenderIndex uint32) (msg []byte, keys wgSessionKeys, hash [32]byte, err error) {
	respEphPub := wgPublicFromPrivate(respEphPriv)
	h := wgMixHash(st.hash, respEphPub[:])
	ck := wgKDF1(st.ck[:], respEphPub[:])
	ss := wgDH(respEphPriv, st.remoteEphPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)
	kemSS, kemCT, err := mlkemtest.Encapsulate768(st.remoteKEM, kemM[:])
	if err != nil {
		return nil, wgSessionKeys{}, [32]byte{}, err
	}
	ctKEM := aead.Seal(nil, wgZeroNonce[:], kemCT, h[:])
	h = wgMixHash(h, ctKEM)
	ck = wgKDF1(ck[:], kemSS)

	ss2 := wgDH(respEphPriv, st.remoteStaticPub)
	ck = wgKDF1(ck[:], ss2[:])
	ck, tau, key := wgKDF3(ck[:], st.psk[:])
	h = wgMixHash(h, tau[:])
	aead = wgChacha(key)
	empty := aead.Seal(nil, wgZeroNonce[:], nil, h[:])
	h = wgMixHash(h, empty)

	msg = make([]byte, wgHybridResponseSize)
	binary.LittleEndian.PutUint32(msg[0:4], wgMsgResponse)
	binary.LittleEndian.PutUint32(msg[4:8], respSenderIndex)
	binary.LittleEndian.PutUint32(msg[8:12], st.remoteIndex)
	copy(msg[12:44], respEphPub[:])
	off := 44
	copy(msg[off:off+len(ctKEM)], ctKEM)
	off += len(ctKEM)
	copy(msg[off:off+len(empty)], empty)
	off += len(empty)
	mac1Key := wgMAC1Key(st.remoteStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:off])
	copy(msg[off:off+16], mac1[:])

	recvKey, sendKey := wgKDF2(ck[:], nil)
	keys = wgSessionKeys{sendKey: sendKey, recvKey: recvKey}
	return msg, keys, h, nil
}

func wgHybridConsumeResponse(st *wgHybridInitState, msg []byte) (wgSessionKeys, uint32, [32]byte, error) {
	var keys wgSessionKeys
	if len(msg) != wgHybridResponseSize {
		return keys, 0, [32]byte{}, fmt.Errorf("hybrid response length %d, want %d", len(msg), wgHybridResponseSize)
	}
	if binary.LittleEndian.Uint32(msg[0:4])&0x7fffffff != wgMsgResponse {
		return keys, 0, [32]byte{}, errors.New("not a response")
	}
	smac2 := len(msg) - 16
	smac1 := smac2 - 16
	mac1Key := wgMAC1Key(st.initStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:smac1])
	if subtle.ConstantTimeCompare(mac1[:], msg[smac1:smac2]) != 1 {
		return keys, 0, [32]byte{}, errors.New("bad hybrid response mac1")
	}
	receiver := binary.LittleEndian.Uint32(msg[8:12])
	if receiver != st.senderIndex {
		return keys, 0, [32]byte{}, fmt.Errorf("response receiver %d, want %d", receiver, st.senderIndex)
	}
	sender := binary.LittleEndian.Uint32(msg[4:8])
	var ephPub [32]byte
	copy(ephPub[:], msg[12:44])
	h := wgMixHash(st.hash, ephPub[:])
	ck := wgKDF1(st.ck[:], ephPub[:])
	ss := wgDH(st.initEphPriv, ephPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)

	off := 44
	kemEnd := off + mlkem.CiphertextSize768 + 16
	ct, err := aead.Open(nil, wgZeroNonce[:], msg[off:kemEnd], h[:])
	if err != nil {
		return keys, 0, [32]byte{}, errors.New("hybrid response kem decrypt failed")
	}
	h = wgMixHash(h, msg[off:kemEnd])
	off = kemEnd
	kemSS, err := st.initKEMDK.Decapsulate(ct)
	if err != nil {
		return keys, 0, [32]byte{}, fmt.Errorf("hybrid response kem decaps failed: %w", err)
	}
	ck = wgKDF1(ck[:], kemSS)

	ss2 := wgDH(st.initStaticPriv, ephPub)
	ck = wgKDF1(ck[:], ss2[:])
	ck, tau, key := wgKDF3(ck[:], st.psk[:])
	h = wgMixHash(h, tau[:])
	aead = wgChacha(key)
	emptyEnd := off + 16
	if _, err := aead.Open(nil, wgZeroNonce[:], msg[off:emptyEnd], h[:]); err != nil {
		return keys, 0, [32]byte{}, errors.New("hybrid response empty decrypt failed")
	}
	h = wgMixHash(h, msg[off:emptyEnd])
	sendKey, recvKey := wgKDF2(ck[:], nil)
	keys = wgSessionKeys{sendKey: sendKey, recvKey: recvKey}
	return keys, sender, h, nil
}

func wgNewHybridDevice(privRaw, peerPubRaw, psk [32]byte) (*device.Device, *wgFakeBind, *tuntest.ChannelTUN, error) {
	tunDev := tuntest.NewChannelTUN()
	bind := newWGFakeBind()
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if os.Getenv("WG_DEBUG") != "" {
		logger = &device.Logger{
			Verbosef: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wgh v: "+f+"\n", a...) },
			Errorf:   func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wgh e: "+f+"\n", a...) },
		}
	}
	dev := device.NewDevice(tunDev.TUN(), bind, logger)
	cfg := "replace_peers=true\n"
	cfg += "private_key=" + hex.EncodeToString(privRaw[:]) + "\n"
	cfg += "listen_port=0\n"
	cfg += "public_key=" + hex.EncodeToString(peerPubRaw[:]) + "\n"
	cfg += "hybrid=true\n"
	if psk != ([32]byte{}) {
		cfg += "preshared_key=" + hex.EncodeToString(psk[:]) + "\n"
	}
	cfg += "allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"
	cfg += "endpoint=127.0.0.1:10000\n"
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wgh IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wgh Up: %w", err)
	}
	return dev, bind, tunDev, nil
}

func validateHybridWireguardWithGo(
	initStaticPriv, respStaticPriv, initEphPriv, respEphPriv, psk [32]byte,
	kemSeed []byte,
	kemM [32]byte,
	initMsg, respMsg []byte,
	initKeys, respKeys wgSessionKeys,
	initSender, respSender uint32,
	timestamp [12]byte,
) error {
	initStaticPub := wgPublicFromPrivate(initStaticPriv)
	respStaticPub := wgPublicFromPrivate(respStaticPriv)

	// Case A: real wireguard-go responder (hybrid=true) consumes our deterministic 1348 B initiation.
	{
		dev, bind, tunDev, err := wgNewHybridDevice(respStaticPriv, initStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseA: %w", err)
		}
		defer dev.Close()
		bind.recvCh <- append([]byte(nil), initMsg...)
		realResp, err := wgReadSentType(bind, wgMsgResponse, 5*time.Second)
		if err != nil {
			return fmt.Errorf("caseA: %w", err)
		}
		if len(realResp) != wgHybridResponseSize {
			return fmt.Errorf("caseA: real hybrid response len %d, want %d", len(realResp), wgHybridResponseSize)
		}
		realSender := binary.LittleEndian.Uint32(realResp[4:8])
		if binary.LittleEndian.Uint32(realResp[8:12]) != initSender {
			return fmt.Errorf("caseA: real response receiver = %d, want %d", binary.LittleEndian.Uint32(realResp[8:12]), initSender)
		}
		_, initState, err := wgHybridBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, kemSeed, initSender, timestamp)
		if err != nil {
			return fmt.Errorf("caseA: rebuild init state: %w", err)
		}
		realInitKeys, _, _, err := wgHybridConsumeResponse(initState, realResp)
		if err != nil {
			return fmt.Errorf("caseA: consume real hybrid response: %w", err)
		}
		pkt := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("hyb-a45!"))
		transport := wgBuildTransport(realInitKeys.sendKey, realSender, 0, wgPadTo16(pkt))
		bind.recvCh <- transport
		select {
		case got := <-tunDev.Inbound:
			if !bytes.Equal(got, pkt) {
				return fmt.Errorf("caseA: real device delivered %x, want %x", got, pkt)
			}
		case <-time.After(5 * time.Second):
			return errors.New("caseA: timed out waiting for real device to deliver transport packet")
		}
	}

	// Case B: real wireguard-go initiator (hybrid=true) sends a 1348 B initiation.
	{
		dev, bind, tunDev, err := wgNewHybridDevice(initStaticPriv, respStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseB: %w", err)
		}
		defer dev.Close()
		outPkt := wgIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, []byte("hyb-b45!"))
		go func() {
			select {
			case tunDev.Outbound <- outPkt:
			case <-time.After(5 * time.Second):
			}
		}()
		realInit, err := wgReadSentType(bind, wgMsgInitiation, 5*time.Second)
		if err != nil {
			return fmt.Errorf("caseB: %w", err)
		}
		if len(realInit) != wgHybridInitiationSize {
			return fmt.Errorf("caseB: real hybrid initiation len %d, want %d", len(realInit), wgHybridInitiationSize)
		}
		respState, err := wgHybridConsumeInitiation(realInit, respStaticPriv, respStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseB: consume real hybrid initiation: %w", err)
		}
		ourResp, respKeysB, _, err := wgHybridBuildResponse(respState, respEphPriv, kemM, respSender)
		if err != nil {
			return fmt.Errorf("caseB: build hybrid response: %w", err)
		}
		realInitSender := binary.LittleEndian.Uint32(realInit[4:8])
		bind.recvCh <- ourResp
		if _, err := wgReadSentTransport(bind, respKeysB.recvKey, outPkt, 5*time.Second); err != nil {
			return fmt.Errorf("caseB: %w", err)
		}
		inPkt := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("hb->a45!"))
		transport := wgBuildTransport(respKeysB.sendKey, realInitSender, 0, wgPadTo16(inPkt))
		bind.recvCh <- transport
		select {
		case got := <-tunDev.Inbound:
			if !bytes.Equal(got, inPkt) {
				return fmt.Errorf("caseB: real device delivered %x, want %x", got, inPkt)
			}
		case <-time.After(5 * time.Second):
			return errors.New("caseB: timed out waiting for real device to deliver our transport packet")
		}
	}

	// Self-check vector transcript consistency.
	respState, err := wgHybridConsumeInitiation(initMsg, respStaticPriv, respStaticPub, psk)
	if err != nil {
		return fmt.Errorf("self consume initiation: %w", err)
	}
	ourResp, respKeys2, _, err := wgHybridBuildResponse(respState, respEphPriv, kemM, respSender)
	if err != nil {
		return fmt.Errorf("self build response: %w", err)
	}
	if !bytes.Equal(ourResp, respMsg) {
		return errors.New("self hybrid response differs from vector response")
	}
	_, initState, err := wgHybridBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, kemSeed, initSender, timestamp)
	if err != nil {
		return fmt.Errorf("self build initiation: %w", err)
	}
	initKeys2, _, _, err := wgHybridConsumeResponse(initState, respMsg)
	if err != nil {
		return fmt.Errorf("self consume response: %w", err)
	}
	if initKeys2 != initKeys || respKeys2 != respKeys {
		return errors.New("self hybrid session keys mismatch")
	}
	_ = netip.Addr{}
	return nil
}

type mlkem768Vector struct {
	Name              string `json:"name"`
	SeedHex           string `json:"seed_hex"`
	EKSHA256Hex       string `json:"ek_sha256_hex"`
	EKHex             string `json:"ek_hex"`
	MHex              string `json:"m_hex"`
	CTHex             string `json:"ct_hex"`
	SSHex             string `json:"ss_hex"`
	BadCTHex          string `json:"bad_ct_hex"`
	ImplicitRejectHex string `json:"implicit_reject_ss_hex"`
}

type wgHybridCaseVector struct {
	Name                         string              `json:"name"`
	PSKHex                       string              `json:"psk_hex"`
	InitiatorStaticPrivateHex    string              `json:"initiator_static_private_hex"`
	InitiatorStaticPublicHex     string              `json:"initiator_static_public_hex"`
	ResponderStaticPrivateHex    string              `json:"responder_static_private_hex"`
	ResponderStaticPublicHex     string              `json:"responder_static_public_hex"`
	InitiatorEphemeralPrivateHex string              `json:"initiator_ephemeral_private_hex"`
	InitiatorEphemeralPublicHex  string              `json:"initiator_ephemeral_public_hex"`
	ResponderEphemeralPrivateHex string              `json:"responder_ephemeral_private_hex"`
	ResponderEphemeralPublicHex  string              `json:"responder_ephemeral_public_hex"`
	InitiatorKEMSeedHex          string              `json:"initiator_kem_seed_hex"`
	ResponderKEMMHex             string              `json:"responder_kem_m_hex"`
	InitiatorSenderIndex         uint32              `json:"initiator_sender_index"`
	ResponderSenderIndex         uint32              `json:"responder_sender_index"`
	TimestampUnixSeconds         int64               `json:"timestamp_unix_seconds"`
	TimestampNanoseconds         uint32              `json:"timestamp_nanoseconds"`
	TimestampHex                 string              `json:"timestamp_hex"`
	InitiationHex                string              `json:"initiation_hex"`
	ResponseHex                  string              `json:"response_hex"`
	HandshakeHashHex             string              `json:"handshake_hash_hex"`
	InitiatorSendKeyHex          string              `json:"initiator_send_key_hex"`
	InitiatorRecvKeyHex          string              `json:"initiator_recv_key_hex"`
	ResponderSendKeyHex          string              `json:"responder_send_key_hex"`
	ResponderRecvKeyHex          string              `json:"responder_recv_key_hex"`
	Cookie                       wgCookieVector      `json:"cookie_reply"`
	Transports                   []wgTransportVector `json:"transports"`
}

type wireguardHybridFile struct {
	Construction string               `json:"construction"`
	Identifier   string               `json:"identifier"`
	MLKEM768     []mlkem768Vector     `json:"mlkem768"`
	Cases        []wgHybridCaseVector `json:"cases"`
}

func derive64(label string) []byte {
	d := derive32(label + "/d")
	z := derive32(label + "/z")
	out := make([]byte, 64)
	copy(out[0:32], d[:])
	copy(out[32:64], z[:])
	return out
}

func genWireguardHybrid() (any, error) {
	out := wireguardHybridFile{
		Construction: wgHybridNoiseConstruction,
		Identifier:   wgIdentifier,
	}

	// Deterministic Go crypto/mlkem vectors.
	for _, name := range []string{"kat_0", "kat_1"} {
		seed := derive64("mlkem768/" + name + "/seed")
		m := derive32("mlkem768/" + name + "/m")
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		ek := dk.EncapsulationKey()
		ekBytes := ek.Bytes()
		ekHash := sha256.Sum256(ekBytes)
		ss, ct, err := mlkemtest.Encapsulate768(ek, m[:])
		if err != nil {
			return nil, err
		}
		gotSS, err := dk.Decapsulate(ct)
		if err != nil || !bytes.Equal(gotSS, ss) {
			return nil, fmt.Errorf("mlkem768 %s roundtrip failed: %v", name, err)
		}
		badCT := append([]byte(nil), ct...)
		badCT[0] ^= 0x01
		rejSS, err := dk.Decapsulate(badCT)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(rejSS, ss) {
			return nil, fmt.Errorf("mlkem768 %s bad ciphertext did not reject", name)
		}
		out.MLKEM768 = append(out.MLKEM768, mlkem768Vector{
			Name:              name,
			SeedHex:           hexBytes(seed),
			EKSHA256Hex:       hex32(ekHash),
			EKHex:             hexBytes(ekBytes),
			MHex:              hex32(m),
			CTHex:             hexBytes(ct),
			SSHex:             hexBytes(ss),
			BadCTHex:          hexBytes(badCT),
			ImplicitRejectHex: hexBytes(rejSS),
		})
	}

	timestamp := wgMakeTimestamp(1735689600, 0x12000000)
	for _, name := range []string{"no_psk", "with_psk"} {
		var psk [32]byte
		if name == "with_psk" {
			psk = derive32("wireguard-hybrid/psk")
		}
		initStaticPriv := clamp25519(derive32("wireguard-hybrid/" + name + "/initiator-static"))
		respStaticPriv := clamp25519(derive32("wireguard-hybrid/" + name + "/responder-static"))
		initEphPriv := clamp25519(derive32("wireguard-hybrid/" + name + "/initiator-ephemeral"))
		respEphPriv := clamp25519(derive32("wireguard-hybrid/" + name + "/responder-ephemeral"))
		kemSeed := derive64("wireguard-hybrid/" + name + "/initiator-kem")
		kemM := derive32("wireguard-hybrid/" + name + "/responder-kem-m")

		initStaticPub := wgPublicFromPrivate(initStaticPriv)
		respStaticPub := wgPublicFromPrivate(respStaticPriv)
		initEphPub := wgPublicFromPrivate(initEphPriv)
		respEphPub := wgPublicFromPrivate(respEphPriv)
		const initSender = uint32(0x11223344)
		const respSender = uint32(0x55667788)

		initMsg, initState, err := wgHybridBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, kemSeed, initSender, timestamp)
		if err != nil {
			return nil, err
		}
		respState, err := wgHybridConsumeInitiation(initMsg, respStaticPriv, respStaticPub, psk)
		if err != nil {
			return nil, fmt.Errorf("%s: consume own hybrid initiation: %w", name, err)
		}
		respMsg, respKeys, respHash, err := wgHybridBuildResponse(respState, respEphPriv, kemM, respSender)
		if err != nil {
			return nil, err
		}
		initKeys, gotRespSender, initHash, err := wgHybridConsumeResponse(initState, respMsg)
		if err != nil {
			return nil, fmt.Errorf("%s: consume own hybrid response: %w", name, err)
		}
		if gotRespSender != respSender || initHash != respHash {
			return nil, fmt.Errorf("%s: hybrid response sender/hash mismatch", name)
		}
		if initKeys.sendKey != respKeys.recvKey || initKeys.recvKey != respKeys.sendKey {
			return nil, fmt.Errorf("%s: hybrid session keys mismatch", name)
		}

		pktA0 := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("wg-hybrid-tr-0!"))
		pktA1 := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("wg-hybrid-tr-1!"))
		pktB0 := wgIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, []byte("wg-hybrid-tr-2!"))
		transports := []struct {
			dir     string
			counter uint64
			recvIdx uint32
			key     [32]byte
			verify  [32]byte
			pkt     []byte
		}{
			{"initiator_to_responder", 0, respSender, initKeys.sendKey, respKeys.recvKey, pktA0},
			{"initiator_to_responder", 1, respSender, initKeys.sendKey, respKeys.recvKey, pktA1},
			{"responder_to_initiator", 0, initSender, respKeys.sendKey, initKeys.recvKey, pktB0},
		}
		var tvs []wgTransportVector
		for _, tr := range transports {
			padded := wgPadTo16(tr.pkt)
			msg := wgBuildTransport(tr.key, tr.recvIdx, tr.counter, padded)
			gotCounter, gotRecv, pt, err := wgOpenTransport(tr.verify, msg)
			if err != nil || gotCounter != tr.counter || gotRecv != tr.recvIdx || !bytes.Equal(pt, padded) {
				return nil, fmt.Errorf("%s: hybrid transport self-check failed: %v", name, err)
			}
			tvs = append(tvs, wgTransportVector{
				Direction:          tr.dir,
				Counter:            tr.counter,
				ReceiverIndex:      tr.recvIdx,
				IPPacketHex:        hexBytes(tr.pkt),
				PaddedPlaintextHex: hexBytes(padded),
				MessageHex:         hexBytes(msg),
			})
		}

		// Cookie reply on the 1348-byte hybrid initiation.
		srcBytes := []byte("127.0.0.1:41641")
		cookieSecret := derive32("wireguard-hybrid/" + name + "/cookie-secret")
		cookie := wgMAC128(cookieSecret[:], srcBytes)
		xnonceRaw := derive32("wireguard-hybrid/" + name + "/cookie-xnonce")
		var xnonce [24]byte
		copy(xnonce[:], xnonceRaw[:24])
		cookieKey := wgCookieKey(respStaticPub)
		xaead, err := chacha20poly1305.NewX(cookieKey[:])
		if err != nil {
			return nil, err
		}
		smac2 := len(initMsg) - 16
		smac1 := smac2 - 16
		mac1 := initMsg[smac1:smac2]
		sealedCookie := xaead.Seal(nil, xnonce[:], cookie[:], mac1)
		reply := make([]byte, 64)
		binary.LittleEndian.PutUint32(reply[0:4], wgMsgCookieReply)
		binary.LittleEndian.PutUint32(reply[4:8], initSender)
		copy(reply[8:32], xnonce[:])
		copy(reply[32:64], sealedCookie)
		if gotCookie, err := xaead.Open(nil, xnonce[:], reply[32:64], mac1); err != nil || !bytes.Equal(gotCookie, cookie[:]) {
			return nil, fmt.Errorf("%s: hybrid cookie reply self-check failed: %v", name, err)
		}
		mac2 := wgMAC128(cookie[:], initMsg[:smac2])
		initWithCookie := append([]byte(nil), initMsg...)
		copy(initWithCookie[smac2:], mac2[:])

		if err := validateHybridWireguardWithGo(
			initStaticPriv, respStaticPriv, initEphPriv, respEphPriv, psk,
			kemSeed, kemM, initMsg, respMsg, initKeys, respKeys,
			initSender, respSender, timestamp,
		); err != nil {
			return nil, fmt.Errorf("%s: validate hybrid against wireguard-go: %w", name, err)
		}

		out.Cases = append(out.Cases, wgHybridCaseVector{
			Name:                         name,
			PSKHex:                       hex32(psk),
			InitiatorStaticPrivateHex:    hex32(initStaticPriv),
			InitiatorStaticPublicHex:     hex32(initStaticPub),
			ResponderStaticPrivateHex:    hex32(respStaticPriv),
			ResponderStaticPublicHex:     hex32(respStaticPub),
			InitiatorEphemeralPrivateHex: hex32(initEphPriv),
			InitiatorEphemeralPublicHex:  hex32(initEphPub),
			ResponderEphemeralPrivateHex: hex32(respEphPriv),
			ResponderEphemeralPublicHex:  hex32(respEphPub),
			InitiatorKEMSeedHex:          hexBytes(kemSeed),
			ResponderKEMMHex:             hex32(kemM),
			InitiatorSenderIndex:         initSender,
			ResponderSenderIndex:         respSender,
			TimestampUnixSeconds:         1735689600,
			TimestampNanoseconds:         0x12000000,
			TimestampHex:                 hexBytes(timestamp[:]),
			InitiationHex:                hexBytes(initMsg),
			ResponseHex:                  hexBytes(respMsg),
			HandshakeHashHex:             hex32(initHash),
			InitiatorSendKeyHex:          hex32(initKeys.sendKey),
			InitiatorRecvKeyHex:          hex32(initKeys.recvKey),
			ResponderSendKeyHex:          hex32(respKeys.sendKey),
			ResponderRecvKeyHex:          hex32(respKeys.recvKey),
			Cookie: wgCookieVector{
				SrcBytesHex:             hexBytes(srcBytes),
				CookieSecretHex:         hex32(cookieSecret),
				CookieHex:               hexBytes(cookie[:]),
				XNonceHex:               hexBytes(xnonce[:]),
				Mac1Hex:                 hexBytes(mac1),
				ReplyToReceiverIndex:    initSender,
				ReplyHex:                hexBytes(reply),
				Mac2Hex:                 hexBytes(mac2[:]),
				InitiationWithCookieHex: hexBytes(initWithCookie),
			},
			Transports: tvs,
		})
	}
	return out, nil
}
