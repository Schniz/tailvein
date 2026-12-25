// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// WireGuard handshake second implementation for vectors. Ephemerals and
// timestamps are not injectable in wireguard-go, so this file implements
// Noise_IKpsk2 with fixed keys and validates the messages against the real
// github.com/tailscale/wireguard-go device in both directions, with and
// without a pre-shared key.

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	wgNoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier        = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1         = "mac1----"
	wgLabelCookie       = "cookie--"
	wgMsgInitiation     = 1
	wgMsgResponse       = 2
	wgMsgCookieReply    = 3
	wgMsgTransport      = 4
)

var (
	wgInitialChainKey [32]byte
	wgInitialHash     [32]byte
	wgZeroNonce       [12]byte
)

func init() {
	wgInitialChainKey = blake2s.Sum256([]byte(wgNoiseConstruction))
	wgInitialHash = wgMixHash(wgInitialChainKey, []byte(wgIdentifier))
}

func wgHMAC1(key, in []byte) [32]byte {
	mac := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	mac.Write(in)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

func wgHMAC2(key, in0, in1 []byte) [32]byte {
	mac := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	mac.Write(in0)
	mac.Write(in1)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

func wgKDF1(key, input []byte) [32]byte {
	t0 := wgHMAC1(key, input)
	return wgHMAC1(t0[:], []byte{1})
}

func wgKDF2(key, input []byte) (t0, t1 [32]byte) {
	prk := wgHMAC1(key, input)
	t0 = wgHMAC1(prk[:], []byte{1})
	t1 = wgHMAC2(prk[:], t0[:], []byte{2})
	return
}

func wgKDF3(key, input []byte) (t0, t1, t2 [32]byte) {
	prk := wgHMAC1(key, input)
	t0 = wgHMAC1(prk[:], []byte{1})
	t1 = wgHMAC2(prk[:], t0[:], []byte{2})
	t2 = wgHMAC2(prk[:], t1[:], []byte{3})
	return
}

func wgMixHash(h [32]byte, data []byte) [32]byte {
	hh, _ := blake2s.New256(nil)
	hh.Write(h[:])
	hh.Write(data)
	var out [32]byte
	hh.Sum(out[:0])
	return out
}

func wgDH(priv, pub [32]byte) [32]byte {
	var ss [32]byte
	curve25519.ScalarMult(&ss, &priv, &pub)
	return ss
}

func wgChacha(key [32]byte) interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
} {
	a, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic(err)
	}
	return a
}

func wgMAC128(key, msg []byte) [16]byte {
	mac, _ := blake2s.New128(key)
	mac.Write(msg)
	var out [16]byte
	mac.Sum(out[:0])
	return out
}

func wgMAC1Key(pub [32]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(wgLabelMAC1))
	h.Write(pub[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func wgCookieKey(pub [32]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(wgLabelCookie))
	h.Write(pub[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func wgPublicFromPrivate(priv [32]byte) [32]byte {
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	return pub
}

type wgInitState struct {
	hash, ck       [32]byte
	initStaticPriv [32]byte
	initStaticPub  [32]byte
	initEphPriv    [32]byte
	respStaticPub  [32]byte
	psk            [32]byte
	senderIndex    uint32
}

type wgRespState struct {
	hash, ck        [32]byte
	respStaticPriv  [32]byte
	respStaticPub   [32]byte
	remoteStaticPub [32]byte
	remoteEphPub    [32]byte
	remoteIndex     uint32
	psk             [32]byte
}

func wgBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk [32]byte, senderIndex uint32, timestamp [12]byte) ([]byte, *wgInitState, error) {
	initStaticPub := wgPublicFromPrivate(initStaticPriv)
	initEphPub := wgPublicFromPrivate(initEphPriv)
	h := wgInitialHash
	ck := wgInitialChainKey
	h = wgMixHash(h, respStaticPub[:])
	ck = wgKDF1(ck[:], initEphPub[:])
	h = wgMixHash(h, initEphPub[:])
	ss := wgDH(initEphPriv, respStaticPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)
	ctStatic := aead.Seal(nil, wgZeroNonce[:], initStaticPub[:], h[:])
	h = wgMixHash(h, ctStatic)
	ssStatic := wgDH(initStaticPriv, respStaticPub)
	ck, key = wgKDF2(ck[:], ssStatic[:])
	aead = wgChacha(key)
	ctTimestamp := aead.Seal(nil, wgZeroNonce[:], timestamp[:], h[:])
	h = wgMixHash(h, ctTimestamp)

	msg := make([]byte, 148)
	binary.LittleEndian.PutUint32(msg[0:4], wgMsgInitiation)
	binary.LittleEndian.PutUint32(msg[4:8], senderIndex)
	copy(msg[8:40], initEphPub[:])
	copy(msg[40:88], ctStatic)
	copy(msg[88:116], ctTimestamp)
	mac1Key := wgMAC1Key(respStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:116])
	copy(msg[116:132], mac1[:])
	// msg[132:148] is mac2 = zeros without a cookie.
	st := &wgInitState{
		hash:           h,
		ck:             ck,
		initStaticPriv: initStaticPriv,
		initStaticPub:  initStaticPub,
		initEphPriv:    initEphPriv,
		respStaticPub:  respStaticPub,
		psk:            psk,
		senderIndex:    senderIndex,
	}
	return msg, st, nil
}

func wgConsumeInitiation(msg []byte, respStaticPriv, respStaticPub, psk [32]byte) (*wgRespState, error) {
	if len(msg) != 148 {
		return nil, fmt.Errorf("initiation length %d, want 148", len(msg))
	}
	if binary.LittleEndian.Uint32(msg[0:4]) != wgMsgInitiation {
		return nil, errors.New("not an initiation")
	}
	mac1Key := wgMAC1Key(respStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:116])
	if subtle.ConstantTimeCompare(mac1[:], msg[116:132]) != 1 {
		return nil, errors.New("bad initiation mac1")
	}
	sender := binary.LittleEndian.Uint32(msg[4:8])
	var ephPub [32]byte
	copy(ephPub[:], msg[8:40])
	h := wgMixHash(wgInitialHash, respStaticPub[:])
	ck := wgKDF1(wgInitialChainKey[:], ephPub[:])
	h = wgMixHash(h, ephPub[:])
	ss := wgDH(respStaticPriv, ephPub)
	ck, key := wgKDF2(ck[:], ss[:])
	aead := wgChacha(key)
	ptStatic, err := aead.Open(nil, wgZeroNonce[:], msg[40:88], h[:])
	if err != nil || len(ptStatic) != 32 {
		return nil, errors.New("initiation static decrypt failed")
	}
	h = wgMixHash(h, msg[40:88])
	var remoteStatic [32]byte
	copy(remoteStatic[:], ptStatic)
	ssStatic := wgDH(respStaticPriv, remoteStatic)
	ck, key = wgKDF2(ck[:], ssStatic[:])
	aead = wgChacha(key)
	timestamp, err := aead.Open(nil, wgZeroNonce[:], msg[88:116], h[:])
	if err != nil || len(timestamp) != 12 {
		return nil, errors.New("initiation timestamp decrypt failed")
	}
	h = wgMixHash(h, msg[88:116])
	return &wgRespState{
		hash:            h,
		ck:              ck,
		respStaticPriv:  respStaticPriv,
		respStaticPub:   respStaticPub,
		remoteStaticPub: remoteStatic,
		remoteEphPub:    ephPub,
		remoteIndex:     sender,
		psk:             psk,
	}, nil
}

type wgSessionKeys struct {
	sendKey [32]byte
	recvKey [32]byte
}

func wgBuildResponse(st *wgRespState, respEphPriv [32]byte, respSenderIndex uint32) (msg []byte, keys wgSessionKeys, hash [32]byte, err error) {
	respEphPub := wgPublicFromPrivate(respEphPriv)
	h := wgMixHash(st.hash, respEphPub[:])
	ck := wgKDF1(st.ck[:], respEphPub[:])
	ss := wgDH(respEphPriv, st.remoteEphPub)
	ck = wgKDF1(ck[:], ss[:])
	ss2 := wgDH(respEphPriv, st.remoteStaticPub)
	ck = wgKDF1(ck[:], ss2[:])
	ck, tau, key := wgKDF3(ck[:], st.psk[:])
	h = wgMixHash(h, tau[:])
	aead := wgChacha(key)
	empty := aead.Seal(nil, wgZeroNonce[:], nil, h[:])
	h = wgMixHash(h, empty)

	msg = make([]byte, 92)
	binary.LittleEndian.PutUint32(msg[0:4], wgMsgResponse)
	binary.LittleEndian.PutUint32(msg[4:8], respSenderIndex)
	binary.LittleEndian.PutUint32(msg[8:12], st.remoteIndex)
	copy(msg[12:44], respEphPub[:])
	copy(msg[44:60], empty)
	initStaticPub := st.remoteStaticPub
	mac1Key := wgMAC1Key(initStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:60])
	copy(msg[60:76], mac1[:])

	// Responder: KDF2(recvKey, sendKey, ck, nil).
	recvKey, sendKey := wgKDF2(ck[:], nil)
	keys = wgSessionKeys{sendKey: sendKey, recvKey: recvKey}
	return msg, keys, h, nil
}

func wgConsumeResponse(st *wgInitState, msg []byte) (wgSessionKeys, uint32, [32]byte, error) {
	var keys wgSessionKeys
	if len(msg) != 92 {
		return keys, 0, [32]byte{}, fmt.Errorf("response length %d, want 92", len(msg))
	}
	if binary.LittleEndian.Uint32(msg[0:4]) != wgMsgResponse {
		return keys, 0, [32]byte{}, errors.New("not a response")
	}
	mac1Key := wgMAC1Key(st.initStaticPub)
	mac1 := wgMAC128(mac1Key[:], msg[:60])
	if subtle.ConstantTimeCompare(mac1[:], msg[60:76]) != 1 {
		return keys, 0, [32]byte{}, errors.New("bad response mac1")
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
	ck = wgKDF1(ck[:], ss[:])
	ss2 := wgDH(st.initStaticPriv, ephPub)
	ck = wgKDF1(ck[:], ss2[:])
	ck, tau, key := wgKDF3(ck[:], st.psk[:])
	h = wgMixHash(h, tau[:])
	aead := wgChacha(key)
	if _, err := aead.Open(nil, wgZeroNonce[:], msg[44:60], h[:]); err != nil {
		return keys, 0, [32]byte{}, errors.New("response empty decrypt failed")
	}
	h = wgMixHash(h, msg[44:60])
	sendKey, recvKey := wgKDF2(ck[:], nil)
	keys = wgSessionKeys{sendKey: sendKey, recvKey: recvKey}
	return keys, sender, h, nil
}

func wgBuildTransport(sendKey [32]byte, receiverIndex uint32, counter uint64, paddedPlaintext []byte) []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	aead := wgChacha(sendKey)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], wgMsgTransport)
	binary.LittleEndian.PutUint32(hdr[4:8], receiverIndex)
	binary.LittleEndian.PutUint64(hdr[8:16], counter)
	return aead.Seal(hdr, nonce[:], paddedPlaintext, nil)
}

func wgOpenTransport(recvKey [32]byte, msg []byte) (counter uint64, receiver uint32, plaintext []byte, err error) {
	if len(msg) < 16+16 {
		return 0, 0, nil, errors.New("transport too short")
	}
	if binary.LittleEndian.Uint32(msg[0:4]) != wgMsgTransport {
		return 0, 0, nil, errors.New("not a transport message")
	}
	receiver = binary.LittleEndian.Uint32(msg[4:8])
	counter = binary.LittleEndian.Uint64(msg[8:16])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	aead := wgChacha(recvKey)
	pt, err := aead.Open(nil, nonce[:], msg[16:], nil)
	if err != nil {
		return 0, 0, nil, err
	}
	return counter, receiver, pt, nil
}

func wgMakeTimestamp(unixSec int64, nano uint32) [12]byte {
	var ts [12]byte
	const base = uint64(0x400000000000000a)
	binary.BigEndian.PutUint64(ts[0:8], base+uint64(unixSec))
	binary.BigEndian.PutUint32(ts[8:12], nano)
	return ts
}

// wgIPv4Packet builds a minimal valid IPv4 packet (20-byte header + payload).
func wgIPv4Packet(src, dst [4]byte, payload []byte) []byte {
	total := 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	copy(pkt[20:], payload)
	return pkt
}

func wgPadTo16(b []byte) []byte {
	if len(b)%16 == 0 {
		return b
	}
	out := make([]byte, (len(b)+15)&^15)
	copy(out, b)
	return out
}

// --- Real wireguard-go validation ---

type wgFakeEndpoint struct{ dst string }

func (e *wgFakeEndpoint) ClearSrc()           {}
func (e *wgFakeEndpoint) SrcToString() string { return "127.0.0.1:10000" }
func (e *wgFakeEndpoint) DstToString() string { return e.dst }
func (e *wgFakeEndpoint) DstToBytes() []byte  { return []byte(e.dst) }
func (e *wgFakeEndpoint) DstIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }
func (e *wgFakeEndpoint) SrcIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }

type wgFakeBind struct {
	mu     sync.Mutex
	recvCh chan []byte
	sentCh chan []byte
	closed chan struct{}
}

func newWGFakeBind() *wgFakeBind {
	return &wgFakeBind{
		recvCh: make(chan []byte, 8),
		sentCh: make(chan []byte, 64),
	}
}

func (b *wgFakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.closed = make(chan struct{})
	closed := b.closed
	b.mu.Unlock()
	recv := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case pkt := <-b.recvCh:
			n := copy(slab, pkt)
			packets[0].Offset = 0
			packets[0].Size = n
			packets[0].Endpoint = &wgFakeEndpoint{dst: "127.0.0.1:10000"}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, 10000, nil
}

func (b *wgFakeBind) Close() error {
	b.mu.Lock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	b.mu.Unlock()
	return nil
}

func (b *wgFakeBind) SetMark(mark uint32) error { return nil }

func (b *wgFakeBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	for _, buf := range bufs {
		cp := append([]byte(nil), buf[offset:]...)
		select {
		case b.sentCh <- cp:
		case <-closed:
			return net.ErrClosed
		}
	}
	return nil
}

func (b *wgFakeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return &wgFakeEndpoint{dst: s}, nil
}

func (b *wgFakeBind) BatchSize() int { return 1 }

func wgNewDevice(privRaw, peerPubRaw, psk [32]byte) (*device.Device, *wgFakeBind, *tuntest.ChannelTUN, error) {
	tunDev := tuntest.NewChannelTUN()
	bind := newWGFakeBind()
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if os.Getenv("WG_DEBUG") != "" {
		logger = &device.Logger{
			Verbosef: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wg v: "+f+"\n", a...) },
			Errorf:   func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wg e: "+f+"\n", a...) },
		}
	}
	dev := device.NewDevice(tunDev.TUN(), bind, logger)
	cfg := "replace_peers=true\n"
	cfg += "private_key=" + hex.EncodeToString(privRaw[:]) + "\n"
	cfg += "listen_port=0\n"
	cfg += "public_key=" + hex.EncodeToString(peerPubRaw[:]) + "\n"
	if psk != ([32]byte{}) {
		cfg += "preshared_key=" + hex.EncodeToString(psk[:]) + "\n"
	}
	cfg += "allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"
	cfg += "endpoint=127.0.0.1:10000\n"
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wg IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wg Up: %w", err)
	}
	return dev, bind, tunDev, nil
}

func wgReadSentType(b *wgFakeBind, wantType uint32, timeout time.Duration) ([]byte, error) {
	deadline := time.After(timeout)
	for {
		select {
		case frame := <-b.sentCh:
			if len(frame) >= 4 && binary.LittleEndian.Uint32(frame[0:4]) == wantType {
				return frame, nil
			}
			// Skip other frames (e.g. keepalives).
		case <-deadline:
			return nil, fmt.Errorf("timed out waiting for wireguard message type %d", wantType)
		}
	}
}

func wgReadSentTransport(b *wgFakeBind, recvKey [32]byte, wantPlaintext []byte, timeout time.Duration) ([]byte, error) {
	deadline := time.After(timeout)
	for {
		select {
		case frame := <-b.sentCh:
			if len(frame) < 4 || binary.LittleEndian.Uint32(frame[0:4]) != wgMsgTransport {
				continue
			}
			_, _, pt, err := wgOpenTransport(recvKey, frame)
			if err != nil {
				return nil, fmt.Errorf("decrypt real transport: %w", err)
			}
			if len(pt) == 0 {
				continue // keepalive
			}
			// Strip padding using the IP total length.
			if len(pt) >= 20 && pt[0]>>4 == 4 {
				l := int(binary.BigEndian.Uint16(pt[2:4]))
				if l <= len(pt) {
					pt = pt[:l]
				}
			}
			if wantPlaintext != nil && !bytes.Equal(pt, wantPlaintext) {
				return nil, fmt.Errorf("real transport plaintext = %x, want %x", pt, wantPlaintext)
			}
			return pt, nil
		case <-deadline:
			return nil, errors.New("timed out waiting for real wireguard transport message")
		}
	}
}

func validateWireguardWithGo(initStaticPriv, respStaticPriv, initEphPriv, respEphPriv, psk [32]byte, initMsg, respMsg []byte, initKeys, respKeys wgSessionKeys, initSender, respSender uint32) error {
	initStaticPub := wgPublicFromPrivate(initStaticPriv)
	respStaticPub := wgPublicFromPrivate(respStaticPriv)

	// Case A: real wireguard-go device acts as responder, consumes our
	// deterministic initiation, and receives our transport message.
	{
		dev, bind, tunDev, err := wgNewDevice(respStaticPriv, initStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseA: %w", err)
		}
		defer dev.Close()
		bind.recvCh <- append([]byte(nil), initMsg...)
		realResp, err := wgReadSentType(bind, wgMsgResponse, 5*time.Second)
		if err != nil {
			return fmt.Errorf("caseA: %w", err)
		}
		if len(realResp) != 92 {
			return fmt.Errorf("caseA: real response len %d", len(realResp))
		}
		// Parse the real response's random ephemeral and finish the handshake
		// with our initiator state.
		if binary.LittleEndian.Uint32(realResp[0:4]) != wgMsgResponse {
			return fmt.Errorf("caseA: real response type")
		}
		realSender := binary.LittleEndian.Uint32(realResp[4:8])
		if binary.LittleEndian.Uint32(realResp[8:12]) != initSender {
			return fmt.Errorf("caseA: real response receiver = %d, want %d", binary.LittleEndian.Uint32(realResp[8:12]), initSender)
		}
		// Build the initiator state by re-consuming our initiation with a
		// throwaway responder key, then use only the state fields needed for
		// ConsumeResponse. Simpler: consume our initiation on the responder
		// side is not enough (different hash chaining); rebuild initiator
		// state by calling wgBuildInitiation with the same inputs.
		_, initState, err := wgBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, initSender, wgMakeTimestamp(1735689600, 0x12000000))
		if err != nil {
			return fmt.Errorf("caseA: rebuild init state: %w", err)
		}
		realInitKeys, _, _, err := wgConsumeResponse(initState, realResp)
		if err != nil {
			return fmt.Errorf("caseA: consume real response: %w", err)
		}
		// Verify the real responder accepts our transport message.
		pkt := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("case-a45"))
		padded := wgPadTo16(pkt)
		transport := wgBuildTransport(realInitKeys.sendKey, realSender, 0, padded)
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

	// Case B: real wireguard-go device acts as initiator. It generates a
	// random initiation; our responder consumes it, replies with our
	// deterministic response, and exchanges transport packets.
	{
		dev, bind, tunDev, err := wgNewDevice(initStaticPriv, respStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseB: %w", err)
		}
		defer dev.Close()
		outPkt := wgIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, []byte("case-b45"))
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
		respState, err := wgConsumeInitiation(realInit, respStaticPriv, respStaticPub, psk)
		if err != nil {
			return fmt.Errorf("caseB: consume real initiation: %w", err)
		}
		ourResp, respKeys, _, err := wgBuildResponse(respState, respEphPriv, respSender)
		if err != nil {
			return fmt.Errorf("caseB: build response: %w", err)
		}
		realInitSender := binary.LittleEndian.Uint32(realInit[4:8])
		bind.recvCh <- ourResp
		// The real initiator now sends its queued transport packet.
		if _, err := wgReadSentTransport(bind, respKeys.recvKey, outPkt, 5*time.Second); err != nil {
			return fmt.Errorf("caseB: %w", err)
		}
		// Our responder transport message is accepted by the real initiator.
		inPkt := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("b->a45"))
		transport := wgBuildTransport(respKeys.sendKey, realInitSender, 0, wgPadTo16(inPkt))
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

	// Also check our vector response is the one our own initiator accepts,
	// covering the fixed-ephemeral transcript.
	respState, err := wgConsumeInitiation(initMsg, respStaticPriv, respStaticPub, psk)
	if err != nil {
		return fmt.Errorf("self consume initiation: %w", err)
	}
	ourResp, respKeys2, _, err := wgBuildResponse(respState, respEphPriv, respSender)
	if err != nil {
		return fmt.Errorf("self build response: %w", err)
	}
	if !bytes.Equal(ourResp, respMsg) {
		return errors.New("self response differs from vector response")
	}
	_, initState, _ := wgBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, initSender, wgMakeTimestamp(1735689600, 0x12000000))
	initKeys2, _, _, err := wgConsumeResponse(initState, respMsg)
	if err != nil {
		return fmt.Errorf("self consume response: %w", err)
	}
	if initKeys2 != initKeys || respKeys2 != respKeys {
		return errors.New("self session keys mismatch")
	}
	return nil
}

type wgTransportVector struct {
	Direction          string `json:"direction"`
	Counter            uint64 `json:"counter"`
	ReceiverIndex      uint32 `json:"receiver_index"`
	IPPacketHex        string `json:"ip_packet_hex"`
	PaddedPlaintextHex string `json:"padded_plaintext_hex"`
	MessageHex         string `json:"message_hex"`
}

type wgCookieVector struct {
	SrcBytesHex             string `json:"src_bytes_hex"`
	CookieSecretHex         string `json:"cookie_secret_hex"`
	CookieHex               string `json:"cookie_hex"`
	XNonceHex               string `json:"xnonce_hex"`
	Mac1Hex                 string `json:"mac1_hex"`
	ReplyToReceiverIndex    uint32 `json:"reply_receiver_index"`
	ReplyHex                string `json:"reply_hex"`
	Mac2Hex                 string `json:"mac2_hex"`
	InitiationWithCookieHex string `json:"initiation_with_cookie_hex"`
}

type wgCaseVector struct {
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

type wireguardFile struct {
	Construction string         `json:"construction"`
	Identifier   string         `json:"identifier"`
	Cases        []wgCaseVector `json:"cases"`
}

func genWireguard() (any, error) {
	out := wireguardFile{
		Construction: wgNoiseConstruction,
		Identifier:   wgIdentifier,
	}
	timestamp := wgMakeTimestamp(1735689600, 0x12000000)
	for _, name := range []string{"no_psk", "with_psk"} {
		var psk [32]byte
		if name == "with_psk" {
			psk = derive32("wireguard/psk")
		}
		initStaticPriv := clamp25519(derive32("wireguard/" + name + "/initiator-static"))
		respStaticPriv := clamp25519(derive32("wireguard/" + name + "/responder-static"))
		initEphPriv := clamp25519(derive32("wireguard/" + name + "/initiator-ephemeral"))
		respEphPriv := clamp25519(derive32("wireguard/" + name + "/responder-ephemeral"))
		initStaticPub := wgPublicFromPrivate(initStaticPriv)
		respStaticPub := wgPublicFromPrivate(respStaticPriv)
		initEphPub := wgPublicFromPrivate(initEphPriv)
		respEphPub := wgPublicFromPrivate(respEphPriv)
		const initSender = uint32(0x11223344)
		const respSender = uint32(0x55667788)

		initMsg, initState, err := wgBuildInitiation(initStaticPriv, initEphPriv, respStaticPub, psk, initSender, timestamp)
		if err != nil {
			return nil, err
		}
		respState, err := wgConsumeInitiation(initMsg, respStaticPriv, respStaticPub, psk)
		if err != nil {
			return nil, fmt.Errorf("%s: consume own initiation: %w", name, err)
		}
		respMsg, respKeys, respHash, err := wgBuildResponse(respState, respEphPriv, respSender)
		if err != nil {
			return nil, err
		}
		initKeys, gotRespSender, initHash, err := wgConsumeResponse(initState, respMsg)
		if err != nil {
			return nil, fmt.Errorf("%s: consume own response: %w", name, err)
		}
		if gotRespSender != respSender || initHash != respHash {
			return nil, fmt.Errorf("%s: response sender/hash mismatch", name)
		}
		if initKeys.sendKey != respKeys.recvKey || initKeys.recvKey != respKeys.sendKey {
			return nil, fmt.Errorf("%s: session keys mismatch", name)
		}

		// Transports.
		pktA0 := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("wg-transport-0!"))
		pktA1 := wgIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("wg-transport-1!"))
		pktB0 := wgIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, []byte("wg-transport-2!"))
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
				return nil, fmt.Errorf("%s: transport self-check failed: %v", name, err)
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

		// Cookie reply.
		srcBytes := []byte("127.0.0.1:41641")
		cookieSecret := derive32("wireguard/" + name + "/cookie-secret")
		cookie := wgMAC128(cookieSecret[:], srcBytes)
		xnonceRaw := derive32("wireguard/" + name + "/cookie-xnonce")
		var xnonce [24]byte
		copy(xnonce[:], xnonceRaw[:24])
		cookieKey := wgCookieKey(respStaticPub)
		xaead, err := chacha20poly1305.NewX(cookieKey[:])
		if err != nil {
			return nil, err
		}
		mac1 := initMsg[116:132]
		sealedCookie := xaead.Seal(nil, xnonce[:], cookie[:], mac1)
		reply := make([]byte, 64)
		binary.LittleEndian.PutUint32(reply[0:4], wgMsgCookieReply)
		binary.LittleEndian.PutUint32(reply[4:8], initSender)
		copy(reply[8:32], xnonce[:])
		copy(reply[32:64], sealedCookie)
		// Self-check decrypt.
		if gotCookie, err := xaead.Open(nil, xnonce[:], reply[32:64], mac1); err != nil || !bytes.Equal(gotCookie, cookie[:]) {
			return nil, fmt.Errorf("%s: cookie reply self-check failed: %v", name, err)
		}
		mac2 := wgMAC128(cookie[:], initMsg[:132])
		initWithCookie := append([]byte(nil), initMsg...)
		copy(initWithCookie[132:148], mac2[:])

		cv := wgCaseVector{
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
		}
		if err := validateWireguardWithGo(initStaticPriv, respStaticPriv, initEphPriv, respEphPriv, psk, initMsg, respMsg, initKeys, respKeys, initSender, respSender); err != nil {
			return nil, fmt.Errorf("%s: validate against wireguard-go: %w", name, err)
		}
		out.Cases = append(out.Cases, cv)
	}
	return out, nil
}
