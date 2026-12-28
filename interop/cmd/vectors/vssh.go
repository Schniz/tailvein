// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/poly1305"
)

type sshMPIntVector struct {
	SecretLEHex string `json:"secret_le_hex"`
	MPIntHex    string `json:"mpint_hex"`
}

type sshPacketVector struct {
	KeyHex      string `json:"key_hex"`
	Seq         uint32 `json:"seq"`
	PayloadHex  string `json:"payload_hex"`
	PadHex      string `json:"pad_hex"`
	PacketHex   string `json:"packet_hex"`
	PaddingLen  int    `json:"padding_len"`
	LengthBytes string `json:"length_hex"`
	BodyHex     string `json:"body_hex"`
	TagHex      string `json:"tag_hex"`
}

type sshKDFVector struct {
	SecretLEHex string `json:"secret_le_hex"`
	KMPIntHex   string `json:"k_mpint_hex"`
	HHex        string `json:"h_hex"`
	SessionHex  string `json:"session_id_hex"`
	KeyCHex     string `json:"key_c_hex"`
	KeyDHex     string `json:"key_d_hex"`
}

type sshFile struct {
	NonePacket    sshPacketVector   `json:"none_packet"`
	ChachaPackets []sshPacketVector `json:"chacha_packets"`
	MPInts        []sshMPIntVector  `json:"mpints"`
	KDF           []sshKDFVector    `json:"kdf"`
}

func hexBytesSSH(b []byte) string { return hex.EncodeToString(b) }

// marshalMPInt mirrors Go x/crypto/ssh marshalInt for a non-negative big.Int.
func marshalMPInt(n *big.Int) []byte {
	body := n.Bytes()
	if len(body) > 0 && body[0]&0x80 != 0 {
		body = append([]byte{0}, body...)
	}
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)))
	copy(out[4:], body)
	return out
}

func sshChachaPacket(key [64]byte, seq uint32, payload, pad []byte) (packet, lengthEnc, bodyEnc, tag []byte, paddingLen int) {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[8:], seq)
	s, err := chacha20.NewUnauthenticatedCipher(key[:32], nonce)
	if err != nil {
		panic(err)
	}
	var polyKey, discard [32]byte
	s.XORKeyStream(polyKey[:], polyKey[:])
	s.XORKeyStream(discard[:], discard[:]) // skip to block 1

	padding := 8 - (1+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	if len(pad) != padding {
		panic("bad pad length")
	}
	paddingLen = padding
	total := 4 + 1 + len(payload) + padding
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[:4], uint32(1+len(payload)+padding))
	ls, err := chacha20.NewUnauthenticatedCipher(key[32:], nonce)
	if err != nil {
		panic(err)
	}
	ls.XORKeyStream(buf[:4], buf[:4])
	buf[4] = byte(padding)
	copy(buf[5:], payload)
	copy(buf[5+len(payload):], pad)
	s.XORKeyStream(buf[4:], buf[4:])

	var mac [poly1305.TagSize]byte
	poly1305.Sum(&mac, buf, &polyKey)
	packet = append(append([]byte{}, buf...), mac[:]...)
	return packet, buf[:4], buf[4:], mac[:], paddingLen
}

func sshNonePacket(payload, pad []byte) (packet, lengthBytes, body []byte) {
	padding := 16 - (5+len(payload))%16
	if padding < 4 {
		padding += 16
	}
	if len(pad) != padding {
		panic("bad pad length")
	}
	buf := make([]byte, 4, 4+1+len(payload)+padding)
	binary.BigEndian.PutUint32(buf, uint32(1+len(payload)+padding))
	buf = append(buf, byte(padding))
	buf = append(buf, payload...)
	buf = append(buf, pad...)
	return buf, buf[:4], buf[4:]
}

func sshDerive64(kMPInt, h, sid []byte, tag byte) [64]byte {
	h1 := sha256.New()
	h1.Write(kMPInt)
	h1.Write(h)
	h1.Write([]byte{tag})
	h1.Write(sid)
	d1 := h1.Sum(nil)
	h2 := sha256.New()
	h2.Write(kMPInt)
	h2.Write(h)
	h2.Write(d1)
	d2 := h2.Sum(nil)
	var out [64]byte
	copy(out[:32], d1)
	copy(out[32:], d2)
	return out
}

func genSSH() (any, error) {
	out := sshFile{}

	// mpint encodings: zero, leading zeros, high bit set, and a random-looking value.
	secrets := [][32]byte{
		{},
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		{0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31},
		derive32("ssh/mpint/a"),
		derive32("ssh/mpint/b"),
	}
	for _, sec := range secrets {
		n := new(big.Int).SetBytes(sec[:])
		out.MPInts = append(out.MPInts, sshMPIntVector{
			SecretLEHex: hexBytesSSH(sec[:]),
			MPIntHex:    hexBytesSSH(marshalMPInt(n)),
		})
	}

	// Unencrypted packet vector.
	{
		noneSalt := derive32("ssh/none/payload")
		payload := append([]byte{20}, noneSalt[:20]...)
		pad := make([]byte, 32)
		for i := range pad {
			pad[i] = byte(0x40 + i)
		}
		// Determine exact required padding length first.
		want := 16 - (5+len(payload))%16
		if want < 4 {
			want += 16
		}
		pkt, _, _ := sshNonePacket(payload, pad[:want])
		out.NonePacket = sshPacketVector{
			KeyHex:     "",
			Seq:        0,
			PayloadHex: hexBytesSSH(payload),
			PadHex:     hexBytesSSH(pad[:want]),
			PacketHex:  hexBytesSSH(pkt),
			PaddingLen: want,
		}
	}

	// chacha20-poly1305@openssh.com packet vectors.
	key := derive32("ssh/chacha/key/a")
	keyB := derive32("ssh/chacha/key/b")
	key64 := append(append([]byte{}, key[:]...), keyB[:]...)
	var key64a [64]byte
	copy(key64a[:], key64)
	payloads := [][]byte{
		{21},
		[]byte("SSH_MSG_CHANNEL_DATA payload for vector"),
		append([]byte{94}, func() []byte {
			a := derive32("ssh/chacha/body/a")
			b := derive32("ssh/chacha/body/b")
			return append(a[:], b[:]...)
		}()...),
	}
	seqs := []uint32{0, 1, 0xffffffff}
	for i, payload := range payloads {
		seq := seqs[i]
		plen := 8 - (1+len(payload))%8
		if plen < 4 {
			plen += 8
		}
		pad := make([]byte, plen)
		for j := range pad {
			pad[j] = byte(0x80 + i*16 + j)
		}
		pkt, lenEnc, bodyEnc, tag, _ := sshChachaPacket(key64a, seq, payload, pad)
		out.ChachaPackets = append(out.ChachaPackets, sshPacketVector{
			KeyHex:      hexBytesSSH(key64a[:]),
			Seq:         seq,
			PayloadHex:  hexBytesSSH(payload),
			PadHex:      hexBytesSSH(pad),
			PacketHex:   hexBytesSSH(pkt),
			PaddingLen:  plen,
			LengthBytes: hexBytesSSH(lenEnc),
			BodyHex:     hexBytesSSH(bodyEnc),
			TagHex:      hexBytesSSH(tag),
		})
	}

	// Key derivation vectors (RFC 4253 section 7.2 with SHA-256).
	for i, label := range []string{"a", "b"} {
		secret := derive32("ssh/kdf/secret/" + label)
		h := derive32("ssh/kdf/h/" + label)
		sid := derive32("ssh/kdf/sid/" + label)
		kMP := marshalMPInt(new(big.Int).SetBytes(secret[:]))
		kc := sshDerive64(kMP, h[:], sid[:], 'C')
		kd := sshDerive64(kMP, h[:], sid[:], 'D')
		out.KDF = append(out.KDF, sshKDFVector{
			SecretLEHex: hexBytesSSH(secret[:]),
			KMPIntHex:   hexBytesSSH(kMP),
			HHex:        hexBytesSSH(h[:]),
			SessionHex:  hexBytesSSH(sid[:]),
			KeyCHex:     hexBytesSSH(kc[:]),
			KeyDHex:     hexBytesSSH(kd[:]),
		})
		_ = i
	}
	return out, nil
}
