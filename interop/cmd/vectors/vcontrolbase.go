// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Noise IK second implementation for controlbase vectors. The real
// control/controlbase package does not allow injecting ephemeral keys, so this
// file implements the same handshake with fixed keys and validates both sides
// against the real controlbase.Server and controlbase.Client over net.Pipe.

package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"tailscale.com/control/controlbase"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const (
	noiseProtocolName    = "Noise_IK_25519_ChaChaPoly_BLAKE2s"
	noiseVersionPrefix   = "Tailscale Control Protocol v"
	noiseMaxMessageSize  = 4096
	noiseMaxPlaintextLen = noiseMaxMessageSize - 3 - chacha20poly1305.Overhead
)

func noisePrologue(version uint16) []byte {
	ret := make([]byte, 0, len(noiseVersionPrefix)+5)
	ret = append(ret, noiseVersionPrefix...)
	ret = appendUintDecimal(ret, uint64(version))
	return ret
}

func appendUintDecimal(b []byte, v uint64) []byte {
	var tmp [20]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	if i == len(tmp) {
		return append(b, '0')
	}
	return append(b, tmp[i:]...)
}

func blake2sHash() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic(err)
	}
	return h
}

type noiseSym struct {
	h  [32]byte
	ck [32]byte
}

func newNoiseSym() *noiseSym {
	h := blake2s.Sum256([]byte(noiseProtocolName))
	return &noiseSym{h: h, ck: h}
}

func (s *noiseSym) mixHash(data []byte) {
	hh := blake2sHash()
	hh.Write(s.h[:])
	hh.Write(data)
	hh.Sum(s.h[:0])
}

func rawPubFromPriv(priv [32]byte) [32]byte {
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	return pub
}

func (s *noiseSym) mixDH(priv, pub [32]byte) (cipher.AEAD, error) {
	ss, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return nil, err
	}
	r := hkdf.New(blake2sHash, ss, s.ck[:], nil)
	if _, err := io.ReadFull(r, s.ck[:]); err != nil {
		return nil, err
	}
	var k [32]byte
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k[:])
}

func (s *noiseSym) encryptAndHash(c cipher.AEAD, plaintext []byte) []byte {
	var zero [12]byte
	ct := c.Seal(nil, zero[:], plaintext, s.h[:])
	s.mixHash(ct)
	return ct
}

func (s *noiseSym) decryptAndHash(c cipher.AEAD, ct []byte) ([]byte, error) {
	var zero [12]byte
	pt, err := c.Open(nil, zero[:], ct, s.h[:])
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return pt, nil
}

func (s *noiseSym) split() (k1, k2 [32]byte, err error) {
	r := hkdf.New(blake2sHash, nil, s.ck[:], nil)
	if _, err := io.ReadFull(r, k1[:]); err != nil {
		return k1, k2, err
	}
	if _, err := io.ReadFull(r, k2[:]); err != nil {
		return k1, k2, err
	}
	return k1, k2, nil
}

// buildInit builds the 101-byte Noise IK initiation message.
func buildInit(version uint16, clientStaticPriv, clientEphPriv, controlStaticPub [32]byte) ([]byte, *noiseSym, error) {
	init := make([]byte, 101)
	binary.BigEndian.PutUint16(init[0:2], version)
	init[2] = 1
	binary.BigEndian.PutUint16(init[3:5], 96)
	sym := newNoiseSym()
	sym.mixHash(noisePrologue(version))
	sym.mixHash(controlStaticPub[:])
	clientEphPub := rawPubFromPriv(clientEphPriv)
	copy(init[5:37], clientEphPub[:])
	sym.mixHash(clientEphPub[:])
	c, err := sym.mixDH(clientEphPriv, controlStaticPub)
	if err != nil {
		return nil, nil, err
	}
	clientStaticPub := rawPubFromPriv(clientStaticPriv)
	ctStatic := sym.encryptAndHash(c, clientStaticPub[:])
	if len(ctStatic) != 48 {
		return nil, nil, errors.New("bad static ct len")
	}
	copy(init[37:85], ctStatic)
	c, err = sym.mixDH(clientStaticPriv, controlStaticPub)
	if err != nil {
		return nil, nil, err
	}
	tag := sym.encryptAndHash(c, nil)
	copy(init[85:101], tag)
	return init, sym, nil
}

// consumeInitAndBuildResponse consumes a 101-byte initiation and builds a
// 51-byte response using the given responder ephemeral key.
func consumeInitAndBuildResponse(controlStaticPriv, controlEphPriv [32]byte, init []byte) (resp []byte, clientStaticPub [32]byte, sym *noiseSym, version uint16, err error) {
	if len(init) != 101 {
		return nil, clientStaticPub, nil, 0, fmt.Errorf("init length %d", len(init))
	}
	if init[2] != 1 || binary.BigEndian.Uint16(init[3:5]) != 96 {
		return nil, clientStaticPub, nil, 0, errors.New("bad init header")
	}
	version = binary.BigEndian.Uint16(init[0:2])
	sym = newNoiseSym()
	sym.mixHash(noisePrologue(version))
	controlStaticPub := rawPubFromPriv(controlStaticPriv)
	sym.mixHash(controlStaticPub[:])
	var clientEphPub [32]byte
	copy(clientEphPub[:], init[5:37])
	sym.mixHash(clientEphPub[:])
	c, err := sym.mixDH(controlStaticPriv, clientEphPub)
	if err != nil {
		return nil, clientStaticPub, nil, 0, err
	}
	ptStatic, err := sym.decryptAndHash(c, init[37:85])
	if err != nil {
		return nil, clientStaticPub, nil, 0, fmt.Errorf("static decrypt: %w", err)
	}
	if len(ptStatic) != 32 {
		return nil, clientStaticPub, nil, 0, errors.New("bad static len")
	}
	copy(clientStaticPub[:], ptStatic)
	c, err = sym.mixDH(controlStaticPriv, clientStaticPub)
	if err != nil {
		return nil, clientStaticPub, nil, 0, err
	}
	if pt, err := sym.decryptAndHash(c, init[85:101]); err != nil {
		return nil, clientStaticPub, nil, 0, fmt.Errorf("init tag decrypt: %w", err)
	} else if len(pt) != 0 {
		return nil, clientStaticPub, nil, 0, errors.New("non-empty init payload")
	}

	resp = make([]byte, 51)
	resp[0] = 2
	binary.BigEndian.PutUint16(resp[1:3], 48)
	controlEphPub := rawPubFromPriv(controlEphPriv)
	copy(resp[3:35], controlEphPub[:])
	sym.mixHash(controlEphPub[:])
	if _, err := sym.mixDH(controlEphPriv, clientEphPub); err != nil {
		return nil, clientStaticPub, nil, 0, err
	}
	c, err = sym.mixDH(controlEphPriv, clientStaticPub)
	if err != nil {
		return nil, clientStaticPub, nil, 0, err
	}
	tag := sym.encryptAndHash(c, nil)
	copy(resp[35:51], tag)
	return resp, clientStaticPub, sym, version, nil
}

// consumeResponse consumes a 51-byte response on the initiator side.
func consumeResponse(sym *noiseSym, clientStaticPriv, clientEphPriv [32]byte, resp []byte) error {
	if len(resp) != 51 || resp[0] != 2 || binary.BigEndian.Uint16(resp[1:3]) != 48 {
		return errors.New("bad response header")
	}
	var controlEphPub [32]byte
	copy(controlEphPub[:], resp[3:35])
	sym.mixHash(controlEphPub[:])
	if _, err := sym.mixDH(clientEphPriv, controlEphPub); err != nil {
		return err
	}
	c, err := sym.mixDH(clientStaticPriv, controlEphPub)
	if err != nil {
		return err
	}
	pt, err := sym.decryptAndHash(c, resp[35:51])
	if err != nil {
		return fmt.Errorf("response tag decrypt: %w", err)
	}
	if len(pt) != 0 {
		return errors.New("non-empty response payload")
	}
	return nil
}

// recordSeal builds one controlbase transport record.
func recordSeal(aead cipher.AEAD, counter uint64, plaintext []byte) []byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	out := make([]byte, 3, 3+len(plaintext)+chacha20poly1305.Overhead)
	out[0] = 4
	binary.BigEndian.PutUint16(out[1:3], uint16(len(plaintext)+chacha20poly1305.Overhead))
	out = aead.Seal(out, nonce[:], plaintext, nil)
	return out
}

func recordOpen(aead cipher.AEAD, counter uint64, record []byte) ([]byte, error) {
	if len(record) < 3 || record[0] != 4 {
		return nil, errors.New("bad record header")
	}
	if int(binary.BigEndian.Uint16(record[1:3])) != len(record)-3 {
		return nil, errors.New("bad record length")
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return aead.Open(nil, nonce[:], record[3:], nil)
}

func aeadFromKey(k [32]byte) cipher.AEAD {
	a, err := chacha20poly1305.New(k[:])
	if err != nil {
		panic(err)
	}
	return a
}

// keyFromRawMachine makes a real key.MachinePrivate from raw clamped bytes.
func machinePrivFromRaw(raw [32]byte) (key.MachinePrivate, error) {
	var p key.MachinePrivate
	if err := p.UnmarshalText([]byte("privkey:" + hex32(raw))); err != nil {
		return p, err
	}
	return p, nil
}

// validateControlbase checks our second implementation against the real
// controlbase client and server.
func validateControlbase(version uint16, clientStaticPriv, controlStaticPriv, clientEphPriv, controlEphPriv [32]byte) error {
	realClientPriv, err := machinePrivFromRaw(clientStaticPriv)
	if err != nil {
		return err
	}
	realControlPriv, err := machinePrivFromRaw(controlStaticPriv)
	if err != nil {
		return err
	}
	realControlPub := realControlPriv.Public()

	// Case A: our client implementation against real controlbase.Server.
	{
		clientSide, serverSide := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		type srvRes struct {
			c   *controlbase.Conn
			err error
		}
		srvCh := make(chan srvRes, 1)
		go func() {
			c, err := controlbase.Server(ctx, serverSide, realControlPriv, nil)
			srvCh <- srvRes{c, err}
		}()
		init, sym, err := buildInit(version, clientStaticPriv, clientEphPriv, rawPubFromPriv(controlStaticPriv))
		if err != nil {
			return err
		}
		if _, err := clientSide.Write(init); err != nil {
			return fmt.Errorf("caseA write init: %w", err)
		}
		// The real server writes its (random-ephemeral) response and blocks
		// on the pipe until we read it.
		resp := make([]byte, 51)
		if _, err := io.ReadFull(clientSide, resp[:]); err != nil {
			return fmt.Errorf("caseA read response: %w", err)
		}
		res := <-srvCh
		if res.err != nil {
			return fmt.Errorf("caseA real controlbase.Server: %w", res.err)
		}
		realSrv := res.c
		defer realSrv.Close()
		if err := consumeResponse(sym, clientStaticPriv, clientEphPriv, resp); err != nil {
			return fmt.Errorf("caseA consume real response: %w", err)
		}
		if sym.h != realSrv.HandshakeHash() {
			return fmt.Errorf("caseA handshake hash mismatch: ours %x real %x", sym.h, realSrv.HandshakeHash())
		}
		k1, k2, err := sym.split()
		if err != nil {
			return err
		}
		c2s := aeadFromKey(k1)
		s2c := aeadFromKey(k2)
		// Our record -> real server Read.
		msg := []byte("our client record to real server")
		rec := recordSeal(c2s, 0, msg)
		type readRes struct {
			b   []byte
			err error
		}
		readDone := make(chan readRes, 1)
		go func() {
			b := make([]byte, 256)
			n, err := realSrv.Read(b)
			readDone <- readRes{b[:n], err}
		}()
		if _, err := clientSide.Write(rec); err != nil {
			return fmt.Errorf("caseA write record: %w", err)
		}
		got := <-readDone
		if got.err != nil || !bytes.Equal(got.b, msg) {
			return fmt.Errorf("caseA real server read = %q, %v", got.b, got.err)
		}
		// Real server record -> our recordOpen.
		reply := []byte("real server record to our client")
		writeDone := make(chan error, 1)
		go func() {
			_, err := realSrv.Write(reply)
			writeDone <- err
		}()
		buf := make([]byte, 3)
		if _, err := io.ReadFull(clientSide, buf); err != nil {
			return fmt.Errorf("caseA read reply header: %w", err)
		}
		plen := int(binary.BigEndian.Uint16(buf[1:3]))
		full := make([]byte, 3+plen)
		copy(full[:3], buf)
		if _, err := io.ReadFull(clientSide, full[3:]); err != nil {
			return fmt.Errorf("caseA read reply body: %w", err)
		}
		if err := <-writeDone; err != nil {
			return fmt.Errorf("caseA real server write: %w", err)
		}
		pt, err := recordOpen(s2c, 0, full)
		if err != nil || !bytes.Equal(pt, reply) {
			return fmt.Errorf("caseA our open = %q, %v", pt, err)
		}
		clientSide.Close()
	}

	// Case B: real controlbase.Client against our server implementation.
	{
		clientSide, serverSide := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		type cliRes struct {
			c   *controlbase.Conn
			err error
		}
		cliCh := make(chan cliRes, 1)
		go func() {
			c, err := controlbase.Client(ctx, clientSide, realClientPriv, realControlPub, version)
			cliCh <- cliRes{c, err}
		}()
		init := make([]byte, 101)
		if _, err := io.ReadFull(serverSide, init); err != nil {
			return fmt.Errorf("caseB read init: %w", err)
		}
		resp, _, sym, _, err := consumeInitAndBuildResponse(controlStaticPriv, controlEphPriv, init)
		if err != nil {
			return fmt.Errorf("caseB consume real init: %w", err)
		}
		if _, err := serverSide.Write(resp); err != nil {
			return fmt.Errorf("caseB write response: %w", err)
		}
		res := <-cliCh
		if res.err != nil {
			return fmt.Errorf("caseB real controlbase.Client: %w", res.err)
		}
		realCli := res.c
		defer realCli.Close()
		if sym.h != realCli.HandshakeHash() {
			return fmt.Errorf("caseB handshake hash mismatch: ours %x real %x", sym.h, realCli.HandshakeHash())
		}
		k1, k2, err := sym.split()
		if err != nil {
			return err
		}
		c2s := aeadFromKey(k1)
		s2c := aeadFromKey(k2)

		// Our server record -> real client Read (server tx key is k2).
		srvMsg := []byte("our server record to real client")
		srvRec := recordSeal(s2c, 0, srvMsg)
		type readRes struct {
			b   []byte
			err error
		}
		readDone := make(chan readRes, 1)
		go func() {
			b := make([]byte, 256)
			n, err := realCli.Read(b)
			readDone <- readRes{b[:n], err}
		}()
		if _, err := serverSide.Write(srvRec); err != nil {
			return fmt.Errorf("caseB write record: %w", err)
		}
		got := <-readDone
		if got.err != nil || !bytes.Equal(got.b, srvMsg) {
			return fmt.Errorf("caseB real client read = %q, %v", got.b, got.err)
		}

		// Real client record -> our server Read (client tx key is k1).
		cliMsg := []byte("real client record to our server")
		writeDone := make(chan error, 1)
		go func() {
			_, err := realCli.Write(cliMsg)
			writeDone <- err
		}()
		hdr := make([]byte, 3)
		if _, err := io.ReadFull(serverSide, hdr); err != nil {
			return fmt.Errorf("caseB read reply header: %w", err)
		}
		plen := int(binary.BigEndian.Uint16(hdr[1:3]))
		full := make([]byte, 3+plen)
		copy(full[:3], hdr)
		if _, err := io.ReadFull(serverSide, full[3:]); err != nil {
			return fmt.Errorf("caseB read reply body: %w", err)
		}
		if err := <-writeDone; err != nil {
			return fmt.Errorf("caseB real client write: %w", err)
		}
		pt, err := recordOpen(c2s, 0, full)
		if err != nil || !bytes.Equal(pt, cliMsg) {
			return fmt.Errorf("caseB our open = %q, %v", pt, err)
		}
		serverSide.Close()
	}
	return nil
}

type controlbaseRecord struct {
	Direction    string `json:"direction"`
	Counter      uint64 `json:"counter"`
	PlaintextHex string `json:"plaintext_hex"`
	RecordHex    string `json:"record_hex"`
}

type controlbaseFile struct {
	ProtocolName               string              `json:"protocol_name"`
	ProtocolVersion            uint16              `json:"protocol_version"`
	Prologue                   string              `json:"prologue"`
	MaxMessageSize             int                 `json:"max_message_size"`
	MaxPlaintextSize           int                 `json:"max_plaintext_size"`
	ClientMachinePrivateHex    string              `json:"client_machine_private_hex"`
	ClientMachinePublicHex     string              `json:"client_machine_public_hex"`
	ControlMachinePrivateHex   string              `json:"control_machine_private_hex"`
	ControlMachinePublicHex    string              `json:"control_machine_public_hex"`
	ClientEphemeralPrivateHex  string              `json:"client_ephemeral_private_hex"`
	ClientEphemeralPublicHex   string              `json:"client_ephemeral_public_hex"`
	ControlEphemeralPrivateHex string              `json:"control_ephemeral_private_hex"`
	ControlEphemeralPublicHex  string              `json:"control_ephemeral_public_hex"`
	HandshakeInitHex           string              `json:"handshake_init_hex"`
	HandshakeResponseHex       string              `json:"handshake_response_hex"`
	HandshakeHashHex           string              `json:"handshake_hash_hex"`
	ClientToServerKeyHex       string              `json:"client_to_server_key_hex"`
	ServerToClientKeyHex       string              `json:"server_to_client_key_hex"`
	Records                    []controlbaseRecord `json:"records"`
}

func genControlbase() (any, error) {
	version := uint16(tailcfg.CurrentCapabilityVersion)
	clientStaticPriv := clamp25519(derive32("controlbase/client-static"))
	controlStaticPriv := clamp25519(derive32("controlbase/control-static"))
	clientEphPriv := clamp25519(derive32("controlbase/client-ephemeral"))
	controlEphPriv := clamp25519(derive32("controlbase/control-ephemeral"))
	clientStaticPub := rawPubFromPriv(clientStaticPriv)
	controlStaticPub := rawPubFromPriv(controlStaticPriv)
	clientEphPub := rawPubFromPriv(clientEphPriv)
	controlEphPub := rawPubFromPriv(controlEphPriv)

	if err := validateControlbase(version, clientStaticPriv, controlStaticPriv, clientEphPriv, controlEphPriv); err != nil {
		return nil, fmt.Errorf("validate against real controlbase: %w", err)
	}

	init, clientSym, err := buildInit(version, clientStaticPriv, clientEphPriv, controlStaticPub)
	if err != nil {
		return nil, err
	}
	resp, gotClientStaticPub, serverSym, gotVersion, err := consumeInitAndBuildResponse(controlStaticPriv, controlEphPriv, init)
	if err != nil {
		return nil, err
	}
	if gotVersion != version || gotClientStaticPub != clientStaticPub {
		return nil, errors.New("server did not recover expected client static key")
	}
	if err := consumeResponse(clientSym, clientStaticPriv, clientEphPriv, resp); err != nil {
		return nil, fmt.Errorf("client consume response: %w", err)
	}
	if clientSym.h != serverSym.h {
		return nil, errors.New("handshake hashes differ")
	}
	k1, k2, err := clientSym.split()
	if err != nil {
		return nil, err
	}
	sk1, sk2, err := serverSym.split()
	if err != nil {
		return nil, err
	}
	if k1 != sk1 || k2 != sk2 {
		return nil, errors.New("split keys differ")
	}
	c2sAEAD := aeadFromKey(k1)
	s2cAEAD := aeadFromKey(k2)

	var records []controlbaseRecord
	addRecord := func(dir string, counter uint64, plaintext []byte) {
		var a cipher.AEAD
		if dir == "client_to_server" {
			a = c2sAEAD
		} else {
			a = s2cAEAD
		}
		rec := recordSeal(a, counter, plaintext)
		// Verify with the other side's key.
		var verify cipher.AEAD
		if dir == "client_to_server" {
			verify = aeadFromKey(sk1)
		} else {
			verify = aeadFromKey(sk2)
		}
		pt, err := recordOpen(verify, counter, rec)
		if err != nil || !bytes.Equal(pt, plaintext) {
			panic("record self-check failed")
		}
		records = append(records, controlbaseRecord{
			Direction:    dir,
			Counter:      counter,
			PlaintextHex: hexBytes(plaintext),
			RecordHex:    hexBytes(rec),
		})
	}
	c2sPayloads := [][]byte{
		[]byte("a"),
		[]byte("hello controlbase"),
		bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 16),
		bytes.Repeat([]byte{0x5a}, 1000),
		bytes.Repeat([]byte{0x77}, noiseMaxPlaintextLen),
	}
	for i, p := range c2sPayloads {
		addRecord("client_to_server", uint64(i), p)
	}
	s2cPayloads := [][]byte{
		[]byte("b"),
		[]byte("hello back from control"),
		bytes.Repeat([]byte{0x10, 0x20, 0x30, 0x40}, 32),
		bytes.Repeat([]byte{0x33}, 2000),
	}
	for i, p := range s2cPayloads {
		addRecord("server_to_client", uint64(i), p)
	}

	return controlbaseFile{
		ProtocolName:               noiseProtocolName,
		ProtocolVersion:            version,
		Prologue:                   string(noisePrologue(version)),
		MaxMessageSize:             noiseMaxMessageSize,
		MaxPlaintextSize:           noiseMaxPlaintextLen,
		ClientMachinePrivateHex:    hex32(clientStaticPriv),
		ClientMachinePublicHex:     hex32(clientStaticPub),
		ControlMachinePrivateHex:   hex32(controlStaticPriv),
		ControlMachinePublicHex:    hex32(controlStaticPub),
		ClientEphemeralPrivateHex:  hex32(clientEphPriv),
		ClientEphemeralPublicHex:   hex32(clientEphPub),
		ControlEphemeralPrivateHex: hex32(controlEphPriv),
		ControlEphemeralPublicHex:  hex32(controlEphPub),
		HandshakeInitHex:           hexBytes(init),
		HandshakeResponseHex:       hexBytes(resp),
		HandshakeHashHex:           hex32(clientSym.h),
		ClientToServerKeyHex:       hex32(k1),
		ServerToClientKeyHex:       hex32(k2),
		Records:                    records,
	}, nil
}
