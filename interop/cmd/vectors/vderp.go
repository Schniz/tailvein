// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"go4.org/mem"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/derp"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

type derpFrameVector struct {
	Name         string `json:"name"`
	Direction    string `json:"direction"`
	FrameType    int    `json:"frame_type"`
	FrameTypeHex string `json:"frame_type_hex"`
	PayloadHex   string `json:"payload_hex"`
	FrameHex     string `json:"frame_hex"`
}

type derpFile struct {
	ServerNodePrivateHex string            `json:"server_node_private_hex"`
	ServerNodePublicHex  string            `json:"server_node_public_hex"`
	ClientNodePrivateHex string            `json:"client_node_private_hex"`
	ClientNodePublicHex  string            `json:"client_node_public_hex"`
	PeerNodePrivateHex   string            `json:"peer_node_private_hex"`
	PeerNodePublicHex    string            `json:"peer_node_public_hex"`
	ClientInfoNonceHex   string            `json:"client_info_nonce_hex"`
	ServerInfoNonceHex   string            `json:"server_info_nonce_hex"`
	ClientInfoJSON       string            `json:"client_info_json"`
	ServerInfoJSON       string            `json:"server_info_json"`
	Frames               []derpFrameVector `json:"frames"`
}

func makeDERPFrame(t derp.FrameType, payload []byte) []byte {
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	if err := derp.WriteFrame(bw, t, payload); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func genDERP() (any, error) {
	serverPrivRaw := clamp25519(derive32("derp/server-node-private"))
	clientPrivRaw := clamp25519(derive32("derp/client-node-private"))
	peerPrivRaw := clamp25519(derive32("derp/peer-node-private"))
	serverPriv := key.NodePrivateFromRaw32(mem.B(serverPrivRaw[:]))
	clientPriv := key.NodePrivateFromRaw32(mem.B(clientPrivRaw[:]))
	peerPriv := key.NodePrivateFromRaw32(mem.B(peerPrivRaw[:]))
	serverPub := serverPriv.Public()
	clientPub := clientPriv.Public()
	peerPub := peerPriv.Public()
	serverPubRaw := serverPub.Raw32()
	clientPubRaw := clientPub.Raw32()
	peerPubRaw := peerPub.Raw32()

	out := derpFile{
		ServerNodePrivateHex: hex32(serverPrivRaw),
		ServerNodePublicHex:  hex32(serverPubRaw),
		ClientNodePrivateHex: hex32(clientPrivRaw),
		ClientNodePublicHex:  hex32(clientPubRaw),
		PeerNodePrivateHex:   hex32(peerPrivRaw),
		PeerNodePublicHex:    hex32(peerPubRaw),
	}

	// Login exchange.
	serverKeyPayload := append(append([]byte{}, derp.Magic...), serverPubRaw[:]...)

	clientInfo := derp.ClientInfo{
		Version:     derp.ProtocolVersion,
		CanAckPings: true,
		AppName:     "interop-vectors",
	}
	clientInfoJSON, err := json.Marshal(clientInfo)
	if err != nil {
		return nil, err
	}
	out.ClientInfoJSON = string(clientInfoJSON)
	ciNonceRaw := derive32("derp/client-info-nonce")
	var ciNonce [24]byte
	copy(ciNonce[:], ciNonceRaw[:24])
	out.ClientInfoNonceHex = hexBytes(ciNonce[:])
	ciBox := box.Seal(nil, clientInfoJSON, &ciNonce, (*[32]byte)(&serverPubRaw), (*[32]byte)(&clientPrivRaw))
	clientInfoPayload := append(append([]byte{}, clientPubRaw[:]...), ciNonce[:]...)
	clientInfoPayload = append(clientInfoPayload, ciBox...)
	// Validate against the real key Open path (what derpserver uses).
	got, ok := serverPriv.OpenFrom(clientPub, clientInfoPayload[32:])
	if !ok || !bytes.Equal(got, clientInfoJSON) {
		return nil, fmt.Errorf("client info box validation failed")
	}

	serverInfo := derp.ServerInfo{Version: derp.ProtocolVersion}
	serverInfoJSON, err := json.Marshal(serverInfo)
	if err != nil {
		return nil, err
	}
	out.ServerInfoJSON = string(serverInfoJSON)
	siNonceRaw := derive32("derp/server-info-nonce")
	var siNonce [24]byte
	copy(siNonce[:], siNonceRaw[:24])
	out.ServerInfoNonceHex = hexBytes(siNonce[:])
	siBox := box.Seal(nil, serverInfoJSON, &siNonce, (*[32]byte)(&clientPubRaw), (*[32]byte)(&serverPrivRaw))
	serverInfoPayload := append(append([]byte{}, siNonce[:]...), siBox...)
	got, ok = clientPriv.OpenFrom(serverPub, serverInfoPayload)
	if !ok || !bytes.Equal(got, serverInfoJSON) {
		return nil, fmt.Errorf("server info box validation failed")
	}

	// Steady-state payloads.
	packet := []byte("wireguard-packet-data-001")
	peerGonePayload := func(reason derp.PeerGoneReasonType) []byte {
		b := append(append([]byte{}, peerPubRaw[:]...), byte(reason))
		return b
	}
	peerPresentIP := netip.MustParseAddrPort("192.0.2.5:41641")
	a16 := peerPresentIP.Addr().As16()
	peerPresentPayload := append([]byte{}, peerPubRaw[:]...)
	peerPresentPayload = append(peerPresentPayload, a16[:]...)
	peerPresentPayload = binary.BigEndian.AppendUint16(peerPresentPayload, peerPresentIP.Port())
	peerPresentPayload = append(peerPresentPayload, byte(derp.PeerPresentIsRegular))
	peerPresentPayload = append(peerPresentPayload, byte(len("interop-vectors")))
	peerPresentPayload = append(peerPresentPayload, []byte("interop-vectors")...)

	restartPayload := make([]byte, 8)
	binary.BigEndian.PutUint32(restartPayload[0:4], 1500)
	binary.BigEndian.PutUint32(restartPayload[4:8], 5000)

	sendPacketPayload := append(append([]byte{}, peerPubRaw[:]...), packet...)
	recvPacketPayload := append(append([]byte{}, peerPubRaw[:]...), packet...)
	forwardPayload := append(append([]byte{}, clientPubRaw[:]...), peerPubRaw[:]...)
	forwardPayload = append(forwardPayload, packet...)

	pingPayload := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	defs := []struct {
		name      string
		direction string
		typ       derp.FrameType
		payload   []byte
	}{
		{"server_key", "server_to_client", derp.FrameServerKey, serverKeyPayload},
		{"client_info", "client_to_server", derp.FrameClientInfo, clientInfoPayload},
		{"server_info", "server_to_client", derp.FrameServerInfo, serverInfoPayload},
		{"send_packet", "client_to_server", derp.FrameSendPacket, sendPacketPayload},
		{"recv_packet", "server_to_client", derp.FrameRecvPacket, recvPacketPayload},
		{"forward_packet", "client_to_server", derp.FrameForwardPacket, forwardPayload},
		{"keep_alive", "server_to_client", derp.FrameKeepAlive, nil},
		{"note_preferred_true", "client_to_server", derp.FrameNotePreferred, []byte{1}},
		{"note_preferred_false", "client_to_server", derp.FrameNotePreferred, []byte{0}},
		{"ping", "server_to_client", derp.FramePing, pingPayload},
		{"pong", "server_to_client", derp.FramePong, pingPayload},
		{"peer_gone_disconnected", "server_to_client", derp.FramePeerGone, peerGonePayload(derp.PeerGoneReasonDisconnected)},
		{"peer_gone_not_here", "server_to_client", derp.FramePeerGone, peerGonePayload(derp.PeerGoneReasonNotHere)},
		{"peer_present", "server_to_client", derp.FramePeerPresent, peerPresentPayload},
		{"watch_conns", "client_to_server", derp.FrameWatchConns, nil},
		{"close_peer", "client_to_server", derp.FrameClosePeer, append([]byte{}, peerPubRaw[:]...)},
		{"health_problem", "server_to_client", derp.FrameHealth, []byte("duplicate connection")},
		{"health_ok", "server_to_client", derp.FrameHealth, nil},
		{"restarting", "server_to_client", derp.FrameRestarting, restartPayload},
	}
	byName := make(map[string][]byte)
	for _, d := range defs {
		frame := makeDERPFrame(d.typ, d.payload)
		// Validate with real ReadFrameHeader.
		fr := bufio.NewReader(bytes.NewReader(frame))
		gotType, gotLen, err := derp.ReadFrameHeader(fr)
		if err != nil {
			return nil, fmt.Errorf("%s: ReadFrameHeader: %w", d.name, err)
		}
		if gotType != d.typ || int(gotLen) != len(d.payload) {
			return nil, fmt.Errorf("%s: header mismatch type=%v len=%d", d.name, gotType, gotLen)
		}
		body := make([]byte, gotLen)
		if _, err := io.ReadFull(fr, body); err != nil || !bytes.Equal(body, d.payload) {
			return nil, fmt.Errorf("%s: body mismatch", d.name)
		}
		byName[d.name] = frame
		out.Frames = append(out.Frames, derpFrameVector{
			Name:         d.name,
			Direction:    d.direction,
			FrameType:    int(d.typ),
			FrameTypeHex: fmt.Sprintf("%02x", byte(d.typ)),
			PayloadHex:   hexBytes(d.payload),
			FrameHex:     hexBytes(frame),
		})
	}

	// Validate frames with the real derp.Client reader.
	if err := validateDERPWithRealClient(byName, clientPriv, serverPub, peerPub, peerPriv, clientPub, serverPriv); err != nil {
		return nil, fmt.Errorf("real derp.Client validation: %w", err)
	}
	return out, nil
}

func validateDERPWithRealClient(byName map[string][]byte, clientPriv key.NodePrivate, serverPub, peerPub key.NodePublic, peerPriv key.NodePrivate, clientPub key.NodePublic, serverPriv key.NodePrivate) error {
	// 1. A real derp.Client with no ServerPublicKey reads our server_key frame,
	// then sends its own ClientInfo frame.
	{
		clientConn, serverConn := net.Pipe()
		brw := bufio.NewReadWriter(bufio.NewReader(clientConn), bufio.NewWriter(clientConn))
		type res struct {
			c   *derp.Client
			err error
		}
		ch := make(chan res, 1)
		go func() {
			c, err := derp.NewClient(clientPriv, clientConn, brw, logger.Discard, derp.AppName("interop-vectors"))
			ch <- res{c, err}
		}()
		if _, err := serverConn.Write(byName["server_key"]); err != nil {
			return fmt.Errorf("write server_key: %w", err)
		}
		br := bufio.NewReader(serverConn)
		fl, err := derp.ReadFrameTypeHeader(br, derp.FrameClientInfo)
		if err != nil {
			return fmt.Errorf("read client info from real client: %w", err)
		}
		if _, err := io.CopyN(io.Discard, br, int64(fl)); err != nil {
			return err
		}
		r := <-ch
		if r.err != nil {
			return fmt.Errorf("real client with our server_key: %w", r.err)
		}
		clientConn.Close()
		serverConn.Close()
	}

	// 2. A real derp.Client with the server key already known reads our
	// server-to-client frames via Client.Recv.
	clientConn, serverConn := net.Pipe()
	brw := bufio.NewReadWriter(bufio.NewReader(clientConn), bufio.NewWriter(clientConn))
	clientCh := make(chan struct {
		c   *derp.Client
		err error
	}, 1)
	go func() {
		c, err := derp.NewClient(clientPriv, clientConn, brw, logger.Discard,
			derp.ServerPublicKey(serverPub), derp.CanAckPings(true), derp.AppName("interop-vectors"))
		clientCh <- struct {
			c   *derp.Client
			err error
		}{c, err}
	}()
	// Drain the ClientInfo frame that NewClient writes.
	br := bufio.NewReader(serverConn)
	{
		fl, err := derp.ReadFrameTypeHeader(br, derp.FrameClientInfo)
		if err != nil {
			return fmt.Errorf("drain client info: %w", err)
		}
		if _, err := io.CopyN(io.Discard, br, int64(fl)); err != nil {
			return err
		}
	}
	cr := <-clientCh
	if cr.err != nil {
		return fmt.Errorf("real client: %w", cr.err)
	}
	client := cr.c
	defer serverConn.Close()

	feed := func(name string) (derp.ReceivedMessage, error) {
		frame := byName[name]
		if frame == nil {
			return nil, fmt.Errorf("missing frame %q", name)
		}
		msgCh := make(chan struct {
			m   derp.ReceivedMessage
			err error
		}, 1)
		go func() {
			m, err := client.Recv()
			msgCh <- struct {
				m   derp.ReceivedMessage
				err error
			}{m, err}
		}()
		if _, err := serverConn.Write(frame); err != nil {
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
		r := <-msgCh
		return r.m, r.err
	}

	if m, err := feed("server_info"); err != nil {
		return fmt.Errorf("server_info: %w", err)
	} else if _, ok := m.(derp.ServerInfoMessage); !ok {
		return fmt.Errorf("server_info: got %T", m)
	}
	if m, err := feed("keep_alive"); err != nil {
		return fmt.Errorf("keep_alive: %w", err)
	} else if _, ok := m.(derp.KeepAliveMessage); !ok {
		return fmt.Errorf("keep_alive: got %T", m)
	}
	if m, err := feed("ping"); err != nil {
		return fmt.Errorf("ping: %w", err)
	} else if pm, ok := m.(derp.PingMessage); !ok || pm != (derp.PingMessage{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}) {
		return fmt.Errorf("ping: got %#v", m)
	}
	if m, err := feed("pong"); err != nil {
		return fmt.Errorf("pong: %w", err)
	} else if pm, ok := m.(derp.PongMessage); !ok || pm != (derp.PongMessage{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}) {
		return fmt.Errorf("pong: got %#v", m)
	}
	if m, err := feed("peer_gone_disconnected"); err != nil {
		return fmt.Errorf("peer_gone: %w", err)
	} else if pg, ok := m.(derp.PeerGoneMessage); !ok || pg.Peer != peerPub || pg.Reason != derp.PeerGoneReasonDisconnected {
		return fmt.Errorf("peer_gone: got %#v", m)
	}
	if m, err := feed("peer_gone_not_here"); err != nil {
		return fmt.Errorf("peer_gone_not_here: %w", err)
	} else if pg, ok := m.(derp.PeerGoneMessage); !ok || pg.Reason != derp.PeerGoneReasonNotHere {
		return fmt.Errorf("peer_gone_not_here: got %#v", m)
	}
	if m, err := feed("peer_present"); err != nil {
		return fmt.Errorf("peer_present: %w", err)
	} else if pp, ok := m.(derp.PeerPresentMessage); !ok || pp.Key != peerPub || pp.IPPort.String() != "192.0.2.5:41641" || pp.Flags != derp.PeerPresentIsRegular || pp.AppName != "interop-vectors" {
		return fmt.Errorf("peer_present: got %#v", m)
	}
	if m, err := feed("health_problem"); err != nil {
		return fmt.Errorf("health_problem: %w", err)
	} else if hm, ok := m.(derp.HealthMessage); !ok || hm.Problem != "duplicate connection" {
		return fmt.Errorf("health_problem: got %#v", m)
	}
	if m, err := feed("health_ok"); err != nil {
		return fmt.Errorf("health_ok: %w", err)
	} else if hm, ok := m.(derp.HealthMessage); !ok || hm.Problem != "" {
		return fmt.Errorf("health_ok: got %#v", m)
	}
	if m, err := feed("restarting"); err != nil {
		return fmt.Errorf("restarting: %w", err)
	} else if rm, ok := m.(derp.ServerRestartingMessage); !ok || rm.ReconnectIn != 1500*time.Millisecond || rm.TryFor != 5000*time.Millisecond {
		return fmt.Errorf("restarting: got %#v", m)
	}
	if m, err := feed("recv_packet"); err != nil {
		return fmt.Errorf("recv_packet: %w", err)
	} else if rp, ok := m.(derp.ReceivedPacket); !ok || rp.Source != peerPub || string(rp.Data) != "wireguard-packet-data-001" {
		return fmt.Errorf("recv_packet: got %#v", m)
	}
	_ = peerPriv
	_ = clientPub
	_ = serverPriv
	return nil
}
