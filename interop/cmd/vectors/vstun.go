// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"net/netip"

	"tailscale.com/net/stun"
)

type stunResponseVector struct {
	Name        string `json:"name"`
	Addr        string `json:"addr"`
	ResponseHex string `json:"response_hex"`
	ParsedAddr  string `json:"parsed_addr"`
}

type stunFile struct {
	TxIDHex    string               `json:"txid_hex"`
	RequestHex string               `json:"request_hex"`
	Responses  []stunResponseVector `json:"responses"`
}

func genSTUN() (any, error) {
	txid := stun.TxID{0: 0xde, 1: 0xad, 2: 0xbe, 3: 0xef, 4: 0x01, 5: 0x02, 6: 0x03, 7: 0x04, 8: 0x05, 9: 0x06, 10: 0x07, 11: 0x08}
	req := stun.Request(txid)
	if !stun.Is(req) {
		return nil, fmt.Errorf("request is not STUN")
	}
	gotTx, err := stun.ParseBindingRequest(req)
	if err != nil {
		return nil, fmt.Errorf("ParseBindingRequest: %w", err)
	}
	if gotTx != txid {
		return nil, fmt.Errorf("txid mismatch")
	}

	out := stunFile{
		TxIDHex:    hexBytes(txid[:]),
		RequestHex: hexBytes(req),
	}
	cases := []struct {
		name string
		ap   netip.AddrPort
	}{
		{"ipv4", netip.MustParseAddrPort("192.0.2.1:41641")},
		{"ipv4_port_443", netip.MustParseAddrPort("203.0.113.99:443")},
		{"ipv6", netip.MustParseAddrPort("[2001:db8::1]:41641")},
		{"ipv6_linklocal", netip.MustParseAddrPort("[fe80::1234:5678:9abc:def0]:54321")},
	}
	for _, c := range cases {
		resp := stun.Response(txid, c.ap)
		if resp == nil {
			return nil, fmt.Errorf("%s: Response returned nil", c.name)
		}
		parsedTx, parsedAddr, err := stun.ParseResponse(resp)
		if err != nil {
			return nil, fmt.Errorf("%s: ParseResponse: %w", c.name, err)
		}
		if parsedTx != txid || parsedAddr != c.ap {
			return nil, fmt.Errorf("%s: parsed %v/%v want %v/%v", c.name, parsedTx, parsedAddr, txid, c.ap)
		}
		out.Responses = append(out.Responses, stunResponseVector{
			Name:        c.name,
			Addr:        c.ap.String(),
			ResponseHex: hexBytes(resp),
			ParsedAddr:  parsedAddr.String(),
		})
	}
	return out, nil
}
