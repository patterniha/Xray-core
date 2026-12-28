package tls

import (
	"strings"
	"testing"
)

func TestDescribeDecoy(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"Decoy222.strict.swap.17.chess.com", "dialMode: valid\nstrict: true\nmethod: swap\ndrop: ttl 17\ndecoy name: chess.com\n"},
		{"Decoy222.embed.Chess.com", "dialMode: valid\nstrict: false\nmethod: embed\ndrop: auto\ndecoy name: chess.com\n"},
		{"Decoy222.hex.md5.1603010006010203040506", "dialMode: valid\nstrict: false\nmethod: hex\ndrop: md5\n"},
		{"Decoy222.256.a.com", ""},
		{"256.a.com", ""},
		{"ttl.example.com", "dialMode: valid\nstrict: false\nmethod: hello\ndrop: auto\ndecoy name: ttl.example.com\n"},
		{"ttl.10", ""},
		{"oob.0", ""},
	} {
		var b strings.Builder
		err := describeDecoy(&b, tc.in)
		if b.String() != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s: got %q, %v", tc.in, b.String(), err)
		}
	}
}

func TestHexDialMode(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`SIP/2.0 200 OK\r\n`, "Decoy222.hex.0x5349502f322e3020323030204f4b0d0a"},
		{"GET / HTTP/1.1\r\n", "Decoy222.hex.0x474554202f20485454502f312e310d0a"},
		{`a "b" \x41 cdef`, "Decoy222.hex.0x612022622220412063646566"},
		{`bad \q`, ""},
		{`abcdefghij`, ""},
	} {
		got, err := hexDialMode(tc.in)
		if err != nil {
			got = ""
		}
		if got != tc.want {
			t.Errorf("%q: got %q, %v", tc.in, got, err)
		}
	}
}
