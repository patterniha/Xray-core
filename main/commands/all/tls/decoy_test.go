package tls

import (
	"strings"
	"testing"
)

func TestDescribeDecoy(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"Decoy222.strict.swap.17.chess.com", "dialMode: valid\nstrict: true\ndns: false\nmethod: swap\ndrop: ttl 17\ndecoy name: chess.com\n"},
		{"Decoy222.embed.Chess.com", "dialMode: valid\nstrict: false\ndns: false\nmethod: embed\ndrop: auto\ndecoy name: chess.com\n"},
		{"Decoy222.hex.md5.160301000401020304", "dialMode: valid\nstrict: false\ndns: false\nmethod: hex\ndrop: md5\n"},
		{"dns.get.chess.com", "dialMode: valid\nstrict: false\ndns: true\nmethod: get\ndrop: auto\ndecoy name: chess.com\n"},
		{"Decoy222.256.a.com", ""},
		{"256.a.com", ""},
		{"ttl.example.com", "dialMode: valid\nstrict: false\ndns: false\nmethod: hello\ndrop: auto\ndecoy name: ttl.example.com\n"},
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
		{`SIP/2.0\r\n`, "Decoy222.hex.0x5349502f322e300d0a"},
		{"GET / \r\n", "Decoy222.hex.0x474554202f200d0a"},
		{`a "b" \x41`, "Decoy222.hex.0x61202262222041"},
		{`bad \q`, ""},
		{`abcde`, ""},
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
