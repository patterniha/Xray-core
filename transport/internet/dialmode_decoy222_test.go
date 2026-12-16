package internet

import "testing"

func TestCheckDialMode(t *testing.T) {
	for _, tc := range []struct {
		in    string
		decoy bool
		embed bool
		name  string
		ttl   int
	}{
		{"", false, false, "", 0},
		{"oob.0;ttl.1,10", false, false, "", 0},
		{"Decoy222.chatgpt.com", true, false, "", 0},
		{"Decoy222.auto.chatgpt.com", true, false, "", 0},
		{"Decoy222.17.a.b.example.com", true, false, "", 0},
		{"Decoy222.swap.md5.chatgpt.com", true, false, "", 0},
		{"Decoy222.fullhello.md5.chatgpt.com", true, false, "", 0},
		{"Decoy222.embed.a.com", true, true, "a.com", 1},
		{"Decoy222.strict.embed.9.A.com", true, true, "a.com", 9},
	} {
		o, err := CheckDialMode(tc.in)
		if err != nil || (o != nil) != tc.decoy {
			t.Errorf("%q: %v, %v", tc.in, o, err)
			continue
		}
		if o != nil && (o.Embedded() != tc.embed || tc.embed && (o.EmbedName() != tc.name || o.EmbedTTL() != tc.ttl)) {
			t.Errorf("%q: embed %v, name %q, ttl %d", tc.in, o.Embedded(), o.EmbedName(), o.EmbedTTL())
		}
	}
	for _, in := range []string{
		"Decoy222", "Decoy222.auto", "Decoy222.auto.", "Decoy222.0.a.com", "Decoy222.256.a.com",
		"Decoy222.auto.1.2.3.4", "Decoy222.auto.a.com.", "Decoy222.auto.a b.com", "decoy222.auto.a.com",
		"Decoy222.auto.a.com;", "Decoy222.auto.a.com;oob.0", "ttl.1;Decoy222.auto.a.com",
		"Decoy222.auto.a.com;Decoy222.5.b.com", "Decoy222.embed", "Decoy222.embed.ipopt.a.com",
		"Decoy222.embed.md5.a.com", "Decoy222.embed.auto-ipopt.a.com", "Decoy222.embed.a.com;ttl.1",
	} {
		if _, err := CheckDialMode(in); err == nil {
			t.Errorf("%q must be refused", in)
		}
	}
}
