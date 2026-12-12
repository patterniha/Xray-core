package internet

import "testing"

func TestParseDialModeFakeSni(t *testing.T) {
	// the option's own forms are tested in package decoy
	for _, in := range []string{"Spoof222.auto.chatgpt.com", "Spoof222.17.a.b.example.com", "Spoof222.record.md5.chatgpt.com"} {
		if opts, err := parseDialMode(in); err != nil || opts.fakeSni == nil {
			t.Errorf("%s: %+v, %v", in, opts, err)
		}
	}
	for _, bad := range []string{
		"Spoof222", "Spoof222.auto", "Spoof222.auto.", "Spoof222.0.a.com", "Spoof222.256.a.com",
		"Spoof222.fast.a.com", "Spoof222.auto.1.2.3.4", "Spoof222.auto.a.com.", "Spoof222.auto.a b.com",
		// acts on the same first write as oob and ttl
		"Spoof222.auto.a.com;oob.0", "ttl.1;Spoof222.auto.a.com", "Spoof222.auto.a.com;Spoof222.5.b.com",
	} {
		if _, err := parseDialMode(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
	if opts, err := parseDialMode("oob.0;ttl.1,10"); err != nil || opts.fakeSni != nil {
		t.Errorf("oob and ttl alone: %+v, %v", opts, err)
	}
}
