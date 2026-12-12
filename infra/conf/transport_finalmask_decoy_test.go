package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/transport/internet/finalmask/decoy"
)

func TestDecoyMaskBuild(t *testing.T) {
	cases := []struct {
		json string
		want *decoy.Config
	}{
		{`{"sni":"hcaptcha.com"}`, &decoy.Config{Method: decoy.Method_SNI, Sni: "hcaptcha.com", NoopFallback: true}},
		{`{"method":"name","sni":"a.example.com","drop":"auto"}`, &decoy.Config{Method: decoy.Method_NAME, Sni: "a.example.com", NoopFallback: true}},
		{`{"method":"record","sni":"example.com","drop":8}`, &decoy.Config{Method: decoy.Method_RECORD, Sni: "example.com", Drop: decoy.Drop_TTL, Ttl: 8}},
		{`{"method":"hello","sni":"example.com","drop":"ip-options"}`, &decoy.Config{Method: decoy.Method_HELLO, Sni: "example.com", Drop: decoy.Drop_IP_OPTIONS}},
		{`{"method":"sni","sni":"example.com","drop":"md5"}`, &decoy.Config{Method: decoy.Method_SNI, Sni: "example.com", Drop: decoy.Drop_MD5}},
	}
	for _, c := range cases {
		var mask DecoyMask
		if err := json.Unmarshal([]byte(c.json), &mask); err != nil {
			t.Fatal(err)
		}
		built, err := mask.Build()
		if err != nil {
			t.Fatalf("%s: %v", c.json, err)
		}
		got := built.(*decoy.Config)
		if got.Method != c.want.Method || got.Sni != c.want.Sni || got.Drop != c.want.Drop || got.Ttl != c.want.Ttl || got.NoopFallback != c.want.NoopFallback {
			t.Fatalf("%s: got %v", c.json, got)
		}
	}
}

func TestDecoyMaskBuildRejects(t *testing.T) {
	for _, s := range []string{
		`{}`,
		`{"sni":"exa mple.com"}`,
		`{"method":"bogus","sni":"example.com"}`,
		`{"sni":"example.com","drop":0}`,
		`{"sni":"example.com","drop":256}`,
		`{"sni":"example.com","drop":-1}`,
		`{"sni":"example.com","drop":"noop"}`,
		`{"sni":"example.com","drop":true}`,
		`{"sni":"example.com","drop":"MD5"}`,
	} {
		var mask DecoyMask
		if err := json.Unmarshal([]byte(s), &mask); err != nil {
			t.Fatal(err)
		}
		if _, err := mask.Build(); err == nil {
			t.Errorf("%s must be refused", s)
		}
	}
}

func TestDecoyMaskInFinalMask(t *testing.T) {
	var config StreamConfig
	if err := json.Unmarshal([]byte(`{"finalmask":{"tcp":[{"type":"decoy","settings":{"method":"sni","sni":"hcaptcha.com"}}]}}`), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Tcpmasks) != 1 {
		t.Fatalf("got %d tcp masks", len(built.Tcpmasks))
	}
	instance, err := built.Tcpmasks[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := instance.(*decoy.Config); !ok || c.Sni != "hcaptcha.com" || c.Method != decoy.Method_SNI {
		t.Fatalf("got %#v", instance)
	}
}

func TestMirageSNIBuild(t *testing.T) {
	cases := []struct {
		json string
		want *decoy.Config
	}{
		{`{"decoy_sni":"chatgpt.com"}`, &decoy.Config{Method: decoy.Method_HELLO, Sni: "chatgpt.com", Drop: decoy.Drop_AUTO}},
		{`{"decoy_sni":"chatgpt.com","ttl":"auto","noop":true}`, &decoy.Config{Method: decoy.Method_HELLO, Sni: "chatgpt.com", Drop: decoy.Drop_AUTO, NoopFallback: true}},
		{`{"decoy_sni":"chatgpt.com","ttl":16}`, &decoy.Config{Method: decoy.Method_HELLO, Sni: "chatgpt.com", Drop: decoy.Drop_TTL, Ttl: 16}},
	}
	for _, c := range cases {
		var mask MirageSNI
		if err := json.Unmarshal([]byte(c.json), &mask); err != nil {
			t.Fatal(err)
		}
		built, err := mask.Build()
		if err != nil {
			t.Fatalf("%s: %v", c.json, err)
		}
		got := built.(*decoy.Config)
		if got.Method != c.want.Method || got.Sni != c.want.Sni || got.Drop != c.want.Drop || got.Ttl != c.want.Ttl || got.NoopFallback != c.want.NoopFallback {
			t.Fatalf("%s: got %v", c.json, got)
		}
	}
	for _, s := range []string{
		`{}`,
		`{"ttl":"auto"}`,
		`{"decoy_sni":"chat gpt.com"}`,
		`{"decoy_sni":"1.2.3.4"}`,
		`{"decoy_sni":"."}`,
		`{"decoy_sni":"chatgpt.com."}`,
		`{"decoy_sni":"a..b"}`,
		`{"decoy_sni":"chatgpt.com","ttl":0}`,
		`{"decoy_sni":"chatgpt.com","ttl":256}`,
		`{"decoy_sni":"chatgpt.com","ttl":"fast"}`,
		`{"decoy_sni":"chatgpt.com","ttl":16,"noop":true}`,
	} {
		var mask MirageSNI
		if err := json.Unmarshal([]byte(s), &mask); err != nil {
			t.Fatal(err)
		}
		if _, err := mask.Build(); err == nil {
			t.Errorf("%s must be refused", s)
		}
	}
	var config StreamConfig
	if err := json.Unmarshal([]byte(`{"finalmask":{"tcp":[{"type":"mirage-sni","settings":{"decoy_sni":"chatgpt.com"}}]}}`), &config); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}
	var gone StreamConfig
	if err := json.Unmarshal([]byte(`{"finalmask":{"tcp":[{"type":"sni-ttl-noop","settings":{"fake_sni":"chatgpt.com"}}]}}`), &gone); err != nil {
		t.Fatal(err)
	}
	if _, err := gone.Build(); err == nil {
		t.Fatal("sni-ttl-noop must be refused")
	}
}
