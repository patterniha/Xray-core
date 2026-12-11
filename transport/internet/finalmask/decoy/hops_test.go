package decoy

import (
	"testing"
	"time"
)

func TestHopsConverge(t *testing.T) {
	for _, server := range []int{1, 3, 5, 8, 9, 12, 17, 30, 64} {
		h := newHopCache()
		for i := 0; i < 20; i++ {
			p := h.probeTTL("ip")
			if p == 0 {
				break
			}
			h.learn("ip", p, p >= server)
		}
		if h.probeTTL("ip") != 0 {
			t.Fatalf("server at %d: still probing", server)
		}
		d := h.drop("ip", false, false)
		want := server - hopMargin
		if want < 1 {
			if d.kind == dropTTL {
				t.Fatalf("server at %d: got %v, a TTL can't drop it", server, d)
			}
			continue
		}
		if d.kind != dropTTL || d.ttl != want {
			t.Fatalf("server at %d: got %v, want TTL %d", server, d, want)
		}
	}
}

func TestHopsFirstProbeDecidesTheDrop(t *testing.T) {
	h := newHopCache()
	if p := h.probeTTL("a"); p != hopFirstProbe {
		t.Fatalf("first probe %d", p)
	}
	h.learn("a", hopFirstProbe, false)
	if d := h.drop("a", false, true); d.kind != dropTTL || d.ttl != hopFirstProbe {
		t.Fatalf("a probe that died is a safe TTL: %v", d)
	}
	h.learn("b", hopFirstProbe, true)
	if d := h.drop("b", false, true); d.kind != dropMD5 {
		t.Fatalf("no dying TTL known yet: want TCP MD5, got %v", d)
	}
	if d := h.drop("b", false, false); d.kind != dropOptions {
		t.Fatalf("no MD5 on IPv4: want IP options, got %v", d)
	}
	if d := h.drop("b", true, false); d.usable(true) {
		t.Fatalf("no MD5 on IPv6: nothing usable, got %v", d)
	}
}

func TestHopsReachedFeedback(t *testing.T) {
	h := newHopCache()
	h.learn("a", 10, false)
	h.learn("a", 11, true)
	if d := h.drop("a", false, true); d.ttl != 9 {
		t.Fatalf("got %v", d)
	}
	h.reached("a", decoyDrop{kind: dropTTL, ttl: 9})
	if d := h.drop("a", false, true); d.kind == dropTTL && d.ttl >= 9 {
		t.Fatalf("a TTL that reached the server must not be used again: %v", d)
	}
	h.reached("a", decoyDrop{kind: dropMD5})
	h.reached("a", decoyDrop{kind: dropOptions})
	if h.probeTTL("a") == 0 {
		t.Fatal("after the feedback the hop count must be searched again")
	}
}

func TestHopsExpire(t *testing.T) {
	h := newHopCache()
	now := time.Now()
	h.now = func() time.Time { return now }
	h.learn("a", 5, false)
	now = now.Add(hopLifetime + time.Second)
	h.probeTTL("b")
	if _, ok := h.m["a"]; ok {
		t.Fatal("an unused entry must expire")
	}
}

func TestDrop(t *testing.T) {
	if (decoyDrop{}).usable(false) || (decoyDrop{kind: dropOptions}).usable(true) || (decoyDrop{kind: dropTTL}).usable(false) {
		t.Error("nothing, IPv6 options and TTL 0 can't drop")
	}
	if !(decoyDrop{kind: dropTTL, ttl: 3}).usable(true) || !(decoyDrop{kind: dropOptions}).usable(false) || !(decoyDrop{kind: dropMD5}).usable(true) {
		t.Error("TTL, IPv4 options and MD5 drop")
	}
}

func TestSplitFirst(t *testing.T) {
	b, p, ok := decoyPlan{pre: []byte("ab"), real: []byte("x"), decoy: []byte("y")}.splitFirst()
	if !ok || string(b) != "a" || string(p.pre) != "b" {
		t.Fatalf("pre: %q %+v", b, p)
	}
	b, p, ok = decoyPlan{real: []byte("\x16real"), decoy: []byte("\x16fake")}.splitFirst()
	if !ok || string(b) != "\x16" || string(p.real) != "real" || string(p.decoy) != "fake" {
		t.Fatalf("real: %q %+v", b, p)
	}
	if _, _, ok = (decoyPlan{real: []byte("ab"), decoy: []byte("cd")}).splitFirst(); ok {
		t.Fatal("a first byte that differs can't be probed")
	}
}
