package ntlm

import "testing"

func newChallenge(t testing.TB) []byte {
	srv := NewServer("srv")
	srv.AddAccount("user", "pass")
	c := &Client{User: "user", Password: "pass", Domain: "D", Workstation: "W"}
	nmsg, err := c.Negotiate()
	if err != nil {
		t.Fatal(err)
	}
	cmsg, err := srv.Challenge(nmsg)
	if err != nil {
		t.Fatal(err)
	}
	return cmsg
}

// FuzzClientAuthenticate: the challenge message comes from the server.
func FuzzClientAuthenticate(f *testing.F) {
	f.Add(newChallenge(f))
	f.Fuzz(func(t *testing.T, cmsg []byte) {
		c := &Client{User: "user", Password: "pass", Domain: "D", Workstation: "W", TargetSPN: "cifs/h"}
		if _, err := c.Negotiate(); err != nil {
			t.Fatal(err)
		}
		_, _ = c.Authenticate(cmsg)
	})
}

// FuzzParseAvPairs: the target info is server controlled.
func FuzzParseAvPairs(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{MsvAvFlags, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, ok := parseAvPairs(b); ok {
			if v, ok := m[MsvAvFlags]; ok && len(v) != 4 {
				t.Fatalf("MsvAvFlags of %d bytes accepted", len(v))
			}
		}
		e := newTargetInfoEncoder(b, []byte("c\x00i\x00"))
		if e == nil {
			return
		}
		dst := make([]byte, e.size())
		e.encode(dst)
	})
}

// FuzzUnseal: signed and sealed messages come from the server.
func FuzzUnseal(f *testing.F) {
	f.Add(make([]byte, 20))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &Session{}
		_, _, _ = s.Unseal(nil, b, 0)
	})
}

func TestUnsealRefusesMessageShorterThanSignature(t *testing.T) {
	for _, n := range []int{0, 1, 15} {
		if _, _, err := (&Session{}).Unseal(nil, make([]byte, n), 0); err == nil {
			t.Errorf("a message of %d bytes was accepted", n)
		}
	}
	// 16 bytes is a signature with an empty body: it passes the length check
	// and is then judged on its signature, which is not a length error.
	if _, _, err := (&Session{}).Unseal(nil, make([]byte, 16), 0); err != nil && err.Error() == "message shorter than its signature" {
		t.Error("a message of exactly 16 bytes was refused as too short")
	}
}

func TestAvFlagsWithEmptyValueIsRefused(t *testing.T) {
	// MsvAvFlags with AvLen 0, then MsvAvEOL
	if _, ok := parseAvPairs([]byte{MsvAvFlags, 0, 0, 0, 0, 0, 0, 0}); ok {
		t.Fatal("MsvAvFlags with AvLen 0 accepted")
	}
	if _, ok := parseAvPairs([]byte{MsvAvFlags, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0}); !ok {
		t.Fatal("well-formed MsvAvFlags refused")
	}
}

func TestAvFixedSizeValuesAreChecked(t *testing.T) {
	eol := []byte{0, 0, 0, 0}
	for _, tc := range []struct {
		name string
		id   uint16
		size int
	}{
		{"MsvAvTimestamp", MsvAvTimestamp, 8},
		{"MsvAvChannelBindings", MsvAvChannelBindings, 16},
	} {
		build := func(n int) []byte {
			b := []byte{byte(tc.id), byte(tc.id >> 8), byte(n), byte(n >> 8)}
			b = append(b, make([]byte, n)...)
			return append(b, eol...)
		}
		if _, ok := parseAvPairs(build(tc.size)); !ok {
			t.Errorf("%s: well-formed value refused", tc.name)
		}
		for _, n := range []int{0, tc.size - 1, tc.size + 1} {
			if _, ok := parseAvPairs(build(n)); ok {
				t.Errorf("%s: value of %d bytes accepted", tc.name, n)
			}
		}
	}
}
