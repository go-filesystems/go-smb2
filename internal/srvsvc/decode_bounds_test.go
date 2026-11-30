package srvsvc

import (
	"testing"
)

func stub(words ...uint32) []byte {
	b := make([]byte, 4*len(words))
	for i, w := range words {
		le.PutUint32(b[4*i:], w)
	}
	return b
}

// TestDecodeHugeCountsAreRefused: counts taken from the wire are 32-bit; they
// must be bounded in 64 bits so that they cannot go negative (or wrap) where int
// is 32 bits wide. Run with GOARCH=386 to exercise the 32-bit case.
func TestDecodeHugeCountsAreRefused(t *testing.T) {
	cases := map[string][]byte{
		"entry count 2^31":   stub(1, 1, 1, 0x80000000, 1, 0x80000000),
		"entry count 2^32-1": stub(1, 1, 1, 0xffffffff, 1, 0xffffffff),
		// one entry whose name claims 2^31 UTF-16 code units
		"string length 2^31":   stub(1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0x80000000),
		"string length 2^32-1": stub(1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0xffffffff),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Decode panicked: %v", r)
				}
			}()
			shares, _, ok := NetShareEnumAllResponseDecoder(b).Decode()
			if ok || shares != nil {
				t.Fatalf("Decode accepted a truncated stub: ok=%v shares=%v", ok, shares)
			}
		})
	}
}

func FuzzNetShareEnumAllDecode(f *testing.F) {
	f.Add(stub(1, 1, 1, 0x80000000, 1, 0x80000000))
	f.Add(stub(1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0x80000000))
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, b []byte) {
		NetShareEnumAllResponseDecoder(b).Decode()
	})
}
