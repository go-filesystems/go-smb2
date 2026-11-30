package srvsvc

import (
	"runtime"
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

// TestEntryCountFits tests the bound itself, so that it can fail on a 64-bit
// machine: a 32-bit product count*entrySize would wrap for these counts.
func TestEntryCountFits(t *testing.T) {
	for _, tt := range []struct {
		count     uint32
		remaining int
		entrySize int
		want      bool
	}{
		{0, 0, 12, true},
		{1, 24, 12, true},
		{1, 23, 12, false},
		{0x40000000, 1 << 24, 12, false},   // 2^30*12 wraps to 0 in 32 bits
		{0x15555556, 1 << 24, 12, false},   // 2^32/12+1
		{0xffffffff, 1 << 30, 4, false},    // no stub is that large
		{1 << 20, 1 << 24, 4, true},        // 16 MiB hold 1M level 0 entries
		{(1 << 20) + 1, 1 << 24, 4, false}, // one more does not
		{1, -1, 4, false},
		{1, 100, 0, false},
	} {
		if got := entryCountFits(tt.count, tt.remaining, tt.entrySize); got != tt.want {
			t.Errorf("entryCountFits(%#x, %d, %d) = %v, want %v", tt.count, tt.remaining, tt.entrySize, got, tt.want)
		}
	}
}

// A level 0 stub of 16 MiB with a count that fills it used to allocate
// about 160 MB for the array alone.
func TestDecodeAllocationIsBoundedByTheStub(t *testing.T) {
	b := make([]byte, 16<<20)
	copy(b, stub(0, 0, 1, uint32(len(b)-24)/4, 1, uint32(len(b)-24)/4))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, ok := NetShareEnumAllResponseDecoder(b).Decode()
	runtime.ReadMemStats(&after)
	if ok {
		t.Fatal("a stub of null entries claiming 4M entries was accepted")
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Fatalf("Decode allocated %d bytes for a refused stub", got)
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
