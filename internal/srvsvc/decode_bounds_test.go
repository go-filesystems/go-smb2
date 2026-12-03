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
		{0, 12, 12, true},
		{0, 11, 12, false}, // no room for the fields after the entries
		{1, 24, 12, true},  // the array, and nothing for strings
		{1, 23, 12, false},
		{0x40000000, 1 << 24, 12, false}, // 2^30*12 wraps to 0 in 32 bits
		{0x15555556, 1 << 24, 12, false}, // 2^32/12+1
		{0xffffffff, 1 << 30, 4, false},  // no stub is that large
		{1 << 20, 1<<22 + trailerSize, 4, true},
		{(1 << 20) + 1, 1<<22 + trailerSize, 4, false}, // one more does not
		{1, -1, 4, false},
		{1, 100, 0, false},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("entryCountFits(%#x, %d, %d) panicked: %v", tt.count, tt.remaining, tt.entrySize, r)
				}
			}()
			if got := entryCountFits(tt.count, tt.remaining, tt.entrySize); got != tt.want {
				t.Errorf("entryCountFits(%#x, %d, %d) = %v, want %v", tt.count, tt.remaining, tt.entrySize, got, tt.want)
			}
		}()
	}
}

// A name or remark whose referent is NULL is not in the stub (C706 section
// 14.3.4.2: a NULL pointer has no referent), so a valid reply may hold entries
// and no strings at all.
func TestDecodeNullNameReferents(t *testing.T) {
	cases := map[string]struct {
		stub  []byte
		count int
		types []uint32
	}{
		// level, switch, container, count, array, max, entries, total, resume, status
		"level 1": {stub(1, 1, 1, 2, 1, 2, 0, 2, 0, 0, 3, 0, 2, 0, 0), 2, []uint32{2, 3}},
		"level 0": {stub(0, 0, 1, 2, 1, 2, 0, 0, 2, 0, 0), 2, []uint32{0, 0}},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			shares, ret, ok := NetShareEnumAllResponseDecoder(tt.stub).Decode()
			if !ok || ret != 0 || len(shares) != tt.count {
				t.Fatalf("Decode = %v, %d, %v; want %d shares", shares, ret, ok, tt.count)
			}
			for i, s := range shares {
				if s.Name != "" || s.Comment != "" || s.Type != tt.types[i] {
					t.Errorf("share %d = %+v", i, s)
				}
			}
			// The same stub without its last word is truncated, not valid.
			if _, _, ok := NetShareEnumAllResponseDecoder(tt.stub[:len(tt.stub)-4]).Decode(); ok {
				t.Error("a truncated stub was accepted")
			}
		})
	}
}

// decodeAllocation returns what Decode allocates for a level 0 stub of size
// bytes made of NULL entries and claiming count of them, and whether it was
// accepted.
func decodeAllocation(size int, count uint32) (alloc uint64, ok bool) {
	b := make([]byte, size)
	copy(b, stub(0, 0, 1, count, 1, count))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, ok = NetShareEnumAllResponseDecoder(b).Decode()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, ok
}

// A level 0 stub of 16 MiB (the largest the client reads) of NULL entries used
// to get an allocation of ten times its size for the largest count that its
// array can hold. The test probes the largest count the check accepts, and the
// one after it.
func TestDecodeAllocationIsBoundedByTheStub(t *testing.T) {
	const size = 16 << 20
	arr := uint64(size - 24) // from the first entry to the end
	worst := maxAllocRatio * arr / uint64(shareInfoSize)
	if byArray := (arr - trailerSize) / 4; byArray < worst {
		worst = byArray
	}
	alloc, ok := decodeAllocation(size, uint32(worst))
	if !ok {
		t.Fatalf("the largest count of NULL entries that fits (%d) was refused", worst)
	}
	if limit := uint64(maxAllocRatio)*size + 1<<20; alloc > limit {
		t.Fatalf("Decode allocated %d bytes for a %d byte stub, more than %d", alloc, size, limit)
	}
	alloc, ok = decodeAllocation(size, uint32(worst)+1)
	if ok {
		t.Fatal("one entry more than the bound was accepted")
	}
	if alloc > 8<<20 {
		t.Fatalf("Decode allocated %d bytes for a refused stub", alloc)
	}
	// The count the previous bound accepted.
	if alloc, ok = decodeAllocation(size, uint32(size-24-12)/4); ok || alloc > 8<<20 {
		t.Fatalf("a count that fills the whole array: ok=%v, %d bytes", ok, alloc)
	}
}

// At both levels, the stub that the old bound accepted (as many NULL entries as
// its array can hold, with room for the trailer) allocated 10 and 3.5 times its
// size; what is allocated is now bounded by maxAllocRatio times the stub, and
// level 0 is refused.
func TestDecodeAllocationPerStubByteAtBothLevels(t *testing.T) {
	const size = 16 << 20
	for _, level := range []uint32{0, 1} {
		esz := 4
		if level == 1 {
			esz = 12
		}
		b := make([]byte, size)
		n := uint32((size - 24 - trailerSize) / esz)
		copy(b, stub(level, level, 1, n, 1, n))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		shares, _, ok := NetShareEnumAllResponseDecoder(b).Decode()
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		if float64(alloc)/size > maxAllocRatio+0.1 {
			t.Errorf("level %d: %d bytes allocated for a %d byte stub (ok=%v, %d shares)", level, alloc, size, ok, len(shares))
		}
		if level == 0 && ok {
			t.Errorf("level 0: %d NULL entries at 40 bytes each were accepted", n)
		}
	}
}

// Entries whose referents are not NULL announce strings that the stub does not
// hold: the stub is refused before the entries are allocated, whichever of the
// name and the remark announces them. The counts keep the ratio and the array
// check satisfied, so that only the count of referents refuses them.
func TestDecodeReferentsAreCountedBeforeAllocating(t *testing.T) {
	const size = 4 << 20
	arr := size - 24
	for _, tt := range []struct {
		name          string
		level         uint32
		entrySize     int
		nameRef, rRef uint32
		count         int
	}{
		{"level 0 name", 0, 4, 1, 0, arr / 10},
		{"level 1 name", 1, 12, 1, 0, arr / 16},
		{"level 1 remark", 1, 12, 0, 1, arr / 16},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := make([]byte, size)
			copy(b, stub(tt.level, tt.level, 1, uint32(tt.count), 1, uint32(tt.count)))
			for i := 0; i < tt.count; i++ {
				e := b[24+i*tt.entrySize:]
				le.PutUint32(e[0:4], tt.nameRef)
				if tt.entrySize == 12 {
					le.PutUint32(e[8:12], tt.rRef)
				}
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, ok := NetShareEnumAllResponseDecoder(b).Decode()
			runtime.ReadMemStats(&after)
			if ok {
				t.Fatal("referents without strings were accepted")
			}
			if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
				t.Fatalf("%d bytes allocated for a stub that is refused", alloc)
			}
		})
	}
}

// Entries that name their shares are not limited by the ratio.
func TestDecodeNamedSharesAreWithinTheRatio(t *testing.T) {
	// level 0, one entry with a referent, an empty name; then the tail.
	b := stub(0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0)
	shares, _, ok := NetShareEnumAllResponseDecoder(b).Decode()
	if !ok || len(shares) != 1 {
		t.Fatalf("Decode = %v, %v", shares, ok)
	}
}

// Referents without their strings: the array claims more than the stub holds.
func TestDecodeNonNullReferentsNeedTheirStrings(t *testing.T) {
	// two entries, both with a name referent, and no string in the stub.
	b := stub(0, 0, 1, 2, 1, 2, 1, 1, 2, 0, 0)
	if _, _, ok := NetShareEnumAllResponseDecoder(b).Decode(); ok {
		t.Fatal("a stub without the strings its referents announce was accepted")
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
