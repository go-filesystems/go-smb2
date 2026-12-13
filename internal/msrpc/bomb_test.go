package msrpc

import (
	"runtime"
	"testing"
)

// Bomb: response fragments whose frag_length, auth_length or alloc_hint claim
// far more than the bytes present. The decoder must refuse them (IsInvalid)
// and ReadResponse must neither allocate from alloc_hint nor read on.
func TestOversizedFragmentFieldsRefused(t *testing.T) {
	hdr := func(fragLen, authLen uint16, allocHint uint32) []byte {
		b := []byte{5, 0, RPC_TYPE_RESPONSE, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		le16 := func(o int, v uint16) { b[o], b[o+1] = byte(v), byte(v>>8) }
		le16(8, fragLen)
		le16(10, authLen)
		b[16], b[17], b[18], b[19] = byte(allocHint), byte(allocHint>>8), byte(allocHint>>16), byte(allocHint>>24)
		return b
	}
	for name, b := range map[string][]byte{
		"frag_length 64 KiB": hdr(0xffff, 0, 0),
		"auth_length 64 KiB": hdr(24, 0xffff, 0),
		"auth_length = frag": hdr(24, 24, 0),
	} {
		t.Run(name, func(t *testing.T) {
			if !NewResponseDecoder(b).IsInvalid() {
				t.Fatal("the decoder accepted an oversized field")
			}
			var a, c runtime.MemStats
			runtime.ReadMemStats(&a)
			stub, err := ReadResponse(b, 1, func([]byte) (int, error) { return 0, nil })
			runtime.ReadMemStats(&c)
			if err == nil || stub != nil {
				t.Fatalf("ReadResponse accepted it: %d bytes, %v", len(stub), err)
			}
			if n := c.TotalAlloc - a.TotalAlloc; n > 1<<20 {
				t.Fatalf("refusal allocated %d bytes", n)
			}
		})
	}

	// alloc_hint is only a hint: 4 GiB of it with a small, complete fragment
	// must not make ReadResponse allocate 4 GiB.
	b := hdr(24, 0, 0xffffffff)
	b[3] = 3 // first | last
	var a, c runtime.MemStats
	runtime.ReadMemStats(&a)
	stub, err := ReadResponse(b, 1, func([]byte) (int, error) { return 0, nil })
	runtime.ReadMemStats(&c)
	if err != nil || len(stub) != 0 {
		t.Fatalf("a complete empty response was refused: %d bytes, %v", len(stub), err)
	}
	if n := c.TotalAlloc - a.TotalAlloc; n > 1<<20 {
		t.Fatalf("alloc_hint of 4 GiB made ReadResponse allocate %d bytes", n)
	}
}
