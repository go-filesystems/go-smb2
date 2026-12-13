package spnego

import (
	"runtime"
	"testing"
)

// Bomb: DER headers claiming 4 GiB or 64 KiB of content in a few bytes. Both
// decoders must refuse, and must not allocate in proportion to the claim.
func TestOversizedDERLengthRefused(t *testing.T) {
	for name, b := range map[string][]byte{
		"init, 4-byte length 4 GiB":  {0x60, 0x84, 0xff, 0xff, 0xff, 0xff, 0x06, 0x01, 0x00},
		"init, 2-byte length 64 KiB": {0x60, 0x82, 0xff, 0xff, 0x06, 0x01, 0x00},
		"resp, 2-byte length 64 KiB": {0xa1, 0x82, 0xff, 0xff, 0x30, 0x82, 0xff, 0xfc, 0xa0, 0x03, 0x0a, 0x01, 0x01},
		"resp, 4-byte length 4 GiB":  {0xa1, 0x84, 0xff, 0xff, 0xff, 0xff, 0x30, 0x00},
	} {
		t.Run(name, func(t *testing.T) {
			var a, c runtime.MemStats
			runtime.ReadMemStats(&a)
			_, e1 := DecodeNegTokenInit(b)
			_, e2 := DecodeNegTokenResp(b)
			runtime.ReadMemStats(&c)
			if e1 == nil && e2 == nil {
				t.Fatal("an oversized length was accepted by both decoders")
			}
			// the decoder that matches the tag must refuse; the other refuses the tag
			if e1 == nil || e2 == nil {
				t.Fatalf("a decoder accepted it: init=%v resp=%v", e1, e2)
			}
			if n := c.TotalAlloc - a.TotalAlloc; n > 1<<20 {
				t.Fatalf("refusal allocated %d bytes", n)
			}
		})
	}
}
