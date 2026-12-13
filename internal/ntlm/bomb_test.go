package ntlm

import (
	"runtime"
	"testing"
)

// allocated runs f and returns the bytes it allocated (TotalAlloc is
// monotonic, so a free in between cannot hide an allocation).
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// Bomb: a challenge whose length and offset fields claim 4 GiB. The decoder
// must refuse it (an error, not a panic or a slice beyond the message) and
// must not allocate in proportion to the claimed size.
func TestChallengeMessageOversizedFieldsRefused(t *testing.T) {
	nmsg := make([]byte, 32)
	le.PutUint32(nmsg[12:], NTLMSSP_REQUEST_TARGET|NTLMSSP_NEGOTIATE_TARGET_INFO)

	build := func(nameLen, nameOff, infoLen, infoOff uint32) []byte {
		c := make([]byte, 56)
		copy(c, signature)
		le.PutUint32(c[8:], NtLmChallenge)
		le.PutUint16(c[12:], uint16(nameLen))
		le.PutUint16(c[14:], uint16(nameLen))
		le.PutUint32(c[16:], nameOff)
		le.PutUint32(c[20:], NTLMSSP_REQUEST_TARGET|NTLMSSP_NEGOTIATE_TARGET_INFO)
		le.PutUint16(c[40:], uint16(infoLen))
		le.PutUint16(c[42:], uint16(infoLen))
		le.PutUint32(c[44:], infoOff)
		return c
	}
	for name, c := range map[string][]byte{
		"target name offset 4 GiB":       build(0, 0xffffffff, 0, 56),
		"target name length 64 KiB":      build(0xffff, 56, 0, 56),
		"target name offset+length wrap": build(0x30, 0xffffffe0, 0, 56), // 0xffffffe0+0x30 wraps to 0x10 in 32 bits
		"target info offset 4 GiB":       build(0, 56, 0, 0xffffffff),
		"target info length 64 KiB":      build(0, 56, 0xffff, 56),
		"target info offset+length wrap": build(0, 56, 0x30, 0xffffffe0), // wraps to 0x10 in 32 bits
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			n := allocated(func() { _, err = UnmarshalChallengeMessage(c, nmsg, "cifs/h") })
			if err == nil {
				t.Fatal("an oversized field was accepted")
			}
			if n > 1<<20 {
				t.Fatalf("refusal allocated %d bytes", n)
			}
		})
	}
}

// Bomb: an attribute list claiming 64 KiB of value in a 12-byte buffer.
func TestAvPairOversizedLengthRefused(t *testing.T) {
	b := []byte{MsvAvNbDomainName, 0, 0xff, 0xff, 'A', 'A', 'A', 'A', 0, 0, 0, 0}
	var ok bool
	n := allocated(func() { _, ok = parseAvPairs(b) })
	if ok {
		t.Fatal("an attribute longer than the buffer was accepted")
	}
	if n > 1<<20 {
		t.Fatalf("refusal allocated %d bytes", n)
	}
}
