package smb2

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net"
	"runtime"
	rtdebug "runtime/debug"
	"testing"
	"time"

	"github.com/go-filesystems/go-smb2/internal/smb2"
)

// wildcardServer answers every request with the SMB2 wildcard dialect (0x02FF)
// and counts the negotiate requests it saw.
func wildcardServer(t *testing.T, requests *int) net.Conn {
	t.Helper()
	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	go func() {
		st := direct(sc)
		for {
			n, err := st.ReadSize()
			if err != nil {
				return
			}
			buf := make([]byte, n)
			if _, err := st.Read(buf); err != nil {
				return
			}
			*requests++
			resp := baseNegotiate(smb2.SMB2, 0)
			resp.Flags = smb2.SMB2_FLAGS_SERVER_TO_REDIR
			resp.MessageId = smb2.PacketCodec(buf).MessageId()
			resp.CreditRequestResponse = 1
			out := make([]byte, resp.Size())
			resp.Encode(out)
			if _, err := st.Write(out); err != nil {
				return
			}
		}
	}()
	return cc
}

// The wildcard reply answers an SMB1 negotiate; to an SMB2 negotiate it is a
// refusal, with no retry that would let a forged reply pin the offer to 2.1,
// and the shared Negotiator is left untouched.
func TestWildcardDialectRefused(t *testing.T) {
	var requests int
	d := &Dialer{
		Negotiator: Negotiator{},
		Initiator:  &NTLMInitiator{User: "u", Password: "p"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.DialConn(ctx, wildcardServer(t, &requests), "h")
	if !refusedWith(err, "wildcard dialect (0x02FF)") {
		t.Fatalf("a 0x02FF reply was not refused as such: %v", err)
	}
	if requests != 1 {
		t.Fatalf("want exactly 1 negotiate request, saw %d", requests)
	}
	if d.Negotiator.SpecifiedDialect != smb2.UnknownSMB {
		t.Fatalf("the shared Negotiator was modified: SpecifiedDialect=%#x", d.Negotiator.SpecifiedDialect)
	}
}

// Bomb: a server frame header claiming a 16 MiB message, as a negotiate
// reply, must be refused before the buffer is allocated. The process runs under
// a 64 MiB memory limit and the allocation counter proves nothing near 16 MiB
// was taken.
func TestFrameLengthBombRefused(t *testing.T) {
	old := rtdebug.SetMemoryLimit(64 << 20)
	defer rtdebug.SetMemoryLimit(old)

	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	go func() {
		st := direct(sc)
		n, err := st.ReadSize()
		if err != nil {
			return
		}
		if _, err := st.Read(make([]byte, n)); err != nil {
			return
		}
		sc.Write([]byte{0x00, 0xff, 0xff, 0xff}) // 16 MiB - 1, no body follows
	}()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	d := &Dialer{Initiator: &NTLMInitiator{User: "u", Password: "p"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.DialConn(ctx, cc, "h")
	runtime.ReadMemStats(&after)
	if !refusedWith(err, "transport frame larger") {
		t.Fatalf("an oversized frame was not refused as such: %v", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Fatalf("%d bytes were allocated for a refused frame", got)
	}
}

func TestFrameLimit(t *testing.T) {
	var c conn
	if got := c.frameLimit(); got != minFrameLimit {
		t.Fatalf("limit before negotiation = %d", got)
	}
	c.maxReadSize, c.maxWriteSize, c.maxTransactSize = 1<<23, 1<<16, 1<<16
	c.setFrameLimit()
	if got := c.frameLimit(); got != 1<<24 {
		t.Fatalf("limit for 8 MiB reads = %d, want the 16 MiB cap", got)
	}
	c.maxReadSize, c.maxWriteSize, c.maxTransactSize = 1<<16, 1<<16, 1<<16
	c.setFrameLimit()
	if got := c.frameLimit(); got != minFrameLimit {
		t.Fatalf("limit for 64 KiB maxima = %d, want the floor", got)
	}
}

func TestValidateDecrypted(t *testing.T) {
	const sid = 0x1122334455667788
	mk := func() []byte {
		b := make([]byte, 64)
		p := smb2.PacketCodec(b)
		copy(p.ProtocolId(), []byte{0xfe, 'S', 'M', 'B'})
		p.SetStructureSize()
		p.SetSessionId(sid)
		return b
	}
	good := mk()
	if err := validateDecrypted(good, 64, sid); err != nil {
		t.Fatalf("a consistent message was refused: %v", err)
	}
	cases := map[string]struct {
		plain []byte
		size  uint32
		sid   uint64
		want  string
	}{
		"size mismatch":   {good, 65, sid, "OriginalMessageSize"},
		"size too small":  {good, 10, sid, "OriginalMessageSize"},
		"short plaintext": {good[:30], 30, sid, "invalid decrypted packet header"},
		"empty plaintext": {nil, 0, sid, "invalid decrypted packet header"},
		"bad magic":       {append([]byte{0xff}, good[1:]...), 64, sid, "invalid decrypted packet header"},
		"other session":   {good, 64, sid + 1, "session id"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateDecrypted(c.plain, c.size, c.sid); !refusedWith(err, c.want) {
				t.Fatalf("want a refusal containing %q, got %v", c.want, err)
			}
		})
	}
}

// FuzzValidateDecrypted: whatever plaintext a decrypt yields, validation either
// refuses it or leaves a packet whose header accessors cannot panic.
func FuzzValidateDecrypted(f *testing.F) {
	good := make([]byte, 64)
	copy(good, []byte{0xfe, 'S', 'M', 'B'})
	smb2.PacketCodec(good).SetStructureSize()
	f.Add(good, uint32(64), uint64(0))
	f.Add(good[:20], uint32(20), uint64(0))
	f.Add([]byte{}, uint32(0), uint64(7))
	f.Fuzz(func(t *testing.T, plain []byte, size uint32, sid uint64) {
		if validateDecrypted(plain, size, sid) != nil {
			return
		}
		p := smb2.PacketCodec(plain)
		if p.SessionId() != sid || int(size) != len(plain) {
			t.Fatal("validation accepted an inconsistent message")
		}
		_, _, _ = p.MessageId(), p.NextCommand(), p.Signature()
	})
}

// verify must accept the right MAC and refuse any single-bit change of it.
func TestSessionVerifyConstantTimeCompare(t *testing.T) {
	key := make([]byte, 16)
	s := &session{signer: hmac.New(sha256.New, key), verifier: hmac.New(sha256.New, key)}
	pkt := make([]byte, 80)
	p := smb2.PacketCodec(pkt)
	copy(p.ProtocolId(), []byte{0xfe, 'S', 'M', 'B'})
	p.SetStructureSize()
	p.SetFlags(smb2.SMB2_FLAGS_SIGNED)
	signed := s.sign(append([]byte{}, pkt...))
	if !s.verify(append([]byte{}, signed...)) {
		t.Fatal("a correct signature was refused")
	}
	for i := 0; i < 16; i++ {
		bad := append([]byte{}, signed...)
		smb2.PacketCodec(bad).Signature()[i] ^= 1
		if s.verify(bad) {
			t.Fatalf("a signature altered at byte %d was accepted", i)
		}
	}
}
