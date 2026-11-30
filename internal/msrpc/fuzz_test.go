package msrpc

import (
	"bytes"
	"testing"
)

// FuzzDecoders: bytes of an RPC fragment come from the server. A decoder that
// accepts them must not panic in an accessor.
func FuzzDecoders(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Add(append([]byte{5, 0, RPC_TYPE_RESPONSE, 3, 0x10, 0, 0, 0, 40, 0, 8, 0, 1, 0, 0, 0}, make([]byte, 40)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r := NewResponseDecoder(b); !r.IsInvalid() {
			_ = r.Stub()
			_, _, _ = r.AllocHint(), r.ContextId(), r.CancelCount()
		}
		if a := NewBindAckDecoder(b); !a.IsInvalid() {
			_, _, _ = a.MaxXmitFrag(), a.MaxRecvFrag(), a.AssocGroupId()
			_ = a.IsAccepted()
		}
		if fl := NewFaultDecoder(b); !fl.IsInvalid() {
			_ = fl.Status()
		}
		// whole read path, the first fragment arriving in two pieces
		rd := bytes.NewReader(b)
		half := len(b) / 2
		_, _ = ReadResponse(b[:half], 1, func(p []byte) (int, error) { return rd.Read(p) })
	})
}
