package spnego

import (
	"encoding/asn1"
	"testing"
)

// FuzzDecode: SPNEGO tokens come from the server.
func FuzzDecode(f *testing.F) {
	init, _ := EncodeNegTokenInit([]asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}}, []byte("token"))
	resp, _ := EncodeNegTokenResp(1, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}, []byte("token"), nil)
	f.Add(init)
	f.Add(resp)
	f.Add([]byte{0x60, 0x03, 0x06, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeNegTokenInit(b)
		_, _ = DecodeNegTokenResp(b)
	})
}
