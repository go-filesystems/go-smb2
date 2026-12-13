package smb2

// ----------------------------------------------------------------------------
// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31.4)
//
// Dialects 3.0 and 3.0.2 do not authenticate the NEGOTIATE exchange; the client
// repeats what it offered and the server repeats what it answered, signed,
// after the tree connect.

// ValidateNegotiateInfoRequest is the IOCTL input buffer.
type ValidateNegotiateInfoRequest struct {
	Capabilities uint32
	Guid         [16]byte
	SecurityMode uint16
	Dialects     []uint16
}

func (c *ValidateNegotiateInfoRequest) Size() int {
	return 24 + 2*len(c.Dialects)
}

func (c *ValidateNegotiateInfoRequest) Encode(b []byte) {
	le.PutUint32(b[:4], c.Capabilities)
	copy(b[4:20], c.Guid[:])
	le.PutUint16(b[20:22], c.SecurityMode)
	le.PutUint16(b[22:24], uint16(len(c.Dialects)))
	for i, d := range c.Dialects {
		le.PutUint16(b[24+2*i:], d)
	}
}

// ValidateNegotiateInfoResponse is the IOCTL output buffer.
type ValidateNegotiateInfoResponse struct {
	Capabilities uint32
	Guid         [16]byte
	SecurityMode uint16
	Dialect      uint16
}

func (c *ValidateNegotiateInfoResponse) Size() int {
	return 24
}

func (c *ValidateNegotiateInfoResponse) Encode(b []byte) {
	le.PutUint32(b[:4], c.Capabilities)
	copy(b[4:20], c.Guid[:])
	le.PutUint16(b[20:22], c.SecurityMode)
	le.PutUint16(b[22:24], c.Dialect)
}

type ValidateNegotiateInfoResponseDecoder []byte

func (r ValidateNegotiateInfoResponseDecoder) IsInvalid() bool {
	return len(r) != 24
}

func (r ValidateNegotiateInfoResponseDecoder) Capabilities() uint32 {
	return le.Uint32(r[:4])
}

func (r ValidateNegotiateInfoResponseDecoder) Guid() []byte {
	return r[4:20]
}

func (r ValidateNegotiateInfoResponseDecoder) SecurityMode() uint16 {
	return le.Uint16(r[20:22])
}

func (r ValidateNegotiateInfoResponseDecoder) Dialect() uint16 {
	return le.Uint16(r[22:24])
}
