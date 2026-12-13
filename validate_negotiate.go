package smb2

import (
	"context"

	"github.com/go-filesystems/go-smb2/internal/smb2"
)

// negotiatedInfo is what the NEGOTIATE exchange carried, kept to be repeated
// in FSCTL_VALIDATE_NEGOTIATE_INFO. The server values are the raw ones, not
// the intersection with the client capabilities.
type negotiatedInfo struct {
	clientCaps uint32
	clientGuid [16]byte
	clientMode uint16
	dialects   []uint16
	serverCaps uint32
	serverGuid [16]byte
	serverMode uint16
}

// needsValidateNegotiate reports whether the dialect leaves the NEGOTIATE
// exchange unauthenticated: 3.1.1 covers it with the pre-authentication
// integrity hash, 2.x has no such IOCTL.
func needsValidateNegotiate(dialect uint16) bool {
	return dialect == smb2.SMB300 || dialect == smb2.SMB302
}

// validateNegotiate sends FSCTL_VALIDATE_NEGOTIATE_INFO on a freshly connected
// tree ([MS-SMB2] 3.2.5.5) and compares the signed answer with what the
// unsigned NEGOTIATE response claimed. It runs once per connection. A
// mismatch, or any failure, is a refusal: a server that cannot answer it is
// indistinguishable from a man in the middle that stripped the answer.
func (tc *treeConn) validateNegotiate(ctx context.Context) error {
	c := tc.session.conn
	if !needsValidateNegotiate(c.dialect) || c.validated.Load() {
		return nil
	}

	info := &c.negotiated
	fd := new(smb2.FileId)
	for i := range fd.Persistent {
		fd.Persistent[i] = 0xff
		fd.Volatile[i] = 0xff
	}

	req := &smb2.IoctlRequest{
		CtlCode: smb2.FSCTL_VALIDATE_NEGOTIATE_INFO,
		FileId:  fd,
		Flags:   smb2.SMB2_0_IOCTL_IS_FSCTL,
		Input: &smb2.ValidateNegotiateInfoRequest{
			Capabilities: info.clientCaps,
			Guid:         info.clientGuid,
			SecurityMode: info.clientMode,
			Dialects:     info.dialects,
		},
		MaxOutputResponse: 24,
	}
	req.CreditCharge = 1

	res, err := tc.sendRecv(ctx, smb2.SMB2_IOCTL, req)
	if err != nil {
		return &InvalidResponseError{"validate negotiate info failed: " + err.Error()}
	}

	r := smb2.IoctlResponseDecoder(res)
	if r.IsInvalid() {
		return &InvalidResponseError{"broken validate negotiate info response format"}
	}

	out := smb2.ValidateNegotiateInfoResponseDecoder(r.Output())
	if out.IsInvalid() {
		return &InvalidResponseError{"broken validate negotiate info output format"}
	}

	if out.Dialect() != c.dialect ||
		out.Capabilities() != info.serverCaps ||
		out.SecurityMode() != info.serverMode ||
		string(out.Guid()) != string(info.serverGuid[:]) {
		return &InvalidResponseError{"validate negotiate info mismatch: the negotiate exchange was tampered with"}
	}

	c.validated.Store(true)
	return nil
}
