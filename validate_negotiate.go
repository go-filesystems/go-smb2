package smb2

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/go-filesystems/go-smb2/internal/erref"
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

var errUnprotectedValidate = &InvalidResponseError{"validate negotiate info response is neither signed nor encrypted"}

// isValidateNegotiate reports whether req is the FSCTL_VALIDATE_NEGOTIATE_INFO
// request.
func isValidateNegotiate(req smb2.Packet) bool {
	r, ok := req.(*smb2.IoctlRequest)
	return ok && r.CtlCode == smb2.FSCTL_VALIDATE_NEGOTIATE_INFO
}

// needsValidateNegotiate reports whether the NEGOTIATE exchange was left
// unauthenticated: 3.1.1 covers it with the pre-authentication integrity
// hash, but a connection that settled below 3.1.1 after the client offered
// 3.x may be a downgrade forced by a man in the middle ([MS-SMB2] 3.2.5.5
// asks for validation whenever the dialect is 3.0 or 3.0.2, and the answer
// to a downgrade to 2.x is what exposes it). A client that offered only 2.x
// has nothing to validate.
func needsValidateNegotiate(dialect uint16, offered []uint16) bool {
	if dialect == smb2.SMB311 {
		return false
	}
	for _, d := range offered {
		if d >= smb2.SMB300 {
			return true
		}
	}
	return false
}

// terminate closes the transport: the connection can no longer be trusted.
// It does not signal rdone, the logoff path: that one ends the receiver
// without an error and would settle every request still in flight with a nil
// response. A transport close ends the receiver with a read error instead.
func (conn *conn) terminate() {
	conn.t.Close()
}

// validateNegotiate sends FSCTL_VALIDATE_NEGOTIATE_INFO on a freshly connected
// tree ([MS-SMB2] 3.2.5.5) and compares the signed answer with what the
// unsigned NEGOTIATE response claimed. It runs once per connection. A
// mismatch or STATUS_ACCESS_DENIED closes the connection, as the spec asks.
// A signed STATUS_NOT_SUPPORTED, STATUS_INVALID_DEVICE_REQUEST or
// STATUS_FILE_CLOSED is a server that does not implement the IOCTL (every 2.x
// server): it is tolerated, since a man in the middle cannot forge a signed
// status. A reply that is neither signed nor encrypted is refused. Sessions
// that cannot sign (guest, null) are skipped: there is no key to
// authenticate the answer with, and they are only admitted with
// Negotiator.AllowUnsigned.
func (tc *treeConn) validateNegotiate(ctx context.Context) error {
	c := tc.session.conn
	if !needsValidateNegotiate(c.dialect, c.negotiated.dialects) || c.validated.Load() {
		return nil
	}
	if tc.session.sessionFlags&(smb2.SMB2_SESSION_FLAG_IS_GUEST|smb2.SMB2_SESSION_FLAG_IS_NULL) != 0 {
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
		return c.validateFailure(err)
	}

	r := smb2.IoctlResponseDecoder(res)
	if r.IsInvalid() {
		return &InvalidResponseError{"broken validate negotiate info response format"}
	}

	out := smb2.ValidateNegotiateInfoResponseDecoder(r.Output())
	if out.IsInvalid() {
		return &InvalidResponseError{"broken validate negotiate info output format"}
	}

	if !info.matches(c.dialect, out) {
		c.terminate()
		return &InvalidResponseError{"validate negotiate info mismatch: the negotiate exchange was tampered with"}
	}

	c.validated.Store(true)
	return nil
}

// validateFailure turns a failed exchange into the verdict: a signed status
// saying the IOCTL is not implemented is tolerated (an implementation choice,
// beyond 3.2.5.14.12: a man in the middle cannot forge a signed status), ACCESS_DENIED closes the
// connection, anything else (transport failure, unsigned answer, other
// status) is a refusal.
func (c *conn) validateFailure(err error) error {
	var re *ResponseError
	if errors.As(err, &re) && isUnimplementedStatus(erref.NtStatus(re.Code)) {
		c.validated.Store(true)
		return nil
	}
	if errors.Is(err, os.ErrPermission) {
		c.terminate()
		return &InvalidResponseError{"validate negotiate info refused by the server: access denied"}
	}
	// [MS-SMB2] 3.2.5.14.12: an answer that is neither signed nor encrypted
	// terminates the connection; so does one whose signature does not verify
	// or that is otherwise invalid (an InvalidResponseError).
	var invalid *InvalidResponseError
	if errors.As(err, &invalid) {
		c.terminate()
	}
	return &InvalidResponseError{fmt.Sprintf("validate negotiate info failed: %v", err)}
}

func isUnimplementedStatus(s erref.NtStatus) bool {
	return s == erref.STATUS_NOT_SUPPORTED || s == erref.STATUS_INVALID_DEVICE_REQUEST || s == erref.STATUS_FILE_CLOSED
}

// matches reports whether the signed answer repeats what the unsigned
// NEGOTIATE response said.
func (info *negotiatedInfo) matches(dialect uint16, out smb2.ValidateNegotiateInfoResponseDecoder) bool {
	return out.Dialect() == dialect &&
		out.Capabilities() == info.serverCaps &&
		out.SecurityMode() == info.serverMode &&
		string(out.Guid()) == string(info.serverGuid[:])
}
