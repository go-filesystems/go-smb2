package smb2

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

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
	skip       bool // Negotiator.SkipSecureNegotiate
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
// STATUS_FILE_CLOSED on a 2.x connection is tolerated (see validateFailure);
// on 3.0 and 3.0.2 it is refused. Every other failure closes the connection,
// and a mismatch also closes the session. A reply that is neither signed nor
// encrypted is refused. Negotiator.SkipSecureNegotiate disables it all. Sessions
// that cannot sign (guest, null) are skipped: there is no key to
// authenticate the answer with, and they are only admitted with
// Negotiator.AllowUnsigned.
func (tc *treeConn) validateNegotiate(ctx context.Context) error {
	c := tc.session.conn
	if c.negotiated.skip || !needsValidateNegotiate(c.dialect, c.negotiated.dialects) || c.validated.Load() {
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
		return tc.validateFailure(ctx, err)
	}

	r := smb2.IoctlResponseDecoder(res)
	if r.IsInvalid() {
		tc.abort(ctx)
		return &InvalidResponseError{"broken validate negotiate info response format"}
	}

	out := smb2.ValidateNegotiateInfoResponseDecoder(r.Output())
	if out.IsInvalid() {
		tc.abort(ctx)
		return &InvalidResponseError{"broken validate negotiate info output format"}
	}

	if !info.matches(c.dialect, out) {
		tc.abort(ctx)
		return &InvalidResponseError{"validate negotiate info mismatch: the negotiate exchange was tampered with"}
	}

	c.validated.Store(true)
	return nil
}

// logoffGrace bounds each of the TREE_DISCONNECT and the LOGOFF sent when a
// failed validation closes the connection. It is a variable only so a test can
// shorten it.
var logoffGrace = 5 * time.Second

// abort closes tree, session and transport in the order [MS-SMB2] 3.2.4.23
// gives: a TREE_DISCONNECT, then a LOGOFF (each best effort: the connection is
// already untrusted, so an answer is not waited for beyond logoffGrace and a
// failure changes nothing), then the transport. This library holds one session
// per connection, so this is "all the sessions in Connection.SessionTable" of
// 3.2.5.14.12.
//
// The transport is closed last, here only, so nothing is sent after it. When
// it is already dead (the failure was a lost connection) the receiver has
// recorded the error in conn.err and every send returns it without touching
// the wire. The two messages are sent even if the caller's ctx is already
// cancelled (the cancellation is what may have caused the failure): they are
// bounded by logoffGrace alone.
func (tc *treeConn) abort(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)

	dctx, cancel := context.WithTimeout(ctx, logoffGrace)
	_ = tc.disconnect(dctx)
	cancel()

	lctx, cancel := context.WithTimeout(ctx, logoffGrace)
	req := new(smb2.LogoffRequest)
	req.CreditCharge = 1
	_, _ = tc.session.sendRecv(lctx, smb2.SMB2_LOGOFF, req)
	cancel()

	tc.session.conn.terminate()
}

// validateFailure turns a failed exchange into the verdict. Every failure
// closes the connection ([MS-SMB2] 3.2.5.14.12 for an unsigned answer and for
// ACCESS_DENIED; our choice for the rest, since the exchange that was meant to
// authenticate the negotiation did not complete) with one exception: a
// signed STATUS_NOT_SUPPORTED, STATUS_INVALID_DEVICE_REQUEST or
// STATUS_FILE_CLOSED on a 2.x connection. The server-side handling
// ([MS-SMB2] 3.3.5.15.12) "applies only to servers that implement the
// SMB 3.x dialect family", so a 2.x server need not implement the IOCTL, and a man in the middle cannot forge a signed
// status. On 3.0 and 3.0.2 the server that negotiated that dialect is a 3.x
// server, which that section obliges to answer (or to terminate the
// transport), so the same status is non-conformant and is refused.
func (tc *treeConn) validateFailure(ctx context.Context, err error) error {
	c := tc.session.conn
	var re *ResponseError
	if errors.As(err, &re) && isUnimplementedStatus(erref.NtStatus(re.Code)) && c.dialect < smb2.SMB300 {
		c.validated.Store(true)
		return nil
	}
	tc.abort(ctx)
	if errors.Is(err, os.ErrPermission) {
		return &InvalidResponseError{"validate negotiate info refused by the server: access denied"}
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
