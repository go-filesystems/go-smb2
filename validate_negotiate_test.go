package smb2

import (
	"strings"
	"testing"

	"github.com/go-filesystems/go-smb2/internal/erref"
	"github.com/go-filesystems/go-smb2/internal/smb2"
)

// FSCTL_VALIDATE_NEGOTIATE_INFO: on 3.0 and 3.0.2 the answer is compared with
// the unsigned NEGOTIATE response, once per connection.
func TestValidateNegotiateInfo(t *testing.T) {
	for _, dialect := range []uint16{smb2.SMB300, smb2.SMB302} {
		srv := &setupServer{dialect: dialect}
		sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
		if err != nil {
			t.Fatalf("dialect %#x: dial: %v", dialect, err)
		}
		for i := 0; i < 2; i++ {
			if _, err := sess.Mount(`\\host\share`); err != nil {
				t.Fatalf("dialect %#x: mount %d: %v", dialect, i, err)
			}
		}
		if n := srv.ioctls.Load(); n != 1 {
			t.Errorf("dialect %#x: %d validate negotiate requests, want exactly 1", dialect, n)
		}
		// signing is not required here, yet the request must be signed
		if n := srv.unsignedIoctls.Load(); n != 0 {
			t.Errorf("dialect %#x: %d validate negotiate requests were not signed", dialect, n)
		}
	}
}

// A client that offered only 2.x has no negotiate exchange to validate.
func TestValidateNegotiateInfoNotSentWhenOnly2xOffered(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true, SpecifiedDialect: smb2.SMB210})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Mount(`\\host\share`); err != nil {
		t.Fatal(err)
	}
	if n := srv.ioctls.Load(); n != 0 {
		t.Errorf("%d validate negotiate requests, want none", n)
	}
}

// A client that offered 3.x and settled on 2.1 may have been downgraded: it
// asks, and a genuine 2.1 server answers with a signed STATUS_NOT_SUPPORTED.
func TestValidateNegotiateInfoSentOnDowngrade(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Mount(`\\host\share`); err != nil {
		t.Fatalf("a signed not-supported answer must be tolerated: %v", err)
	}
	if n := srv.ioctls.Load(); n != 1 {
		t.Errorf("%d validate negotiate requests, want 1", n)
	}
	if n := srv.unsignedIoctls.Load(); n != 0 {
		t.Errorf("%d validate negotiate requests were not signed", n)
	}
}

func TestNeedsValidateNegotiate(t *testing.T) {
	all := []uint16{smb2.SMB202, smb2.SMB210, smb2.SMB300, smb2.SMB302, smb2.SMB311}
	for _, tt := range []struct {
		dialect uint16
		offered []uint16
		want    bool
	}{
		{smb2.SMB311, all, false},
		{smb2.SMB302, all, true},
		{smb2.SMB300, all, true},
		{smb2.SMB210, all, true},
		{smb2.SMB210, []uint16{smb2.SMB202, smb2.SMB210}, false},
		{smb2.SMB302, []uint16{smb2.SMB302}, true},
		{smb2.SMB210, []uint16{smb2.SMB2, smb2.SMB210}, false},
		{smb2.SMB300, nil, false},
	} {
		if got := needsValidateNegotiate(tt.dialect, tt.offered); got != tt.want {
			t.Errorf("needsValidateNegotiate(%#x, %#x) = %v, want %v", tt.dialect, tt.offered, got, tt.want)
		}
	}
}

func TestValidateNegotiateInfoMismatchRefused(t *testing.T) {
	for _, field := range []string{"dialect", "caps", "guid", "mode"} {
		t.Run(field, func(t *testing.T) {
			srv := &setupServer{dialect: smb2.SMB300, vniMismatch: field}
			sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
			if err != nil {
				t.Fatal(err)
			}
			_, err = sess.Mount(`\\host\share`)
			if !refusedWith(err, "validate negotiate info mismatch") {
				t.Fatalf("mount error = %v, want a validate negotiate info mismatch", err)
			}
			if sess.Echo() == nil {
				t.Errorf("the connection is still usable after a mismatch")
			}
		})
	}
}

func TestValidateNegotiateInfoFailureRefused(t *testing.T) {
	for name, tt := range map[string]struct {
		srv  *setupServer
		want string
	}{
		"error status":    {&setupServer{dialect: smb2.SMB300, vniStatus: uint32(erref.STATUS_INSUFFICIENT_RESOURCES)}, "validate negotiate info failed"},
		"unsigned answer": {&setupServer{dialect: smb2.SMB300, vniUnsigned: true}, "neither signed nor encrypted"},
		"unsigned error":  {&setupServer{dialect: smb2.SMB302, vniError: true, vniUnsigned: true}, "neither signed nor encrypted"},
		"unsigned 2.x":    {&setupServer{dialect: smb2.SMB210, vniUnsigned: true}, "neither signed nor encrypted"},
		"access denied":   {&setupServer{dialect: smb2.SMB300, vniStatus: uint32(erref.STATUS_ACCESS_DENIED)}, "access denied"},
		"broken ioctl":    {&setupServer{dialect: smb2.SMB300, vniBroken: true}, "broken validate negotiate info response format"},
		"bad signature":   {&setupServer{dialect: smb2.SMB300, vniBadSig: true}, "signature verification"},
		"short output":    {&setupServer{dialect: smb2.SMB302, vniShort: true}, "broken validate negotiate info output format"},
	} {
		t.Run(name, func(t *testing.T) {
			sess, err := setupDial(t, tt.srv, Negotiator{AllowUnsigned: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = sess.Mount(`\\host\share`); !refusedWith(err, tt.want) {
				t.Fatalf("mount error = %v, want %q", err, tt.want)
			}
			// [MS-SMB2] 3.2.5.14.12: an unprotected answer ends the connection.
			if (strings.Contains(tt.want, "neither signed") || strings.Contains(tt.want, "signature")) && sess.Echo() == nil {
				t.Error("the connection is still usable after an unprotected or forged answer")
			}
		})
	}
}

// A connection lost while waiting for the answer is a refusal.
func TestValidateNegotiateInfoConnectionLostWhileWaiting(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300, vniDrop: true}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sess.Mount(`\\host\share`); !refusedWith(err, "validate negotiate info failed") {
		t.Fatalf("mount error = %v, want a validate negotiate info failure", err)
	}
}

// A request that cannot even be sent is a refusal, not a pass.
func TestValidateNegotiateInfoSendFailure(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	sess.s.conn.t.Close()
	tc := &treeConn{session: sess.s, treeId: 7}
	if err = tc.validateNegotiate(sess.ctx); !refusedWith(err, "validate negotiate info failed") {
		t.Fatalf("validateNegotiate error = %v, want a validate negotiate info failure", err)
	}
	if sess.s.conn.validated.Load() {
		t.Error("the connection was marked validated")
	}
}

// ACCESS_DENIED ends the connection, as a mismatch does.
func TestValidateNegotiateInfoAccessDeniedClosesConnection(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300, vniStatus: uint32(erref.STATUS_ACCESS_DENIED)}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sess.Mount(`\\host\share`); err == nil {
		t.Fatal("mount succeeded")
	}
	if sess.Echo() == nil {
		t.Error("the connection is still usable after access denied")
	}
}

// A server that does not implement the IOCTL says so in a signed answer.
func TestValidateNegotiateInfoUnsupportedTolerated(t *testing.T) {
	for _, status := range []erref.NtStatus{erref.STATUS_NOT_SUPPORTED, erref.STATUS_INVALID_DEVICE_REQUEST, erref.STATUS_FILE_CLOSED} {
		srv := &setupServer{dialect: smb2.SMB300, vniStatus: uint32(status)}
		sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := sess.Mount(`\\host\share`); err != nil {
				t.Fatalf("%v: mount %d: %v", status, i, err)
			}
		}
		if n := srv.ioctls.Load(); n != 1 {
			t.Errorf("%v: %d requests, want 1", status, n)
		}
	}
}

// A guest session has no key to sign with: nothing is sent.
func TestValidateNegotiateInfoSkippedOnGuest(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300, firstFlags: smb2.SMB2_SESSION_FLAG_IS_GUEST, finalFlags: smb2.SMB2_SESSION_FLAG_IS_GUEST}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Mount(`\\host\share`); err != nil {
		t.Fatal(err)
	}
	if n := srv.ioctls.Load(); n != 0 {
		t.Errorf("%d validate negotiate requests on a guest session, want none", n)
	}
}

func TestValidateNegotiateInfoWire(t *testing.T) {
	req := &smb2.ValidateNegotiateInfoRequest{Capabilities: 0x40, Guid: [16]byte{9}, SecurityMode: 1, Dialects: []uint16{smb2.SMB300, smb2.SMB302}}
	b := make([]byte, req.Size())
	req.Encode(b)
	if len(b) != 28 || b[22] != 2 || b[24] != byte(smb2.SMB300&0xff) {
		t.Fatalf("unexpected encoding % x", b)
	}
	if !smb2.ValidateNegotiateInfoResponseDecoder(b[:23]).IsInvalid() || smb2.ValidateNegotiateInfoResponseDecoder(b[:24]).IsInvalid() {
		t.Fatal("the output length check is wrong")
	}
}
