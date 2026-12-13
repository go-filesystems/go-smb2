package smb2

import (
	"context"
	"slices"
	"testing"
	"time"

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
			// [MS-SMB2] 3.2.5.14.12 + 3.2.4.23: the session is closed too.
			if n := srv.logoffs.Load(); n != 1 {
				t.Errorf("%d LOGOFF requests after a mismatch, want 1", n)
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
			// Every failed validation ends the connection (3.2.5.14.12 and
			// the same for other signed errors or malformed answers).
			if sess.Echo() == nil {
				t.Error("the connection is still usable after a failed validation")
			}
		})
	}
}

// [MS-SMB2] 3.2.4.23: a failed validation closes the tree (TREE_DISCONNECT),
// then the session (LOGOFF), then the transport, and nothing is sent once the
// transport is closed.
func TestValidateNegotiateInfoFailureClosesInOrder(t *testing.T) {
	for name, srv := range map[string]*setupServer{
		"mismatch":     {dialect: smb2.SMB300, vniMismatch: "guid", rec: &recConn{}},
		"error status": {dialect: smb2.SMB300, vniStatus: uint32(erref.STATUS_INSUFFICIENT_RESOURCES), rec: &recConn{}},
		"short output": {dialect: smb2.SMB302, vniShort: true, rec: &recConn{}},
	} {
		t.Run(name, func(t *testing.T) {
			sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = sess.Mount(`\\host\share`); err == nil {
				t.Fatal("mount succeeded")
			}
			// The server notices the close asynchronously.
			deadline := time.Now().Add(5 * time.Second)
			var got []uint16
			for time.Now().Before(deadline) {
				got = srv.commands()
				if len(got) > 0 && got[len(got)-1] == orderClosed {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			// A request sent after the close would show up after orderClosed:
			// give it a moment, then read the whole log.
			time.Sleep(100 * time.Millisecond)
			got = srv.commands()
			start := -1
			for i, c := range got {
				if c == uint16(smb2.SMB2_IOCTL) {
					start = i
					break
				}
			}
			if start < 0 {
				t.Fatalf("no IOCTL in %v", got)
			}
			want := []uint16{uint16(smb2.SMB2_IOCTL), uint16(smb2.SMB2_TREE_DISCONNECT), uint16(smb2.SMB2_LOGOFF), orderClosed}
			if tail := got[start:]; !slices.Equal(tail, want) {
				t.Errorf("commands from the IOCTL on = %v, want %v (IOCTL, TREE_DISCONNECT, LOGOFF, close)", tail, want)
			}
			// The server cannot see a write on a closed pipe, so the client
			// end counts the attempts itself (before the Echo below, which is
			// itself a write on a closed transport).
			if n := srv.rec.lateWrites(); n != 0 {
				t.Errorf("%d write(s) attempted after the transport was closed", n)
			}
			if sess.Echo() == nil {
				t.Error("the connection is still usable")
			}
		})
	}
}

// A server that answers neither the TREE_DISCONNECT nor the LOGOFF cannot hold
// the failure beyond two logoffGrace, and the transport is still closed last.
func TestValidateNegotiateInfoFailureSilentServerBounded(t *testing.T) {
	old := logoffGrace
	logoffGrace = 300 * time.Millisecond
	t.Cleanup(func() { logoffGrace = old })

	srv := &setupServer{dialect: smb2.SMB300, vniMismatch: "guid", silentClose: true, rec: &recConn{}}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = sess.Mount(`\\host\share`)
	took := time.Since(start)
	if !refusedWith(err, "validate negotiate info mismatch") {
		t.Fatalf("mount error = %v, want a validate negotiate info mismatch", err)
	}
	// Both messages wait their whole grace, neither more.
	if took < 2*logoffGrace {
		t.Errorf("failure took %v, less than 2 x %v: a message was not waited for", took, logoffGrace)
	}
	if took > 2*logoffGrace+3*time.Second {
		t.Errorf("failure took %v, want about 2 x %v", took, logoffGrace)
	}
	// Counted before the Echo below, which is itself a write on a closed
	// transport.
	if n := srv.rec.lateWrites(); n != 0 {
		t.Errorf("%d write(s) attempted after the transport was closed", n)
	}
	if sess.Echo() == nil {
		t.Error("the connection is still usable")
	}
}

// The TREE_DISCONNECT and the LOGOFF are sent even when the caller's context is
// already cancelled.
func TestValidateNegotiateAbortIgnoresCancelledContext(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300, rec: &recConn{}}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sess.Mount(`\\host\share`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fs.treeConn.abort(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := srv.commands(); len(got) > 0 && got[len(got)-1] == orderClosed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	got := srv.commands()
	if len(got) < 3 {
		t.Fatalf("commands = %v", got)
	}
	want := []uint16{uint16(smb2.SMB2_TREE_DISCONNECT), uint16(smb2.SMB2_LOGOFF), orderClosed}
	if tail := got[len(got)-3:]; !slices.Equal(tail, want) {
		t.Errorf("last commands = %v, want %v", tail, want)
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

// A 2.x server cannot implement the IOCTL and says so in a signed answer.
func TestValidateNegotiateInfoUnsupportedTolerated(t *testing.T) {
	for _, status := range []erref.NtStatus{erref.STATUS_NOT_SUPPORTED, erref.STATUS_INVALID_DEVICE_REQUEST, erref.STATUS_FILE_CLOSED} {
		srv := &setupServer{dialect: smb2.SMB210, vniStatus: uint32(status)}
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

// A 3.x server must implement the IOCTL (3.3.5.15.12): a signed "not
// supported" from a 3.0 or 3.0.2 dialect is a downgrade and is refused.
func TestValidateNegotiateInfoUnsupportedRefusedOn3x(t *testing.T) {
	for _, d := range []uint16{smb2.SMB300, smb2.SMB302} {
		for _, status := range []erref.NtStatus{erref.STATUS_NOT_SUPPORTED, erref.STATUS_INVALID_DEVICE_REQUEST, erref.STATUS_FILE_CLOSED} {
			srv := &setupServer{dialect: d, vniStatus: uint32(status)}
			sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = sess.Mount(`\\host\share`); !refusedWith(err, "validate negotiate info failed") {
				t.Fatalf("%#x %v: mount error = %v, want a refusal", d, status, err)
			}
			if sess.Echo() == nil {
				t.Errorf("%#x %v: the connection is still usable", d, status)
			}
		}
	}
}

// SkipSecureNegotiate is the spec's RequireSecureNegotiate = FALSE opt-out.
func TestValidateNegotiateInfoSkipSecureNegotiate(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB300, vniMismatch: "guid"}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true, SkipSecureNegotiate: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sess.Mount(`\\host\share`); err != nil {
		t.Fatalf("mount: %v", err)
	}
	if n := srv.ioctls.Load(); n != 0 {
		t.Errorf("%d validate requests, want 0", n)
	}
}

// With signing required (the default, no AllowUnsigned) on 3.x.
func TestValidateNegotiateInfoSigningRequired(t *testing.T) {
	for _, d := range []uint16{smb2.SMB300, smb2.SMB302} {
		base := func() *setupServer {
			return &setupServer{dialect: d, signFinal: true, signEchoes: true}
		}
		srv := base()
		sess, err := setupDial(t, srv, Negotiator{})
		if err != nil {
			t.Fatalf("%#x: dial: %v", d, err)
		}
		if _, err = sess.Mount(`\\host\share`); err != nil {
			t.Fatalf("%#x: mount: %v", d, err)
		}
		if n := srv.ioctls.Load(); n != 1 {
			t.Errorf("%#x: %d validate requests, want 1", d, n)
		}

		for name, tt := range map[string]struct {
			mod  func(*setupServer)
			want string
		}{
			"mismatch": {func(s *setupServer) { s.vniMismatch = "caps" }, "validate negotiate info mismatch"},
			"unsigned": {func(s *setupServer) { s.vniUnsigned = true }, "signature verification"}, // required signing refuses it first
			"badsig":   {func(s *setupServer) { s.vniBadSig = true }, "signature verification"},
		} {
			srv := base()
			tt.mod(srv)
			sess, err := setupDial(t, srv, Negotiator{})
			if err != nil {
				t.Fatalf("%#x %s: dial: %v", d, name, err)
			}
			if _, err = sess.Mount(`\\host\share`); !refusedWith(err, tt.want) {
				t.Errorf("%#x %s: mount error = %v, want %q", d, name, err, tt.want)
			}
			if sess.Echo() == nil {
				t.Errorf("%#x %s: the connection is still usable", d, name)
			}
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
