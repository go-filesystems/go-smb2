package smb2

import (
	"testing"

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
	}
}

func TestValidateNegotiateInfoNotSentOnSMB210(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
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
			if srv.disconnects.Load() != 1 {
				t.Errorf("the refused tree was not disconnected")
			}
		})
	}
}

func TestValidateNegotiateInfoFailureRefused(t *testing.T) {
	for name, tt := range map[string]struct {
		srv  *setupServer
		want string
	}{
		"error status": {&setupServer{dialect: smb2.SMB300, vniError: true}, "validate negotiate info failed"},
		"broken ioctl": {&setupServer{dialect: smb2.SMB300, vniBroken: true}, "broken validate negotiate info response format"},
		"short output": {&setupServer{dialect: smb2.SMB302, vniShort: true}, "broken validate negotiate info output format"},
	} {
		t.Run(name, func(t *testing.T) {
			sess, err := setupDial(t, tt.srv, Negotiator{AllowUnsigned: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = sess.Mount(`\\host\share`); !refusedWith(err, tt.want) {
				t.Fatalf("mount error = %v, want %q", err, tt.want)
			}
		})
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
