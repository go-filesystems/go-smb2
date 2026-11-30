package smb2

// Regression tests for the session setup path, against a scripted server on a
// net.Pipe. Nothing here needs a real SMB server.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/go-smb2/internal/erref"
	"github.com/go-filesystems/go-smb2/internal/smb2"
	"github.com/go-filesystems/go-smb2/internal/spnego"
)

// fakeInitiator is a mechanism that always succeeds with a fixed key.
type setupInitiator struct{}

var setupSessionKey = []byte("0123456789abcdef")

func (setupInitiator) OID() asn1.ObjectIdentifier              { return spnego.NlmpOid }
func (setupInitiator) InitSecContext() ([]byte, error)         { return []byte("init"), nil }
func (setupInitiator) AcceptSecContext([]byte) ([]byte, error) { return []byte("auth"), nil }
func (setupInitiator) Sum([]byte) []byte                       { return make([]byte, 16) }
func (setupInitiator) SessionKey() []byte                      { return setupSessionKey }

// fakeServer answers NEGOTIATE, two SESSION_SETUP rounds and ECHO. It signs
// nothing unless signFinal is set, and then only the final SESSION_SETUP
// response (SMB 2.1 HMAC-SHA256 signing).
type setupServer struct {
	dialect        uint16
	firstFlags     uint16 // SessionFlags of the first SESSION_SETUP response
	finalFlags     uint16 // SessionFlags of the last SESSION_SETUP response
	signFinal      bool
	badSignature   bool
	rawFirstSetup  []byte // if set, sent as the body of the first SESSION_SETUP response
	echoes         atomic.Int32
	unsignedEchoes atomic.Int32
}

func (s *setupServer) serve(c net.Conn) {
	t := direct(c)
	setups := 0
	for {
		n, err := t.ReadSize()
		if err != nil {
			return
		}
		req := make([]byte, n)
		if _, err := t.Read(req); err != nil {
			return
		}
		p := smb2.PacketCodec(req)
		hdr := smb2.PacketHeader{
			Flags:                 smb2.SMB2_FLAGS_SERVER_TO_REDIR,
			MessageId:             p.MessageId(),
			CreditRequestResponse: max(p.CreditRequest(), 1),
		}
		var res smb2.Packet
		final := false
		switch p.Command() {
		case smb2.SMB2_NEGOTIATE:
			res = &smb2.NegotiateResponse{
				PacketHeader:    hdr,
				SecurityMode:    smb2.SMB2_NEGOTIATE_SIGNING_ENABLED,
				DialectRevision: s.dialect,
				MaxTransactSize: 1 << 16,
				MaxReadSize:     1 << 16,
				MaxWriteSize:    1 << 16,
				SystemTime:      &smb2.Filetime{},
				ServerStartTime: &smb2.Filetime{},
			}
		case smb2.SMB2_SESSION_SETUP:
			setups++
			hdr.SessionId = 0x1234
			if setups == 1 {
				hdr.Status = uint32(erref.STATUS_MORE_PROCESSING_REQUIRED)
				if s.rawFirstSetup != nil {
					raw := make([]byte, 64+len(s.rawFirstSetup))
					(&smb2.SessionSetupResponse{PacketHeader: hdr}).Encode(raw[:73])
					copy(raw[64:], s.rawFirstSetup)
					if _, err := t.Write(raw); err != nil {
						return
					}
					continue
				}
				tok, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, []byte("challenge"), nil)
				if err != nil {
					panic(err)
				}
				res = &smb2.SessionSetupResponse{PacketHeader: hdr, SessionFlags: s.firstFlags, SecurityBuffer: tok}
			} else {
				final = true
				res = &smb2.SessionSetupResponse{PacketHeader: hdr, SessionFlags: s.finalFlags}
			}
		case smb2.SMB2_ECHO:
			s.echoes.Add(1)
			if p.Flags()&smb2.SMB2_FLAGS_SIGNED == 0 {
				s.unsignedEchoes.Add(1)
			}
			hdr.SessionId = 0x1234
			res = &smb2.EchoResponse{PacketHeader: hdr}
		default:
			return
		}
		out := make([]byte, res.Size())
		res.Encode(out)
		if final && s.signFinal {
			op := smb2.PacketCodec(out)
			op.SetFlags(op.Flags() | smb2.SMB2_FLAGS_SIGNED)
			op.SetSignature(make([]byte, 16))
			h := hmac.New(sha256.New, setupSessionKey)
			h.Write(out)
			sig := h.Sum(nil)
			if s.badSignature {
				sig[0] ^= 1
			}
			op.SetSignature(sig)
		}
		if _, err := t.Write(out); err != nil {
			return
		}
	}
}

func setupDial(t *testing.T, s *setupServer, n Negotiator) (*Session, error) {
	t.Helper()
	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	go s.serve(sc)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	sess, err := (&Dialer{Negotiator: n, Initiator: setupInitiator{}}).DialConn(ctx, cc, "host")
	if err != nil {
		return nil, err
	}
	return sess.WithContext(ctx), nil
}

// Control for the tests below: the scripted server is accepted when nothing is
// wrong and signing is not required.
func TestSessionSetupControl(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, srv, Negotiator{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := sess.Echo(); err != nil {
		t.Fatalf("echo: %v", err)
	}
}

// With a correctly signed final response, signing required is satisfied.
func TestSessionSetupSignedFinalResponseAccepted(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, signFinal: true}
	if _, err := setupDial(t, srv, Negotiator{RequireMessageSigning: true}); err != nil {
		t.Fatalf("dial: %v", err)
	}
}

// A final response whose signature is wrong is refused, whether or not signing
// is required, because the SIGNED flag claims one.
func TestSessionSetupForgedFinalSignatureRefused(t *testing.T) {
	for _, require := range []bool{false, true} {
		srv := &setupServer{dialect: smb2.SMB210, signFinal: true, badSignature: true}
		if _, err := setupDial(t, srv, Negotiator{RequireMessageSigning: require}); err == nil {
			t.Errorf("RequireMessageSigning=%v: a final response with a bad signature was accepted", require)
		}
	}
}

// With signing required, an unsigned final response is refused.
func TestSessionSetupUnsignedFinalResponseRefusedWhenSigningRequired(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	if _, err := setupDial(t, srv, Negotiator{RequireMessageSigning: true}); err == nil {
		t.Fatal("an unsigned final response was accepted although signing is required")
	}
}

// The guest/anonymous check must apply to the FINAL response too: with
// signing required, a server that sets IS_GUEST or IS_NULL only there must
// not get an unsigned exchange.
func TestSessionSetupFinalGuestOrNullRefusedWhenSigningRequired(t *testing.T) {
	for name, flag := range map[string]uint16{
		"guest": smb2.SMB2_SESSION_FLAG_IS_GUEST,
		"null":  smb2.SMB2_SESSION_FLAG_IS_NULL,
	} {
		t.Run(name, func(t *testing.T) {
			srv := &setupServer{dialect: smb2.SMB210, finalFlags: flag}
			sess, err := setupDial(t, srv, Negotiator{RequireMessageSigning: true})
			if err == nil {
				err = sess.Echo()
				t.Errorf("session admitted (echo err=%v, unsigned requests=%d)", err, srv.unsignedEchoes.Load())
			}
			if srv.unsignedEchoes.Load() != 0 {
				t.Errorf("an unsigned request was sent on a connection that requires signing")
			}
		})
	}
}

// The signing keys come from the first response, so the final flags must not
// change whether the session is guest/anonymous, even when signing is not
// required.
func TestSessionSetupFinalFlagsMayNotTurnGuest(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, finalFlags: smb2.SMB2_SESSION_FLAG_IS_GUEST}
	if _, err := setupDial(t, srv, Negotiator{}); err == nil {
		t.Fatal("a session that became guest on the final response was admitted")
	}
	srv = &setupServer{dialect: smb2.SMB210, firstFlags: smb2.SMB2_SESSION_FLAG_IS_GUEST}
	if _, err := setupDial(t, srv, Negotiator{}); err == nil {
		t.Fatal("a session that stopped being guest on the final response was admitted")
	}
}

// SMB2_SESSION_FLAG_ENCRYPT_DATA on a dialect with no cipher (2.1, nothing to
// derive keys for) is refused instead of leaving a nil cipher for the next
// request.
func TestSessionSetupEncryptDataWithoutCipherRefused(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, finalFlags: smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	sess, err := setupDial(t, srv, Negotiator{})
	if err == nil {
		t.Fatalf("session admitted without a cipher; echo: %v", sess.Echo())
	}
}

// The first SESSION_SETUP response, before any authentication, with
// SecurityBufferOffset = SecurityBufferLength = 0xffff in a 128 KiB body.
func TestSessionSetupSecurityBufferWrapDoesNotPanic(t *testing.T) {
	body := make([]byte, 0x20000)
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[4:], 0xffff)
	binary.LittleEndian.PutUint16(body[6:], 0xffff)
	srv := &setupServer{dialect: smb2.SMB210, rawFirstSetup: body}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("DialConn panicked in the caller's goroutine: %v", r)
		}
	}()
	if _, err := setupDial(t, srv, Negotiator{}); err == nil {
		t.Fatal("a malformed session setup response was accepted")
	}
}
