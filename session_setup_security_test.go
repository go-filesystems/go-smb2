package smb2

// Regression tests for the session setup path, against a scripted server on a
// net.Pipe. Nothing here needs a real SMB server.

import (
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"hash"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/go-smb2/internal/crypto/cmac"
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
	shareFlags     uint32 // ShareFlags of the TREE_CONNECT response
	signFinal      bool
	badSignature   bool
	rawFirstSetup  []byte // if set, sent as the body of the first SESSION_SETUP response
	echoes         atomic.Int32
	unsignedEchoes atomic.Int32
	noSigningMode  bool // NEGOTIATE advertises neither ENABLED nor REQUIRED
	signEchoes     bool // sign ECHO responses
	badEchoSig     bool // ... with a wrong signature

	vniMismatch string // field the VALIDATE_NEGOTIATE_INFO answer gets wrong: dialect|caps|guid|mode
	vniError    bool   // answer it with STATUS_NOT_SUPPORTED
	vniShort    bool   // answer it with a 30-byte output
	vniBroken   bool   // answer it with an OutputCount past the end of the message
	vniUnsigned bool   // leave the answer unsigned
	vniDrop     bool   // close the connection instead of answering
	vniBadSig   bool   // sign the answer with a wrong signature
	vniStatus   uint32 // answer it with this error status instead (signed unless vniUnsigned)
	ioctls      atomic.Int32
	logoffs     atomic.Int32
	// unsignedIoctls counts the IOCTL requests that arrived without the SIGNED flag.
	unsignedIoctls atomic.Int32
	disconnects    atomic.Int32

	silentClose bool     // never answer a TREE_DISCONNECT or a LOGOFF
	rec         *recConn // when set, the client side of the pipe is wrapped in it

	// order is every command received, in arrival order, with orderClosed
	// appended when the server sees the transport close.
	orderMu sync.Mutex
	order   []uint16
}

// orderClosed marks the transport close in setupServer.order.
const orderClosed = 0xffff

func (s *setupServer) record(c uint16) {
	s.orderMu.Lock()
	defer s.orderMu.Unlock()
	s.order = append(s.order, c)
}

func (s *setupServer) commands() []uint16 {
	s.orderMu.Lock()
	defer s.orderMu.Unlock()
	return append([]uint16(nil), s.order...)
}

// ioctlMAC is the signature the client verifies on an IOCTL answer: HMAC-SHA256
// on 2.x, AES-CMAC with the derived signing key on 3.0 and 3.0.2.
func (s *setupServer) ioctlMAC() hash.Hash {
	if s.dialect < smb2.SMB300 {
		return hmac.New(sha256.New, setupSessionKey)
	}
	ciph, err := aes.NewCipher(kdf(setupSessionKey, []byte("SMB2AESCMAC\x00"), []byte("SmbSign\x00")))
	if err != nil {
		panic(err)
	}
	return cmac.New(ciph)
}

var setupServerGuid = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

const setupServerCaps = smb2.SMB2_GLOBAL_CAP_LARGE_MTU

// vniOutput builds the answer to FSCTL_VALIDATE_NEGOTIATE_INFO for a 3.x dialect.
func (s *setupServer) vniOutput() smb2.Encoder {
	out := &smb2.ValidateNegotiateInfoResponse{
		Capabilities: setupServerCaps,
		Guid:         setupServerGuid,
		SecurityMode: smb2.SMB2_NEGOTIATE_SIGNING_ENABLED,
		Dialect:      s.dialect,
	}
	switch s.vniMismatch {
	case "dialect":
		out.Dialect = smb2.SMB210
	case "caps":
		out.Capabilities ^= smb2.SMB2_GLOBAL_CAP_ENCRYPTION
	case "guid":
		out.Guid[0] ^= 1
	case "mode":
		out.SecurityMode = smb2.SMB2_NEGOTIATE_SIGNING_REQUIRED
	}
	return out
}

// recConn is the client end of the pipe; it counts the writes attempted after
// the client closed it, which no server can see.
type recConn struct {
	net.Conn
	mu               sync.Mutex
	closed           bool
	writesAfterClose int
}

func (r *recConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	if r.closed {
		r.writesAfterClose++
	}
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recConn) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return r.Conn.Close()
}

func (r *recConn) lateWrites() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writesAfterClose
}

// emptyEncoder is a zero-length IOCTL input buffer.
type emptyEncoder struct{}

func (emptyEncoder) Size() int     { return 0 }
func (emptyEncoder) Encode([]byte) {}

// shortEncoder is an IOCTL output buffer of n zero bytes.
type shortEncoder int

func (e shortEncoder) Size() int     { return int(e) }
func (e shortEncoder) Encode([]byte) {}

func (s *setupServer) serve(c net.Conn) {
	t := direct(c)
	setups := 0
	for {
		n, err := t.ReadSize()
		if err != nil {
			s.record(orderClosed)
			return
		}
		req := make([]byte, n)
		if _, err := t.Read(req); err != nil {
			s.record(orderClosed)
			return
		}
		p := smb2.PacketCodec(req)
		s.record(uint16(p.Command()))
		hdr := smb2.PacketHeader{
			Flags:                 smb2.SMB2_FLAGS_SERVER_TO_REDIR,
			MessageId:             p.MessageId(),
			CreditRequestResponse: max(p.CreditRequest(), 1),
		}
		var res smb2.Packet
		final := false
		switch p.Command() {
		case smb2.SMB2_NEGOTIATE:
			mode := uint16(smb2.SMB2_NEGOTIATE_SIGNING_ENABLED)
			if s.noSigningMode {
				mode = 0
			}
			res = &smb2.NegotiateResponse{
				PacketHeader:    hdr,
				SecurityMode:    mode,
				DialectRevision: s.dialect,
				ServerGuid:      setupServerGuid,
				Capabilities:    setupServerCaps,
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
		case smb2.SMB2_TREE_CONNECT:
			hdr.SessionId = 0x1234
			hdr.TreeId = 7
			res = &smb2.TreeConnectResponse{PacketHeader: hdr, ShareType: 1, ShareFlags: s.shareFlags}
		case smb2.SMB2_TREE_DISCONNECT:
			s.disconnects.Add(1)
			if s.silentClose {
				continue
			}
			hdr.SessionId = 0x1234
			res = &smb2.TreeDisconnectResponse{PacketHeader: hdr}
		case smb2.SMB2_IOCTL:
			s.ioctls.Add(1)
			hdr.SessionId = 0x1234
			hdr.TreeId = 7
			hdr.Command = smb2.SMB2_IOCTL
			fd := new(smb2.FileId)
			for i := range fd.Persistent {
				fd.Persistent[i], fd.Volatile[i] = 0xff, 0xff
			}
			if p.Flags()&smb2.SMB2_FLAGS_SIGNED == 0 {
				s.unsignedIoctls.Add(1)
			}
			if s.vniDrop {
				c.Close()
				return
			}
			switch {
			case s.vniStatus != 0:
				hdr.Status = s.vniStatus
				res = &smb2.ErrorResponse{PacketHeader: hdr}
			case s.vniError || s.dialect < smb2.SMB300:
				hdr.Status = uint32(erref.STATUS_NOT_SUPPORTED)
				res = &smb2.ErrorResponse{PacketHeader: hdr}
			case s.vniShort:
				res = &smb2.IoctlResponse{PacketHeader: hdr, CtlCode: smb2.FSCTL_VALIDATE_NEGOTIATE_INFO, FileId: fd, Flags: 1, Input: emptyEncoder{}, Output: shortEncoder(30)}
			default:
				res = &smb2.IoctlResponse{PacketHeader: hdr, CtlCode: smb2.FSCTL_VALIDATE_NEGOTIATE_INFO, FileId: fd, Flags: 1, Input: emptyEncoder{}, Output: s.vniOutput()}
			}
		case smb2.SMB2_LOGOFF:
			s.logoffs.Add(1)
			if s.silentClose {
				continue
			}
			hdr.SessionId = 0x1234
			res = &smb2.LogoffResponse{PacketHeader: hdr}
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
		if s.vniBroken && p.Command() == smb2.SMB2_IOCTL {
			binary.LittleEndian.PutUint32(out[64+36:], 0xffff) // OutputCount beyond the message
		}
		isEcho := p.Command() == smb2.SMB2_ECHO
		isTree := p.Command() == smb2.SMB2_TREE_CONNECT || p.Command() == smb2.SMB2_TREE_DISCONNECT
		if (final && s.signFinal) || (isEcho && s.signEchoes) || (isTree && s.signFinal && s.signEchoes) {
			op := smb2.PacketCodec(out)
			op.SetFlags(op.Flags() | smb2.SMB2_FLAGS_SIGNED)
			op.SetSignature(make([]byte, 16))
			h := s.ioctlMAC()
			h.Write(out)
			sig := h.Sum(nil)
			if (s.badSignature && !isEcho) || (s.badEchoSig && isEcho) {
				sig[0] ^= 1
			}
			op.SetSignature(sig)
		}
		if (p.Command() == smb2.SMB2_IOCTL || p.Command() == smb2.SMB2_LOGOFF) && !s.vniUnsigned {
			op := smb2.PacketCodec(out)
			op.SetFlags(op.Flags() | smb2.SMB2_FLAGS_SIGNED)
			op.SetSignature(make([]byte, 16))
			h := s.ioctlMAC()
			h.Write(out)
			sig := h.Sum(nil)
			if s.vniBadSig {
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
	if s.rec != nil {
		s.rec.Conn = cc
		cc = s.rec
	}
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
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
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

// A server learns that a login is a guest one only after AUTHENTICATE, so the
// guest flag legitimately appears on the final response only ([MS-SMB2]
// 3.2.5.3.1 reads it from the STATUS_SUCCESS response). Without required
// signing that session is accepted, with it the session is refused (see
// TestSessionSetupFinalGuestOrNullRefusedWhenSigningRequired).
func TestSessionSetupGuestOnFinalResponseAcceptedWhenSigningNotRequired(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, finalFlags: smb2.SMB2_SESSION_FLAG_IS_GUEST}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("a guest login was refused: %v", err)
	}
	if err := sess.Echo(); err != nil {
		t.Fatalf("echo on the guest session: %v", err)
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
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err == nil {
		t.Fatalf("session admitted without a cipher; echo: %v", sess.Echo())
	}
}

// A share that demands encryption on a session with no cipher is refused at
// tree connect (and must not reach a nil cipher on the next request).
func TestTreeConnectEncryptDataWithoutCipherRefused(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	control := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, control, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Mount(`\\host\share`); err != nil {
		t.Fatalf("control mount: %v", err)
	}

	srv := &setupServer{dialect: smb2.SMB210, shareFlags: smb2.SMB2_SHAREFLAG_ENCRYPT_DATA}
	sess, err = setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Mount(`\\host\share`); err == nil {
		t.Fatal("a share that requires encryption was mounted on a session with no cipher")
	}
}

func TestSessionEncryptWithoutCipherIsAnError(t *testing.T) {
	s := &session{}
	if _, err := s.encrypt(make([]byte, 64), make([]byte, 52+64+16)); err == nil {
		t.Error("encrypt with no cipher succeeded")
	}
	if _, err := s.decrypt(make([]byte, 100), make([]byte, 100)); err == nil {
		t.Error("decrypt with no cipher succeeded")
	}
}

// A response in clear is refused once the server marked the session as
// encrypted, even if the dialer did not require encryption.
func TestPlaintextRefused(t *testing.T) {
	for _, tt := range []struct {
		name      string
		require   bool
		flags     uint16
		noSession bool
		encrypted bool
		want      bool
	}{
		{name: "nothing demands encryption"},
		{name: "required", require: true, want: true},
		{name: "required, arrived encrypted", require: true, encrypted: true},
		{name: "session flag", flags: smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA, want: true},
		{name: "session flag, arrived encrypted", flags: smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA, encrypted: true},
		{name: "no session yet", noSession: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{requireEncryption: tt.require}
			if !tt.noSession {
				c.session.Store(&session{sessionFlags: tt.flags})
			}
			if got := c.plaintextRefused(tt.encrypted); got != tt.want {
				t.Fatalf("plaintextRefused = %v, want %v", got, tt.want)
			}
		})
	}
}

// A plaintext response is judged by the tree of the request it answers: on a
// share that requires encryption it is refused even when the session does not
// require it, and whatever TreeId the response carries.
func TestTreePlaintextRefusedByRequestTree(t *testing.T) {
	for _, tt := range []struct {
		name      string
		flags     uint32
		noTree    bool
		encrypted bool
		want      bool
	}{
		{name: "encrypted share, plaintext", flags: smb2.SMB2_SHAREFLAG_ENCRYPT_DATA, want: true},
		{name: "encrypted share, arrived encrypted", flags: smb2.SMB2_SHAREFLAG_ENCRYPT_DATA, encrypted: true},
		{name: "plain share, plaintext"},
		{name: "request without a tree", noTree: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{
				outstandingRequests: newOutstandingRequests(),
				account:             openAccount(128),
			}
			rr := &requestResponse{msgId: 7, recv: make(chan []byte, 1), ctx: context.Background()}
			if !tt.noTree {
				// the response below carries TreeId 0: the request's tree decides
				rr.tc = &treeConn{treeId: 5, shareFlags: tt.flags}
			}
			c.outstandingRequests.set(rr.msgId, rr)

			pkt := make([]byte, 64)
			smb2.PacketCodec(pkt).SetMessageId(7)
			if err := c.tryHandle(pkt, nil, nil, tt.encrypted); err != nil {
				t.Fatal(err)
			}
			if (rr.err != nil) != tt.want {
				t.Fatalf("request error = %v, want refusal %v", rr.err, tt.want)
			}
			if tt.want && rr.err != errUnencryptedResponse {
				t.Fatalf("request error = %v, want errUnencryptedResponse", rr.err)
			}
		})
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
	if _, err := setupDial(t, srv, Negotiator{AllowUnsigned: true}); err == nil {
		t.Fatal("a malformed session setup response was accepted")
	}
}
