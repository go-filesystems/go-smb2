package smb2

// Signing is required by default (Negotiator.AllowUnsigned is the opt-out).
// Each test asserts a REFUSAL: an unsigned or badly signed response, a server
// that downgraded the security mode, or a negotiate response that does not
// bind the exchange.

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-filesystems/go-smb2/internal/smb2"
)

func isInvalidResponse(err error) bool {
	var e *InvalidResponseError
	return errors.As(err, &e)
}

// refusedWith reports whether err is an InvalidResponseError carrying msg, so
// that a refusal raised later in the exchange cannot stand in for the one
// under test.
func refusedWith(err error, msg string) bool {
	return isInvalidResponse(err) && strings.Contains(err.Error(), msg)
}

// A server that advertises neither SIGNING_ENABLED nor SIGNING_REQUIRED cannot
// sign: refused by default, accepted only with the explicit opt-out.
func TestDefaultRefusesServerWithoutSigning(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, noSigningMode: true}
	if _, err := setupDial(t, srv, Negotiator{}); !refusedWith(err, "does not support message signing") {
		t.Fatalf("a server without signing support was accepted by default: %v", err)
	}
	srv = &setupServer{dialect: smb2.SMB210, noSigningMode: true}
	if _, err := setupDial(t, srv, Negotiator{AllowUnsigned: true}); err != nil {
		t.Fatalf("AllowUnsigned must accept it: %v", err)
	}
}

func TestAllowUnsignedContradictsRequireMessageSigning(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, signFinal: true}
	_, err := setupDial(t, srv, Negotiator{AllowUnsigned: true, RequireMessageSigning: true})
	var ie *InternalError
	if !errors.As(err, &ie) || !strings.Contains(err.Error(), "contradict each other") {
		t.Fatalf("contradictory options were not refused as such: %v", err)
	}
}

// Session setup is signed, but a later response arrives unsigned (what an
// on-path attacker produces by stripping the SIGNED flag): refused.
func TestUnsignedResponseRefusedWhenSigningRequired(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, signFinal: true}
	sess, err := setupDial(t, srv, Negotiator{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := sess.Echo(); err == nil {
		t.Fatal("an unsigned response was accepted although signing is required")
	}
}

func TestBadlySignedResponseRefused(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, signFinal: true, signEchoes: true, badEchoSig: true}
	sess, err := setupDial(t, srv, Negotiator{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := sess.Echo(); err == nil {
		t.Fatal("a response with a wrong signature was accepted")
	}
}

// Control: the same exchange with a correct signature works.
func TestCorrectlySignedResponseAccepted(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210, signFinal: true, signEchoes: true}
	sess, err := setupDial(t, srv, Negotiator{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := sess.Echo(); err != nil {
		t.Fatalf("echo: %v", err)
	}
}

// With AllowUnsigned an unsigned response is accepted (the documented risk).
func TestUnsignedResponseAcceptedWithAllowUnsigned(t *testing.T) {
	srv := &setupServer{dialect: smb2.SMB210}
	sess, err := setupDial(t, srv, Negotiator{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := sess.Echo(); err != nil {
		t.Fatalf("echo: %v", err)
	}
}

// A guest or anonymous session cannot sign, so by default it is refused.
func TestGuestRefusedByDefault(t *testing.T) {
	for name, flag := range map[string]uint16{
		"guest": smb2.SMB2_SESSION_FLAG_IS_GUEST,
		"null":  smb2.SMB2_SESSION_FLAG_IS_NULL,
	} {
		t.Run(name, func(t *testing.T) {
			srv := &setupServer{dialect: smb2.SMB210, finalFlags: flag}
			if _, err := setupDial(t, srv, Negotiator{}); !refusedWith(err, "account doesn't support signing") {
				t.Fatalf("session admitted or refused for another reason: %v", err)
			}
		})
	}
}

// The response names a dialect the client did not offer.
func TestNegotiateRefusesUnofferedDialect(t *testing.T) {
	err := dialNegotiate(t, func() *smb2.NegotiateResponse {
		return baseNegotiate(0x0999, 0)
	}, false)
	if !refusedWith(err, "was not offered") {
		t.Fatalf("an unoffered dialect was accepted: %v", err)
	}
}

// SMB 3.1.1 without the pre-authentication integrity context leaves the keys
// unbound to the negotiate exchange: refused.
func TestNegotiate311WithoutPreauthRefused(t *testing.T) {
	err := dialNegotiate(t, func() *smb2.NegotiateResponse {
		// a well-formed 3.1.1 response carrying a cipher context only
		r := baseNegotiate(smb2.SMB311, smb2.SMB2_GLOBAL_CAP_LARGE_MTU)
		r.Contexts = []smb2.Encoder{&smb2.CipherContext{Ciphers: []uint16{smb2.AES128GCM}}}
		return r
	}, false)
	if !refusedWith(err, "without pre-authentication integrity") {
		t.Fatalf("a 3.1.1 negotiate without preauth integrity was accepted: %v", err)
	}
}
