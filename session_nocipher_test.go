package smb2

import (
	"errors"
	"testing"
)

// A session with no negotiated cipher must report an error, not dereference a
// nil cipher, when asked to encrypt or decrypt.
func TestSessionWithoutCipherRefusesEncryptAndDecrypt(t *testing.T) {
	s := &session{}

	var ie *InternalError

	if _, err := s.encrypt(make([]byte, 64), make([]byte, 52+64+16)); !errors.As(err, &ie) {
		t.Fatalf("encrypt without a cipher: got %v, want an InternalError", err)
	}
	if _, err := s.decrypt(make([]byte, 128), make([]byte, 128)); !errors.As(err, &ie) {
		t.Fatalf("decrypt without a cipher: got %v, want an InternalError", err)
	}
}
