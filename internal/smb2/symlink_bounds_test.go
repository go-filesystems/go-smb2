package smb2

import "testing"

// A symbolic link error response whose ReparseDataLength claims more than its
// SymLinkLength covers, with name ranges that fit the claimed length but not
// the buffer, must be invalid and must never reach the slicing accessors.
func TestSymbolicLinkErrorResponseReparseLengthBeyondSymLinkLength(t *testing.T) {
	b := make([]byte, 28)
	le.PutUint32(b[0:4], 24) // SymLinkLength: header only, empty path buffer
	le.PutUint32(b[4:8], 0x4c4d5953)
	le.PutUint32(b[8:12], IO_REPARSE_TAG_SYMLINK)
	le.PutUint16(b[12:14], 100) // ReparseDataLength, larger than SymLinkLength-12
	le.PutUint16(b[18:20], 60)  // SubstituteNameLength, fits ReparseDataLength

	d := SymbolicLinkErrorResponseDecoder(b)
	if !d.IsInvalid() {
		t.Fatal("a reparse length beyond the symbolic link length was accepted")
	}

	// The same name range with a length that covers it is valid.
	b2 := make([]byte, 4+112)
	copy(b2, b)
	le.PutUint32(b2[0:4], 112) // 12 + ReparseDataLength
	if d2 := SymbolicLinkErrorResponseDecoder(b2); d2.IsInvalid() {
		t.Fatal("a well-formed response was refused")
	}
}
