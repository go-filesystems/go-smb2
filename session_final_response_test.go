package smb2

import (
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	"github.com/go-filesystems/go-smb2/internal/smb2"
)

// finalPacket returns an encoded SESSION_SETUP response, signed by s when sign
// is set.
func finalPacket(s *session, sign bool) []byte {
	res := &smb2.SessionSetupResponse{PacketHeader: smb2.PacketHeader{Flags: smb2.SMB2_FLAGS_SERVER_TO_REDIR}}
	pkt := make([]byte, res.Size())
	res.Encode(pkt)
	if sign {
		s.sign(pkt)
	}
	return pkt
}

func TestCheckFinalResponse(t *testing.T) {
	const (
		guest = smb2.SMB2_SESSION_FLAG_IS_GUEST
		null  = smb2.SMB2_SESSION_FLAG_IS_NULL
		enc   = smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA
	)
	tests := []struct {
		name      string
		dialect   uint16
		require   bool
		noKey     bool
		first     uint16
		final     uint16
		signed    bool
		badSig    bool
		wantError bool
	}{
		{name: "plain, unsigned, 2.1", dialect: smb2.SMB210},
		{name: "plain, signed, 2.1", dialect: smb2.SMB210, signed: true},
		{name: "bad signature", dialect: smb2.SMB210, signed: true, badSig: true, wantError: true},
		{name: "required, unsigned", dialect: smb2.SMB210, require: true, wantError: true},
		{name: "required, signed", dialect: smb2.SMB210, require: true, signed: true},
		{name: "3.1.1 unsigned", dialect: smb2.SMB311, wantError: true},
		{name: "3.1.1 signed", dialect: smb2.SMB311, signed: true},
		{name: "no signing key", dialect: smb2.SMB210, noKey: true, wantError: true},
		// a guest or anonymous session has no signing key and is never verified
		{name: "guest in both, not required", dialect: smb2.SMB210, noKey: true, first: guest, final: guest},
		{name: "null in both, not required", dialect: smb2.SMB210, noKey: true, first: null, final: null},
		{name: "guest in both, required", dialect: smb2.SMB210, require: true, first: guest, final: guest, wantError: true},
		{name: "null in both, required", dialect: smb2.SMB210, require: true, first: null, final: null, wantError: true},
		// the guest flag is known only after AUTHENTICATE: the final response may set it
		{name: "final guest, not required", dialect: smb2.SMB210, final: guest},
		{name: "final guest, required", dialect: smb2.SMB210, require: true, final: guest, wantError: true},
		{name: "first guest only, not required", dialect: smb2.SMB210, first: guest, signed: true},
		{name: "first guest only, required", dialect: smb2.SMB210, require: true, first: guest, signed: true},
		{name: "encrypt data without cipher", dialect: smb2.SMB210, final: enc, wantError: true},
		{name: "encrypt data without cipher, guest", dialect: smb2.SMB210, first: guest, final: guest | enc, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &session{conn: &conn{dialect: tt.dialect, requireSigning: tt.require}, sessionFlags: tt.first}
			if !tt.noKey {
				s.signer = hmac.New(sha256.New, []byte("0123456789abcdef"))
				s.verifier = hmac.New(sha256.New, []byte("0123456789abcdef"))
			}
			signer := &session{signer: hmac.New(sha256.New, []byte("0123456789abcdef"))}
			pkt := finalPacket(signer, tt.signed)
			if tt.badSig {
				pkt[48] ^= 1
			}
			err := s.checkFinalResponse(tt.final, pkt)
			if (err != nil) != tt.wantError {
				t.Fatalf("checkFinalResponse = %v, wantError %v", err, tt.wantError)
			}
		})
	}
}
