package smb2

import (
	"testing"

	"github.com/go-filesystems/go-smb2/internal/smb2"
)

// sealTransform encrypts plain under key as a server would, letting the caller
// lie about the OriginalMessageSize and the transform header's session id.
func sealTransform(t *testing.T, plain []byte, origSize uint32, sessionId uint64, key []byte) []byte {
	t.Helper()
	enc := newGCM(key)
	buf := make([]byte, 52+len(plain)+16)
	tt := smb2.TransformCodec(buf)
	tt.SetProtocolId()
	if err := tt.GenerateNonce(enc.NonceSize()); err != nil {
		t.Fatal(err)
	}
	tt.SetOriginalMessageSize(origSize)
	tt.SetFlags(smb2.Encrypted)
	tt.SetSessionId(sessionId)
	sealed := enc.Seal(buf[:52], tt.Nonce(enc.NonceSize()), plain, tt.AssociatedData())
	copy(buf[4:20], sealed[len(sealed)-16:]) // the tag goes in the signature field
	return buf[:52+len(plain)]
}

// tryDecrypt drops a message whose plaintext disagrees with its transform
// header, and delivers a consistent one.
func TestTryDecryptValidatesPlaintext(t *testing.T) {
	const sid = 0xdeadbeef
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}

	resp := &smb2.ReadResponse{
		PacketHeader: smb2.PacketHeader{Flags: smb2.SMB2_FLAGS_SERVER_TO_REDIR, SessionId: sid},
		Data:         make([]byte, 16),
	}
	good := make([]byte, resp.Size())
	resp.Encode(good)

	other := append([]byte(nil), good...)
	smb2.PacketCodec(other).SetSessionId(sid + 1)

	for _, tt := range []struct {
		name  string
		plain []byte
		orig  uint32
		want  string
	}{
		{"consistent", good, uint32(len(good)), ""},
		{"size lies", good, uint32(len(good)) + 1, "decrypted size does not match OriginalMessageSize"},
		{"short plaintext", good[:10], 10, "invalid decrypted packet header"},
		{"session id differs", other, uint32(len(other)), "decrypted session id differs from the transform header"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &conn{}
			c.session.Store(&session{conn: c, sessionId: sid, decrypter: newGCM(key)})
			pkt, rb, err, encrypted := c.tryDecrypt(sealTransform(t, tt.plain, tt.orig, sid, key))
			if tt.want == "" {
				if err != nil || !encrypted || pkt == nil {
					t.Fatalf("consistent message: err=%v encrypted=%v", err, encrypted)
				}
				c.freePoolBuf(rb)
				return
			}
			if !refusedWith(err, tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if pkt != nil || encrypted {
				t.Fatalf("a refused message was delivered")
			}
		})
	}
}
