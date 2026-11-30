package smb2

// One fuzz target for every decoder of bytes a server controls. The contract
// under test is the one the client relies on: once IsInvalid reports false, no
// accessor panics.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

var responseDecoders = []func([]byte) any{
	func(b []byte) any { return ErrorResponseDecoder(b) },
	func(b []byte) any { return ErrorContextResponseDecoder(b) },
	func(b []byte) any { return SmallBufferErrorResponseDecoder(b) },
	func(b []byte) any { return SymbolicLinkErrorResponseDecoder(b) },
	func(b []byte) any { return NegotiateResponseDecoder(b) },
	func(b []byte) any { return SessionSetupResponseDecoder(b) },
	func(b []byte) any { return LogoffResponseDecoder(b) },
	func(b []byte) any { return EchoResponseDecoder(b) },
	func(b []byte) any { return TreeConnectResponseDecoder(b) },
	func(b []byte) any { return TreeDisconnectResponseDecoder(b) },
	func(b []byte) any { return CreateResponseDecoder(b) },
	func(b []byte) any { return CloseResponseDecoder(b) },
	func(b []byte) any { return FlushResponseDecoder(b) },
	func(b []byte) any { return ReadResponseDecoder(b) },
	func(b []byte) any { return WriteResponseDecoder(b) },
	func(b []byte) any { return IoctlResponseDecoder(b) },
	func(b []byte) any { return QueryDirectoryResponseDecoder(b) },
	func(b []byte) any { return QueryInfoResponseDecoder(b) },
	func(b []byte) any { return SetInfoResponseDecoder(b) },
	func(b []byte) any { return NegotiateContextDecoder(b) },
	func(b []byte) any { return HashContextDataDecoder(b) },
	func(b []byte) any { return CipherContextDataDecoder(b) },
	func(b []byte) any { return SymbolicLinkReparseDataBufferDecoder(b) },
	func(b []byte) any { return SrvRequestResumeKeyResponseDecoder(b) },
	func(b []byte) any { return SrvCopychunkResponseDecoder(b) },
	func(b []byte) any { return FileDirectoryInformationDecoder(b) },
	func(b []byte) any { return FileIdBothDirectoryInformationDecoder(b) },
	func(b []byte) any { return FileFsFullSizeInformationDecoder(b) },
	func(b []byte) any { return FileQuotaInformationDecoder(b) },
	func(b []byte) any { return FileEndOfFileInformationDecoder(b) },
	func(b []byte) any { return FileAllInformationDecoder(b) },
	func(b []byte) any { return FileBasicInformationDecoder(b) },
	func(b []byte) any { return FileStandardInformationDecoder(b) },
	func(b []byte) any { return FileInternalInformationDecoder(b) },
	func(b []byte) any { return FileEaInformationDecoder(b) },
	func(b []byte) any { return FileAccessInformationDecoder(b) },
	func(b []byte) any { return FilePositionInformationDecoder(b) },
	func(b []byte) any { return FileModeInformationDecoder(b) },
	func(b []byte) any { return FileAlignmentInformationDecoder(b) },
	func(b []byte) any { return FileNameInformationDecoder(b) },
	func(b []byte) any { return FileAttributeTagInformationDecoder(b) },
	func(b []byte) any { return SidDecoder(b) },
	func(b []byte) any { return PacketCodec(b) },
	func(b []byte) any { return TransformCodec(b) },
}

// exerciseDecoder calls every accessor of a decoder that says it is valid, and
// of every decoder those accessors return. It returns the first panic.
func exerciseDecoder(v reflect.Value, depth int) (failure string) {
	inv := v.MethodByName("IsInvalid")
	if !inv.IsValid() || inv.Type().NumIn() != 0 {
		return ""
	}
	typ := v.Type()
	current := "IsInvalid"
	defer func() {
		if r := recover(); r != nil {
			failure = fmt.Sprintf("%s.%s panicked on a value IsInvalid accepts: %v", typ.Name(), current, r)
		}
	}()
	if inv.Call(nil)[0].Bool() {
		return ""
	}
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		if strings.HasPrefix(name, "Set") || strings.HasPrefix(name, "Generate") || name == "IsInvalid" || name == "Nonce" {
			continue
		}
		m := v.Method(i)
		args := make([]reflect.Value, m.Type().NumIn())
		for j := range args {
			in := m.Type().In(j)
			if in.Kind() == reflect.String {
				args[j] = reflect.ValueOf(`dir\name`).Convert(in)
			} else {
				args[j] = reflect.Zero(in)
			}
		}
		current = name
		out := m.Call(args)
		if depth == 0 {
			continue
		}
		for _, o := range out {
			if o.Kind() == reflect.Slice && o.Type().Name() != "" {
				if f := exerciseDecoder(o, depth-1); f != "" {
					return typ.Name() + "." + name + " -> " + f
				}
			}
		}
	}
	return ""
}

func FuzzResponseDecoders(f *testing.F) {
	for i := range responseDecoders {
		f.Add(uint8(i), make([]byte, 96))
	}
	// A session setup response whose security buffer sits at the far end of
	// the 16-bit offset range.
	ss := make([]byte, 8)
	ss[0] = 9
	ss[4], ss[5], ss[6], ss[7] = 0x48, 0, 4, 0
	f.Add(uint8(5), append(ss, 1, 2, 3, 4))
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		d := responseDecoders[int(which)%len(responseDecoders)](data)
		if failure := exerciseDecoder(reflect.ValueOf(d), 2); failure != "" {
			t.Fatal(failure)
		}
	})
}

// TestSecurityBufferOffsetWraps: offset and length are both 16-bit; their sum
// must not be taken in 16 bits when slicing.
func TestSecurityBufferOffsetWraps(t *testing.T) {
	r := make([]byte, 0x20000)
	le.PutUint16(r[0:], 9)
	le.PutUint16(r[4:], 0xffff)
	le.PutUint16(r[6:], 0xffff)
	d := SessionSetupResponseDecoder(r)
	if d.IsInvalid() {
		t.Skip("refused by IsInvalid")
	}
	if b := d.SecurityBuffer(); len(b) != 0xffff {
		t.Fatalf("SecurityBuffer length = %d, want 65535", len(b))
	}
}

func TestBufferAt(t *testing.T) {
	b := make([]byte, 10)
	for _, tt := range []struct {
		off, n int
		ok     bool
	}{
		{0, 0, true}, {0, 10, true}, {10, 0, true}, {3, 7, true},
		{-1, 2, false}, {2, -1, false}, {11, 0, false}, {3, 8, false}, {0, 11, false},
	} {
		var got []byte
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("bufferAt(b, %d, %d) panicked: %v", tt.off, tt.n, r)
				}
			}()
			got = bufferAt(b, tt.off, tt.n)
		}()
		if (got != nil) != tt.ok || (tt.ok && len(got) != tt.n) {
			t.Errorf("bufferAt(b, %d, %d) = %v, ok want %v", tt.off, tt.n, got, tt.ok)
		}
	}
}

func TestNegotiateContextListOffsetBeyondResponse(t *testing.T) {
	r := make([]byte, 64)
	le.PutUint32(r[60:], 0x30303030)
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("NegotiateContextList panicked: %v", p)
		}
	}()
	if l := NegotiateResponseDecoder(r).NegotiateContextList(); l != nil {
		t.Fatalf("NegotiateContextList = %v, want nil", l)
	}
	le.PutUint32(r[60:], 64+64)
	if l := NegotiateResponseDecoder(r).NegotiateContextList(); l == nil {
		t.Fatal("NegotiateContextList nil for an offset inside the response")
	}
}

func TestNegotiateSecurityBufferOffsetWraps(t *testing.T) {
	r := make([]byte, 0x20000)
	le.PutUint16(r[0:], 65)
	le.PutUint16(r[56:], 0xffff)
	le.PutUint16(r[58:], 0xffff)
	d := NegotiateResponseDecoder(r)
	if d.IsInvalid() {
		t.Skip("refused by IsInvalid")
	}
	_ = d.SecurityBuffer() // must not panic
}

// TestShortFsccOutputsAreInvalid: IsInvalid is the validity check itself and
// must not read fixed fields of a short buffer.
func TestShortFsccOutputsAreInvalid(t *testing.T) {
	for n := 0; n < 64; n++ {
		b := make([]byte, n)
		if n < 28 && !SrvRequestResumeKeyResponseDecoder(b).IsInvalid() {
			t.Errorf("resume key response of %d bytes called valid", n)
		}
		if !FileDirectoryInformationDecoder(b).IsInvalid() {
			t.Errorf("FileDirectoryInformation of %d bytes called valid", n)
		}
		if n < 40 && !FileQuotaInformationDecoder(b).IsInvalid() {
			t.Errorf("FileQuotaInformation of %d bytes called valid", n)
		}
	}
}
