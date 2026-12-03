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
	// A request decoder, appended last so that the committed corpus keeps its
	// meaning: the client does not decode requests, but the contract is the same.
	func(b []byte) any { return SessionSetupRequestDecoder(b) },
	func(b []byte) any { return TreeConnectRequestDecoder(b) },
	func(b []byte) any { return CreateRequestDecoder(b) },
	func(b []byte) any { return ReadRequestDecoder(b) },
	func(b []byte) any { return WriteRequestDecoder(b) },
	func(b []byte) any { return IoctlRequestDecoder(b) },
	func(b []byte) any { return QueryDirectoryRequestDecoder(b) },
	func(b []byte) any { return QueryInfoRequestDecoder(b) },
	func(b []byte) any { return SetInfoRequestDecoder(b) },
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
		if n, ok := d.(NegotiateResponseDecoder); ok && !n.IsInvalid() {
			if failure := exerciseContextList(n.NegotiateContextList()); failure != "" {
				t.Fatal(failure)
			}
		}
	})
}

// exerciseContextList follows the []byte a negotiate response hands out, the
// way the client does: context by context, then the data of each context.
func exerciseContextList(list []byte) (failure string) {
	defer func() {
		if r := recover(); r != nil {
			failure = fmt.Sprintf("negotiate context list panicked on a value IsInvalid accepts: %v", r)
		}
	}()
	for count := 0; count < 8 && len(list) > 0; count++ {
		ctx := NegotiateContextDecoder(list)
		if ctx.IsInvalid() {
			return ""
		}
		data := ctx.Data()
		if h := HashContextDataDecoder(data); !h.IsInvalid() {
			_, _ = h.HashAlgorithms(), h.Salt()
		}
		if c := CipherContextDataDecoder(data); !c.IsInvalid() {
			_ = c.Ciphers()
		}
		off := ctx.Next()
		if off > len(list) {
			return ""
		}
		list = list[off:]
	}
	return ""
}

// A negotiate context whose 16-bit DataLength added to the header size wraps
// in 16 bits. IsInvalid computes in int and accepts it.
func TestNegotiateContextDataLengthDoesNotWrap(t *testing.T) {
	ctx := make([]byte, 0x10000)
	le.PutUint16(ctx[0:], SMB2_PREAUTH_INTEGRITY_CAPABILITIES)
	le.PutUint16(ctx[2:], 0xfff8)
	d := NegotiateContextDecoder(ctx)
	if d.IsInvalid() {
		t.Fatal("context refused")
	}
	if got := len(d.Data()); got != 0xfff8 {
		t.Fatalf("Data length = %d, want %d", got, 0xfff8)
	}
}

// The salt starts after HashAlgorithmCount 16-bit algorithms: that offset does
// not fit in 16 bits.
func TestHashContextSaltOffsetDoesNotWrap(t *testing.T) {
	h := make([]byte, 4+0x8000*2+8)
	le.PutUint16(h[0:], 0x8000)
	le.PutUint16(h[2:], 8)
	copy(h[len(h)-8:], "saltsalt")
	d := HashContextDataDecoder(h)
	if d.IsInvalid() {
		t.Fatal("context refused")
	}
	if got := string(d.Salt()); got != "saltsalt" {
		t.Fatalf("Salt = %q", got)
	}
}

// The same through the whole chain a negotiate response takes.
func TestNegotiateResponseWithMaximalContext(t *testing.T) {
	r := make([]byte, 64+0x10000)
	le.PutUint16(r[0:], 65)
	le.PutUint16(r[6:], 1)    // NegotiateContextCount
	le.PutUint32(r[60:], 128) // NegotiateContextOffset, relative to the packet
	d := NegotiateResponseDecoder(r)
	list := d.NegotiateContextList()
	if list == nil {
		t.Fatal("no context list")
	}
	le.PutUint16(list[0:], SMB2_PREAUTH_INTEGRITY_CAPABILITIES)
	le.PutUint16(list[2:], 0xfff8)
	if f := exerciseContextList(list); f != "" {
		t.Fatal(f)
	}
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
		t.Fatal("the response is refused by IsInvalid, so the test would check nothing")
	}
	if b := d.SecurityBuffer(); len(b) != 0xffff {
		t.Fatalf("SecurityBuffer length = %d, want 65535", len(b))
	}
}

// The request side is not reachable today (the client only encodes requests),
// but its decoders share the contract: offset and length are 16-bit, and their
// sum must be taken in int.
func TestSessionSetupRequestSecurityBufferSumDoesNotWrap(t *testing.T) {
	// MS-SMB2 2.2.5: SecurityBufferOffset is relative to the start of the packet
	// header, and the decoder starts after the 64-byte header.
	req := func(size int, off, n uint16) SessionSetupRequestDecoder {
		b := make([]byte, size)
		le.PutUint16(b[0:], 25)
		le.PutUint16(b[12:], off)
		le.PutUint16(b[14:], n)
		return SessionSetupRequestDecoder(b)
	}
	// 0xfff0+0x20 wraps to 0x10 in 16 bits: the old check accepted 100 bytes.
	if !req(100, 0xfff0, 0x20).IsInvalid() {
		t.Error("a buffer ending at 65552 was accepted in a 100-byte request")
	}
	if !req(70000, 0xffff, 0xffff).IsInvalid() {
		t.Error("a buffer ending at 131070 was accepted in a 70000-byte request")
	}
	if d := req(0xfff0+0x20-64, 0xfff0, 0x20); d.IsInvalid() {
		t.Error("a request that holds the whole buffer was refused")
	} else if got := len(d.SecurityBuffer()); got != 0x20 {
		t.Errorf("SecurityBuffer length = %d, want 32", got)
	}
	// Whatever IsInvalid accepts, SecurityBuffer must not panic on.
	for _, off := range []uint16{0, 88, 0x1000, 0xfff0, 0xffff} {
		for _, n := range []uint16{0, 1, 0x20, 0xffff} {
			for _, size := range []int{24, 100, 0x10000, 0x20000} {
				d := req(size, off, n)
				func() {
					defer func() {
						if p := recover(); p != nil {
							t.Errorf("SecurityBuffer panicked for size %d off %#x len %#x: %v", size, off, n, p)
						}
					}()
					if !d.IsInvalid() {
						_ = d.SecurityBuffer()
					}
				}()
			}
		}
	}
}

// Every request decoder that sums an offset and a length: the sum is made in
// 64 bits, so that it cannot wrap in 16 or 32 bits (MS-SMB2 2.2.x: offsets are
// relative to the start of the packet header).
func TestRequestBufferSumsDoNotWrap(t *testing.T) {
	type field struct{ pos, size int }
	tests := []struct {
		name     string
		decoder  func([]byte) interface{ IsInvalid() bool }
		structSz uint16
		off, len field
		// a pair whose sum wraps in its own width, and a pair that fits in 100 bytes
		wrapOff, wrapLen uint64
	}{
		{"TreeConnect path", func(b []byte) interface{ IsInvalid() bool } { return TreeConnectRequestDecoder(b) }, 9, field{4, 2}, field{6, 2}, 0xfff0, 0x20},
		{"Create name", func(b []byte) interface{ IsInvalid() bool } { return CreateRequestDecoder(b) }, 57, field{44, 2}, field{46, 2}, 0xfff8, 0x20},
		{"Create contexts", func(b []byte) interface{ IsInvalid() bool } { return CreateRequestDecoder(b) }, 57, field{48, 4}, field{52, 4}, 0xfffffff8, 0x20},
		{"Read channel info", func(b []byte) interface{ IsInvalid() bool } { return ReadRequestDecoder(b) }, 49, field{44, 2}, field{46, 2}, 0xfff0, 0x20},
		{"Write channel info", func(b []byte) interface{ IsInvalid() bool } { return WriteRequestDecoder(b) }, 49, field{40, 2}, field{42, 2}, 0xfff0, 0x20},
		{"Write data", func(b []byte) interface{ IsInvalid() bool } { return WriteRequestDecoder(b) }, 49, field{2, 2}, field{4, 4}, 0xffff, 0xffffff01},
		{"Ioctl input", func(b []byte) interface{ IsInvalid() bool } { return IoctlRequestDecoder(b) }, 57, field{24, 4}, field{28, 4}, 0xfffffff0, 0x20},
		{"QueryDirectory name", func(b []byte) interface{ IsInvalid() bool } { return QueryDirectoryRequestDecoder(b) }, 33, field{24, 2}, field{26, 2}, 0xfff0, 0x20},
		{"QueryInfo input", func(b []byte) interface{ IsInvalid() bool } { return QueryInfoRequestDecoder(b) }, 41, field{8, 2}, field{12, 4}, 0xffff, 0xffffff01},
		{"SetInfo buffer", func(b []byte) interface{ IsInvalid() bool } { return SetInfoRequestDecoder(b) }, 33, field{8, 2}, field{4, 4}, 0xffff, 0xffffff01},
		{"SessionSetup security buffer", func(b []byte) interface{ IsInvalid() bool } { return SessionSetupRequestDecoder(b) }, 25, field{12, 2}, field{14, 2}, 0xfff0, 0x20},
	}
	put := func(b []byte, f field, v uint64) {
		if f.size == 2 {
			le.PutUint16(b[f.pos:], uint16(v))
		} else {
			le.PutUint32(b[f.pos:], uint32(v))
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			build := func(off, n uint64) interface{ IsInvalid() bool } {
				b := make([]byte, 100)
				le.PutUint16(b[0:], tt.structSz)
				put(b, tt.off, off)
				put(b, tt.len, n)
				return tt.decoder(b)
			}
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("IsInvalid panicked: %v", p)
				}
			}()
			if !build(tt.wrapOff, tt.wrapLen).IsInvalid() {
				t.Errorf("offset %#x length %#x in a 100-byte request was accepted: the sum wrapped", tt.wrapOff, tt.wrapLen)
			}
			if tt.name != "Read channel info" && build(88, 20).IsInvalid() {
				t.Error("a buffer that lies inside the request was refused")
			}
		})
	}
}

// The path of a tree connect request, whose sum used to wrap in its accessor.
func TestTreeConnectPathDoesNotPanic(t *testing.T) {
	for _, tt := range []struct{ off, n uint16 }{{0xfff0, 0x20}, {72, 0xffff}, {0xffff, 0xffff}, {72, 8}} {
		b := make([]byte, 100)
		le.PutUint16(b[0:], 9)
		le.PutUint16(b[4:], tt.off)
		le.PutUint16(b[6:], tt.n)
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("Path panicked for off %#x len %#x: %v", tt.off, tt.n, p)
				}
			}()
			_ = TreeConnectRequestDecoder(b).Path(0)
		}()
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
		t.Fatal("the response is refused by IsInvalid, so the test would check nothing")
	}
	_ = d.SecurityBuffer() // must not panic
}

// A symbolic link error response whose 32-bit SymLinkLength added to 4 wraps
// where int is 32 bits wide: the check is made in 64 bits.
func TestSymbolicLinkErrorLengthDoesNotWrap(t *testing.T) {
	r := make([]byte, 64)
	le.PutUint32(r[0:], 0xfffffffd) // SymLinkLength: 4+tlen wraps to 1 in 32 bits
	le.PutUint32(r[4:], 0x4c4d5953)
	le.PutUint32(r[8:], IO_REPARSE_TAG_SYMLINK)
	le.PutUint16(r[12:], 0xffff) // ReparseDataLength
	le.PutUint16(r[18:], 0x1000) // SubstituteNameLength
	d := SymbolicLinkErrorResponseDecoder(r)
	if !d.IsInvalid() {
		t.Fatal("a symbolic link error response claiming 4 GiB in 64 bytes was accepted")
	}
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
