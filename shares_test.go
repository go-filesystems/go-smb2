package smb2

import (
	"encoding/binary"
	"os"
	"runtime"
	"testing"

	"github.com/go-filesystems/go-smb2/internal/srvsvc"
	"github.com/stretchr/testify/require"
)

func TestShareInfoTypeFlags(t *testing.T) {
	tests := []struct {
		name      string
		typeFlags uint32
		want      ShareType
		str       string
		special   bool
		temporary bool
	}{
		{name: "disk tree", typeFlags: 0x00000000, want: ShareTypeDiskTree, str: "disktree"},
		{name: "print queue", typeFlags: 0x00000001, want: ShareTypePrintQueue, str: "printq"},
		{name: "device", typeFlags: 0x00000002, want: ShareTypeDevice, str: "device"},
		{name: "ipc", typeFlags: 0x00000003, want: ShareTypeIPC, str: "ipc"},
		{name: "special disk tree", typeFlags: 0x80000000, want: ShareTypeDiskTree, str: "disktree", special: true},
		{name: "special ipc", typeFlags: 0x80000003, want: ShareTypeIPC, str: "ipc", special: true},
		{name: "temporary print queue", typeFlags: 0x40000001, want: ShareTypePrintQueue, str: "printq", temporary: true},
		{name: "special and temporary disk tree", typeFlags: 0xc0000000, want: ShareTypeDiskTree, str: "disktree", special: true, temporary: true},
		{name: "undefined base type with special flag", typeFlags: 0x8000000f, want: ShareType(0xf), str: "unknown", special: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := ShareInfo{Name: tt.name, TypeFlags: tt.typeFlags}

			require.Equal(t, tt.want, s.Type())
			require.Equal(t, tt.str, s.Type().String())
			require.Equal(t, tt.special, s.IsSpecial(), "IsSpecial")
			require.Equal(t, tt.temporary, s.IsTemporary(), "IsTemporary")
			require.Equal(t, tt.typeFlags, s.TypeFlags)
		})
	}
}

// A reply of a level other than the one requested is refused before it is
// decoded: a level 0 stub of NULL entries must not be allocated for.
func TestDecodeShareEnumChecksTheLevelFirst(t *testing.T) {
	const size = 4 << 20
	b := make([]byte, size)
	for i, w := range []uint32{0, 0, 1, (size - 36) / 4, 1, (size - 36) / 4} {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	shares, err := decodeShareEnum(b, srvsvc.ShareInfoLevel1, "op", "name")
	runtime.ReadMemStats(&after)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	require.Equal(t, "op", pathErr.Op)

	var invalid *InvalidResponseError
	require.ErrorAs(t, err, &invalid)
	require.Contains(t, invalid.Error(), "has level 0, requested 1")
	require.Nil(t, shares)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))

	// With no level at all the stub is broken, not of another level.
	_, err = decodeShareEnum(nil, srvsvc.ShareInfoLevel1, "op", "name")
	require.ErrorAs(t, err, &invalid)
	require.Contains(t, invalid.Error(), "broken")
}

// The WERROR of the call is returned as an error, and a reply without one is
// returned as it is.
func TestDecodeShareEnumReturnValue(t *testing.T) {
	stub := func(werror uint32) []byte {
		b := make([]byte, 0, 40)
		// level, switch, container, count, array, max, total, resume, status
		for _, w := range []uint32{1, 1, 1, 0, 1, 0, 0, 0, werror} {
			b = binary.LittleEndian.AppendUint32(b, w)
		}
		return b
	}
	shares, err := decodeShareEnum(stub(0), srvsvc.ShareInfoLevel1, "op", "name")
	require.NoError(t, err)
	require.Empty(t, shares)

	_, err = decodeShareEnum(stub(5), srvsvc.ShareInfoLevel1, "op", "name")
	require.ErrorContains(t, err, "NetrShareEnum returned error 0x00000005")
}
