package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// rawWords is how the ringbuf decoder sees an address: the kernel's network-order bytes read as
// little-endian u32 words (binary.Read with LittleEndian).
func rawWords(a netip.Addr) []uint32 {
	b := a.AsSlice()
	w := make([]uint32, len(b)/4)
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(b[i*4:])
	}
	return w
}

func TestFormatAddr_NetworkOrderBytes(t *testing.T) {
	port := Ntohs(9999) // ringbuf ports are network order too; Ntohs is its own inverse
	for _, tc := range []struct {
		af   uint32
		addr string
		want string
	}{
		{2, "127.0.0.1", "127.0.0.1:9999"},
		{2, "192.168.1.20", "192.168.1.20:9999"},
		{10, "2001:db8::1", "[2001:db8::1]:9999"},
		{10, "::ffff:10.0.0.1", "[::ffff:10.0.0.1]:9999"},
	} {
		if got := FormatAddr(tc.af, rawWords(netip.MustParseAddr(tc.addr)), port); got != tc.want {
			t.Errorf("FormatAddr(%s) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}
