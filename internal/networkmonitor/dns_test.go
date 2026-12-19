package networkmonitor

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func query(labels ...[]byte) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range labels {
		msg = append(append(msg, byte(len(l))), l...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

// The query name is the sender's: nothing it holds may reach a log line raw, and nothing past the
// copy is invented.
func TestDNSQueryName(t *testing.T) {
	long := bytes.Repeat([]byte("a"), 63)
	response := query([]byte("x"))
	response[2] |= 0x80
	noQuestion := query([]byte("x"))
	noQuestion[5] = 0
	for name, tc := range map[string]struct {
		msg  []byte
		want string
	}{
		"plain":            {query([]byte("exfil"), []byte("Example"), []byte("COM")), "exfil.example.com"},
		"separator, ctrl":  {query([]byte("a\x01|\n"), []byte("b.c\\")), `a\001\124\010.b\046c\092`},
		"non-ascii":        {query([]byte{0xc3, 0xa9}), `\195\169`},
		"root":             {query(), "."},
		"cut short":        {query([]byte("exfil"), []byte("example"))[:22], "exfil.exa..."},
		"cut at a label":   {query([]byte("exfil"), []byte("example"))[:18], "exfil..."},
		"label too long":   {query(append(long, 'a')), ""},
		"compression":      {append(query()[:12], 0xc0, 0x0c), ""},
		"name too long":    {query(long, long, long, long), ""},
		"a response":       {response, ""},
		"no question":      {noQuestion, ""},
		"short header":     {[]byte{1, 2, 3}, ""},
		"header only":      {query()[:12], ""},
		"longest accepted": {query(long, long, long, bytes.Repeat([]byte("a"), 61)), strings.Repeat(string(long)+".", 3) + strings.Repeat("a", 61)},
	} {
		if got := dnsQueryName(tc.msg); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestDNSTailName(t *testing.T) {
	tail := make([]byte, 8+dnsMsgMax)
	msg := query([]byte("exfil"), []byte("com"))
	copy(tail[8:], msg)
	binary.LittleEndian.PutUint32(tail, uint32(len(msg)))
	if got := dnsTailName(tail); got != "exfil.com" {
		t.Fatalf("%q", got)
	}
	binary.LittleEndian.PutUint32(tail, 1<<31) // msg_len past the copy is clamped
	if got := dnsTailName(tail); got != "exfil.com" {
		t.Fatalf("clamped: %q", got)
	}
	if got := dnsTailName(tail[:20]); got != "" {
		t.Fatalf("a plain event has no tail: %q", got)
	}
}
