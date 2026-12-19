package networkmonitor

import (
	"encoding/binary"
	"strconv"
	"strings"
)

// dnsMsgMax is networkmonitor.bpf.c's DNS_MSG_MAX.
const dnsMsgMax = 256

// dnsTailName decodes a struct dns_event's tail (msg_len, pad, msg) into its query's name; "" for
// an event without one (any other event: no tail).
func dnsTailName(tail []byte) string {
	if len(tail) < 8+dnsMsgMax {
		return ""
	}
	n := min(int(binary.LittleEndian.Uint32(tail)), dnsMsgMax)
	return dnsQueryName(tail[8 : 8+n])
}

const (
	dnsHeaderLen = 12
	dnsMaxLabel  = 63
	dnsMaxName   = 255 // wire bytes, root label included
)

// dnsQueryName is the first question's name of DNS message msg, rendered for display: lowercased,
// each byte outside [a-z0-9_-] (a dot inside a label, a separator, a control byte) escaped as \DDD
// as dig prints it, "..." appended when msg ends inside it. "" when msg is no query or the name is
// malformed (a compression pointer has nothing to point back to in a question).
func dnsQueryName(msg []byte) string {
	if len(msg) < dnsHeaderLen || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return ""
	}
	var b strings.Builder
	wire := 1
	for i := dnsHeaderLen; ; {
		if i >= len(msg) {
			return truncated(&b)
		}
		l := int(msg[i])
		i++
		if l == 0 {
			if b.Len() == 0 {
				return "."
			}
			return b.String()
		}
		if wire += l + 1; l > dnsMaxLabel || wire > dnsMaxName {
			return ""
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for range l {
			if i >= len(msg) {
				return truncated(&b)
			}
			writeLabelByte(&b, msg[i])
			i++
		}
	}
}

func truncated(b *strings.Builder) string {
	if b.Len() == 0 {
		return ""
	}
	return b.String() + "..."
}

func writeLabelByte(b *strings.Builder, c byte) {
	switch {
	case c >= 'A' && c <= 'Z':
		b.WriteByte(c + 'a' - 'A')
	case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		b.WriteByte(c)
	default:
		b.WriteByte('\\')
		d := strconv.Itoa(int(c))
		b.WriteString(strings.Repeat("0", 3-len(d)) + d)
	}
}
