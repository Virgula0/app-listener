package catalogfetch

import (
	"strings"
	"testing"
)

func TestDecodeReply(t *testing.T) {
	for name, c := range map[string]struct {
		reply, want, wantErr string
	}{
		"file":         {"\x00abc", "abc", ""},
		"error":        {"\x01no route\x1b[2J", "", "no route"},
		"empty":        {"", "", "empty reply"},
		"over limit":   {"\x00abcde", "", "malformed"},
		"unknown kind": {"\x07abc", "", "malformed"},
	} {
		got, err := decodeReply([]byte(c.reply), 4)
		if string(got) != c.want || (err == nil) != (c.wantErr == "") || err != nil && !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: raw control characters in %q", name, err)
		}
	}
}
