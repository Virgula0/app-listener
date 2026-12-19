package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// yamlNode is the JSON document as an ordered tree, so the yaml keeps the json's key order.
type yamlNode struct {
	scalar string // already yaml-safe; set when neither map nor seq
	isMap  bool
	isSeq  bool
	keys   []string
	kids   []*yamlNode
}

// renderYAML emits the json encoding as block yaml, so both carry identical data. Every string
// is double-quoted with json escapes (valid yaml escapes): attacker-named paths can't open a
// new key, a comment or an anchor.
func renderYAML(f *doc.Finding) ([]byte, error) {
	j, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.UseNumber()
	root, err := decodeYAMLNode(dec)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("# app-listener forensics finding\n")
	emitYAMLMap(&b, root, 0, false)
	return b.Bytes(), nil
}

func decodeYAMLNode(dec *json.Decoder) (*yamlNode, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case json.Delim:
		return decodeYAMLContainer(dec, v)
	case string:
		q, err := json.Marshal(v)
		return &yamlNode{scalar: string(q)}, err
	case json.Number:
		return &yamlNode{scalar: v.String()}, nil
	case bool:
		return &yamlNode{scalar: strconv.FormatBool(v)}, nil
	case nil:
		return &yamlNode{scalar: "null"}, nil
	}
	return nil, fmt.Errorf("yaml: unexpected json token %v", tok)
}

func decodeYAMLContainer(dec *json.Decoder, open json.Delim) (*yamlNode, error) {
	n := &yamlNode{isMap: open == '{', isSeq: open == '['}
	for dec.More() {
		if n.isMap {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, errors.New("yaml: non-string json key")
			}
			n.keys = append(n.keys, ks)
		}
		kid, err := decodeYAMLNode(dec)
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, kid)
	}
	_, err := dec.Token() // closing delimiter
	return n, err
}

var plainYAMLKey = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// yamlKey leaves struct-tag keys plain and quotes the rest (map keys such as node IDs carry
// attacker-named domains and socket paths) and any word yaml 1.1 would read as a bool or null.
func yamlKey(k string) string {
	switch strings.ToLower(k) {
	case "y", "n", "yes", "no", "on", "off", "true", "false", "null":
	default:
		if plainYAMLKey.MatchString(k) {
			return k
		}
	}
	q, _ := json.Marshal(k)
	return string(q)
}

// inline reports whether n fits after "key:" or "- " on the same line.
func (n *yamlNode) inline() (string, bool) {
	switch {
	case n.isMap && len(n.kids) == 0:
		return "{}", true
	case n.isSeq && len(n.kids) == 0:
		return "[]", true
	case !n.isMap && !n.isSeq:
		return n.scalar, true
	}
	return "", false
}

// emitYAMLMap writes n's pairs at indent; firstInline means the first key follows a "- ".
func emitYAMLMap(b *bytes.Buffer, n *yamlNode, indent int, firstInline bool) {
	for i, k := range n.keys {
		if i > 0 || !firstInline {
			b.WriteString(strings.Repeat(" ", indent))
		}
		b.WriteString(yamlKey(k))
		b.WriteByte(':')
		emitYAMLValue(b, n.kids[i], indent)
	}
}

func emitYAMLValue(b *bytes.Buffer, v *yamlNode, indent int) {
	if s, ok := v.inline(); ok {
		b.WriteString(" " + s + "\n")
		return
	}
	b.WriteByte('\n')
	if v.isMap {
		emitYAMLMap(b, v, indent+2, false)
	} else {
		emitYAMLSeq(b, v, indent+2)
	}
}

func emitYAMLSeq(b *bytes.Buffer, n *yamlNode, indent int) {
	for _, item := range n.kids {
		b.WriteString(strings.Repeat(" ", indent) + "-")
		switch s, ok := item.inline(); {
		case ok:
			b.WriteString(" " + s + "\n")
		case item.isMap:
			b.WriteByte(' ')
			emitYAMLMap(b, item, indent+2, true)
		default:
			b.WriteByte('\n')
			emitYAMLSeq(b, item, indent+2)
		}
	}
}
