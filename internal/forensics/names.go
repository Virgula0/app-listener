package forensics

import "fmt"

// UnmarshalName sets *dst to the value in 0..last whose String is text; an unknown name is an
// error, so a malformed finding never decodes to a default kind or outcome.
func UnmarshalName[T interface {
	~uint8
	String() string
}](dst *T, text []byte, last T) error {
	for v := T(0); ; v++ {
		if v.String() == string(text) {
			*dst = v
			return nil
		}
		if v == last {
			return fmt.Errorf("unknown %T %q", *dst, text)
		}
	}
}

func (k Kind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Kind) UnmarshalText(b []byte) error { return UnmarshalName(k, b, KindLineage) }

func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

func (o *Outcome) UnmarshalText(b []byte) error { return UnmarshalName(o, b, OutcomeFailed) }

// Label is the outcome as shown to a reader: a denial is capitalized so it can't be skimmed past.
func (o Outcome) Label() string {
	if o == OutcomeDenied {
		return "DENIED"
	}
	return o.String()
}
