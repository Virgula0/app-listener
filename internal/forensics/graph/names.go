package graph

import "github.com/Virgula0/app-listener/internal/forensics"

func (k NodeKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *NodeKind) UnmarshalText(b []byte) error { return forensics.UnmarshalName(k, b, NodeUnixPeer) }
