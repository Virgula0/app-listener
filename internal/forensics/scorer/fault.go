//go:build !ci

package scorer

import "github.com/Virgula0/app-listener/internal/forensics/model"

func injectedFault(*model.Sample) error { return nil }
