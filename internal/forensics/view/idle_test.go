package view

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIdle_ExpiresTenMinutesAfterTheLastUse(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	i := NewIdle(func() time.Time { return now })
	require.Equal(t, 10*time.Minute, i.Left())
	now = now.Add(9 * time.Minute)
	require.Equal(t, time.Minute, i.Left())
	i.Touch()
	require.Equal(t, 10*time.Minute, i.Left())
	now = now.Add(10 * time.Minute)
	require.LessOrEqual(t, i.Left(), time.Duration(0))
}
