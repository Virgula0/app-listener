//go:build !ci

package daemon

func catalogCheckTimes() checkTimes { return defaultCheckTimes }
