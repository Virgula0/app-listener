//go:build !ci

package daemon

func injectedForensicsFault(string) error { return nil }

func testForensicsAutostart(*forensicsService) bool { return false }
