//go:build ci

package forensics

import "os"

// testPasswordEnv is compiled only with -tags ci, which release builds never set: the integration
// suite drives the forensics CLI without a terminal. Every other build reads the terminal only.
const testPasswordEnv = "APPLISTENER_TEST_FORENSICS_PASSWORD" //nolint:gosec // env var name, not a credential

func init() {
	if pw := os.Getenv(testPasswordEnv); pw != "" {
		sys.password = func() (string, error) { return pw, nil }
		sys.confirm = func(string) (bool, error) { return true, nil }
	}
}
