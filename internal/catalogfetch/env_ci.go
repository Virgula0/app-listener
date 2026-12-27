//go:build ci

package catalogfetch

// testEnv points the worker at the integration suite's release server (catalog's keys_ci.go).
var testEnv = []string{"APPLISTENER_TEST_CATALOG_URL"}
