//go:build !ci

package daemon

func awaitReloadGate() {}

func awaitTrustGate() {}

func awaitStartGate() {}

func awaitUnlockGate() {}
