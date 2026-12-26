package guard

import "fmt"

// TrustRow is one exe key's state across the shared guard maps.
type TrustRow struct {
	// Allowed: a whitelist row (GUARD_ALLOW or GUARD_ALLOW_ROOT) on some resource.
	Allowed bool
	// Blocked: a GUARD_BLOCK row (a blacklist, or a whitelisted binary demoted on tamper).
	Blocked bool
	// Confined: its unix connects or its helper role are confined (guard_unix_roles).
	Confined bool
	// Superseded: the kernel marked the key replaced (exe_supersede.h); keyed by the real key.
	Superseded bool
}

// TrustSnapshot reads every exe key's whitelist rows, confine role and supersede mark. It only
// reads: forensics describes episodes with it and nothing it returns is ever a policy input. Keys
// are as the maps hold them: a row of a multicall applet carries its tag, a supersede mark the
// real key. Empty, not an error, while no guard runs.
func TrustSnapshot() (map[GuardInodeKey]TrustRow, error) {
	out := map[GuardInodeKey]TrustRow{}
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		return out, nil
	}
	var rk GuardResInodeKey
	var action uint8
	it := e.objs.GuardExeActions.Iterate()
	for it.Next(&rk, &action) {
		row := out[rk.Ino]
		switch action {
		case GUARD_ALLOW, GUARD_ALLOW_ROOT:
			row.Allowed = true
		case GUARD_BLOCK:
			row.Blocked = true
		}
		out[rk.Ino] = row
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("reading guard_exe_actions: %w", err)
	}
	if e.objs.GuardUnixRoles != nil {
		var k GuardInodeKey
		var role uint8
		it := e.objs.GuardUnixRoles.Iterate()
		for it.Next(&k, &role) {
			if role&(unixConfined|helperConfined) != 0 {
				row := out[k]
				row.Confined = true
				out[k] = row
			}
		}
		if err := it.Err(); err != nil {
			return nil, fmt.Errorf("reading guard_unix_roles: %w", err)
		}
	}
	return out, supersededInto(out)
}

func supersededInto(out map[GuardInodeKey]TrustRow) error {
	maps, err := supersedeMaps()
	if err != nil {
		return err
	}
	var k GuardInodeKey
	var v GuardExeSupersede
	it := maps[GuardMapExeSuperseded].Iterate()
	for it.Next(&k, &v) {
		row := out[k]
		row.Superseded = true
		out[k] = row
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading exe_superseded: %w", err)
	}
	return nil
}
