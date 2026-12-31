package guard

import (
	"fmt"

	cilium "github.com/cilium/ebpf"
)

// newerHooks: the guard's programs on LSM hooks some supported kernels lack, by hook name. An LSM
// program's target is resolved at load, so there each is swapped for an inert one, never attached.
var newerHooks = map[string]string{
	// 6.8: what a compat (32-bit) ioctl calls; before that it called file_ioctl, whose program covers it.
	hookFileIoctlCompat: GuardProgGuardFileIoctlCompat,
	// 6.2: before that the ACL xattrs passed inode_setxattr and its siblings.
	"inode_set_acl":    GuardProgGuardInodeSetAcl,
	"inode_get_acl":    GuardProgGuardInodeGetAcl,
	"inode_remove_acl": GuardProgGuardInodeRemoveAcl,
	// 6.2: before that ftruncate on an fd opened earlier passes no hook.
	"file_truncate": GuardProgGuardFileTruncate,
	// 6.17: before that a file's flags took an open file.
	"inode_file_getattr": GuardProgGuardInodeFileGetattr,
	"inode_file_setattr": GuardProgGuardInodeFileSetattr,
}

// guardSpec returns the guard object's spec and the newerHooks this kernel lacks. Resolved by BTF, not
// by version: a backport counts.
func guardSpec() (*cilium.CollectionSpec, map[string]bool, error) {
	spec, err := LoadGuard()
	if err != nil {
		return nil, nil, fmt.Errorf("reading embedded guard objects: %w", err)
	}
	missing := map[string]bool{}
	for hook, prog := range newerHooks {
		if !KernelHasFunc("bpf_lsm_" + hook) {
			missing[hook] = true
			spec.Programs[prog] = InertProgram(prog)
		}
	}
	return spec, missing, nil
}
