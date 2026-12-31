// SPDX-License-Identifier: GPL-2.0
#pragma once

// deny_if: a hook's verdict as one of two loaded constants. clang folds `refused ? -EPERM : 0` into
// -(refused), and verifiers older than 6.17 know no bounds for a negation: the program is rejected.
static __always_inline int deny_if(bool refused)
{
	int ret = 0;
	if (refused) {
		ret = -EPERM;
		barrier_var(ret);
	}
	return ret;
}
