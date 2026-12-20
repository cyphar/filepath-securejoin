// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Copyright (C) 2026 SUSE LLC. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package securejoin

import (
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// A seccomp filter can take openat2(2) away but never gives it back, so
// unavailability can be cached.
var noOpenat2 int32

// Without symlinks SecureJoinVFS resolves to the lexical join.
func fastJoin(root, unsafePath string) (joined string, ok bool) {
	// SecureJoinVFS resolves ".." through symlinks, not lexically.
	if hasDotDot(unsafePath) || atomic.LoadInt32(&noOpenat2) != 0 {
		return "", false
	}
	cleaned := filepath.Join("/", unsafePath)
	// One lstat(2) beats openat2(2) plus close(2) where syscalls dominate.
	if !strings.Contains(cleaned[1:], "/") {
		return "", false
	}
	joined = filepath.Join(root, cleaned)
	fd, err := unix.Openat2(unix.AT_FDCWD, joined, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err == nil {
		_ = unix.Close(fd)
		return joined, true
	}
	// No symlink before the missing component, and SecureJoinVFS joins the
	// rest lexically.
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return joined, true
	}
	if errors.Is(err, unix.ENOSYS) {
		atomic.StoreInt32(&noOpenat2, 1)
	}
	return "", false
}
