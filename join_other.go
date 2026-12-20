// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

// Copyright (C) 2026 SUSE LLC. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package securejoin

func fastJoin(_, _ string) (string, bool) {
	return "", false
}
