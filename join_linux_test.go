// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Copyright (C) 2026 SUSE LLC. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package securejoin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cyphar/filepath-securejoin/internal/testutils"
)

func TestFastJoinMatchesWalk(t *testing.T) {
	dir := expandedTempDir(t)

	testutils.MkdirAll(t, filepath.Join(dir, "a", "b", "c"), 0o755)
	testutils.WriteFile(t, filepath.Join(dir, "a", "file"), nil, 0o644)
	testutils.Symlink(t, "b", filepath.Join(dir, "a", "rel"))
	testutils.Symlink(t, "b/c", filepath.Join(dir, "a", "deep"))
	testutils.Symlink(t, "/a/b", filepath.Join(dir, "a", "abs"))
	testutils.Symlink(t, "missing", filepath.Join(dir, "a", "dangling"))
	testutils.Symlink(t, "loop", filepath.Join(dir, "a", "loop"))
	testutils.Symlink(t, "../../../../..", filepath.Join(dir, "a", "escape"))
	testutils.Symlink(t, "a", filepath.Join(dir, "top"))

	for _, unsafePath := range []string{
		"a",
		"a/b",
		"a/b/c",
		"/a/b/c/",
		"a//b/./c",
		"a/b/c/missing/x",
		"a/missing/b/c",
		"a/file/x",
		"a/file/x/y",
		"a/rel/c",
		"a/abs/c",
		"a/dangling/x",
		"a/loop/x",
		"a/escape/etc/passwd",
		"top/b/c",
		"a/b/../rel/c",
		"a/rel/../b",
		"a/deep/../c",
		"a/deep/../x/y",
		"../a/b",
		"missing/a/b",
	} {
		want, wantErr := SecureJoinVFS(dir, unsafePath, osVFS{})
		got, ok := fastJoin(dir, unsafePath)
		if !ok {
			continue
		}
		require.NoError(t, wantErr, "SecureJoinVFS(%q)", unsafePath)
		assert.Equal(t, want, got, "fastJoin(%q)", unsafePath)
	}
}

func BenchmarkSecureJoin(b *testing.B) {
	dir := b.TempDir()
	components := []string{"usr", "lib", "node_modules", "pkg", "dist", "esm", "index.js"}
	testutils.MkdirAll(b, filepath.Join(append([]string{dir}, components[:len(components)-1]...)...), 0o755)
	testutils.WriteFile(b, filepath.Join(append([]string{dir}, components...)...), nil, 0o644)

	for _, depth := range []int{2, 3, 7} {
		unsafePath := filepath.Join(components[:depth]...)
		b.Run(fmt.Sprintf("depth=%d/openat2", depth), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, ok := fastJoin(dir, unsafePath); !ok {
					b.Fatal("fast path declined")
				}
			}
		})
		b.Run(fmt.Sprintf("depth=%d/lstat", depth), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := SecureJoinVFS(dir, unsafePath, osVFS{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func FuzzFastJoin(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 2, 1, 0, 0, 1}, "a/b/c")
	f.Add([]byte{0, 0, 0, 0, 0, 2, 0, 0, 0, 4}, "a/x/y")
	f.Add([]byte{0, 0, 0, 0, 0, 2, 1, 0, 0, 5}, "b/a/a")
	f.Add([]byte{0, 0, 0, 0, 0, 1, 1, 0, 0, 0}, "a/b/x")

	names := []string{"a", "b", "c"}
	targets := []string{"a", "a/b", "/a", "/a/b", "..", "../..", "../../../..", "/", "missing", "b", "a/../b"}

	f.Fuzz(func(t *testing.T, tree []byte, unsafePath string) {
		dir := expandedTempDir(t)

		// Every entry is created below real directories only, so no escaping
		// symlink can make the fuzzer write outside dir.
		for i := 0; i+4 < len(tree) && i < 5*16; i += 5 {
			depth := 1 + int(tree[i+1])%3
			parent := dir
			ok := true
			for _, c := range tree[i+2 : i+2+depth-1] {
				parent = filepath.Join(parent, names[int(c)%len(names)])
				fi, err := os.Lstat(parent)
				if os.IsNotExist(err) {
					err = os.Mkdir(parent, 0o755)
				} else if err == nil && !fi.IsDir() {
					ok = false
				}
				if err != nil || !ok {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			path := filepath.Join(parent, names[int(tree[i+4])%len(names)])
			switch tree[i] % 3 {
			case 0:
				_ = os.Mkdir(path, 0o755)
			case 1:
				if fd, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err == nil {
					_ = fd.Close()
				}
			case 2:
				_ = os.Symlink(targets[int(tree[i+4])%len(targets)], path)
			}
		}

		want, err := SecureJoinVFS(dir, unsafePath, cleanPathVFS{t: t, root: dir})
		got, ok := fastJoin(dir, unsafePath)
		if !ok {
			return
		}
		require.NoError(t, err, "SecureJoinVFS(%q)", unsafePath)
		assert.Equal(t, want, got, "fastJoin(%q)", unsafePath)
	})
}

// The walk has to lstat the same path openat2(2) sees in fastJoin.
type cleanPathVFS struct {
	osVFS
	t    *testing.T
	root string
}

func (v cleanPathVFS) Lstat(name string) (os.FileInfo, error) {
	rel := strings.TrimPrefix(name, v.root)
	if rel == name || rel != filepath.Clean(rel) || !strings.HasPrefix(rel, "/") {
		v.t.Errorf("lstat(%q) is not a clean path below %q", name, v.root)
	}
	return v.osVFS.Lstat(name)
}
