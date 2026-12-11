// @author Couchbase <info@couchbase.com>
// @copyright 2026-Present Couchbase, Inc.
//
// Use of this software is governed by the Business Source License included in
// the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
// file, in accordance with the Business Source License, use of this software
// will be governed by the Apache License, Version 2.0, included in the file
// licenses/APL2.txt.

//go:build unix

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const (
	errUnsafeParent      unusableError = "unsafe_parent"
	errNotOwned          unusableError = "not_owned_by_service_user"
	errWritableByOthers  unusableError = "writable_by_others"
	errAccessibleByGroup unusableError = "accessible_by_group"
)

// The VM opens the dump with O_CREAT|O_TRUNC and without O_EXCL or
// O_NOFOLLOW, and the dump names are predictable. So anyone who can add or
// rename entries in the directory, or in any directory on the way to it, can
// make the VM overwrite any file the service user can write, or create the
// dump in advance so that it ends up owned by them. The dump is a copy of the
// VM's memory and readable by its group, which is the directory's group on
// macOS and BSD, and on linux if the directory has the setgid bit, so that
// group must not let others reach the dump either.
//
// Returns nil if the directory is safe. The directory is walked the way the
// kernel resolves it, so that the directories that symlinks lead through are
// checked too.
func checkPermissions(dir string) error {
	// Not cleaned, since after a symlink ".." leads to the parent of its
	// target
	cur := "/"
	rest := splitPath(dir)
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		if err := checkParent(cur); err != nil {
			return err
		}
		path := filepath.Join(cur, name)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			cur = path
			continue
		}
		// Its owner can repoint it even in a sticky directory
		if !trustedOwner(info.Sys().(*syscall.Stat_t)) {
			return errUnsafeParent
		}
		// Fails with ELOOP on a symlink loop, so the walk ends
		if _, err := os.Stat(path); err != nil {
			return err
		}
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(splitPath(target), rest...)
	}
	return checkDir(cur)
}

func splitPath(path string) []string {
	var names []string
	for _, name := range strings.Split(path, "/") {
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func stat(path string) (fs.FileMode, *syscall.Stat_t, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, nil, err
	}
	return info.Mode(), info.Sys().(*syscall.Stat_t), nil
}

func trustedOwner(st *syscall.Stat_t) bool {
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}

// Others may still add entries to a sticky directory, but can't rename or
// remove ours
func checkParent(path string) error {
	mode, st, err := stat(path)
	switch {
	case err != nil:
		return err
	case !trustedOwner(st):
		return errUnsafeParent
	case mode&0o022 != 0 && mode&fs.ModeSticky == 0:
		return errUnsafeParent
	}
	return nil
}

func checkDir(path string) error {
	mode, st, err := stat(path)
	switch {
	case err != nil:
		return err
	case !trustedOwner(st):
		return errNotOwned
	case mode&0o022 != 0:
		return errWritableByOthers
	case foreignGroup(mode, st) && mode&0o010 != 0:
		return errAccessibleByGroup
	}
	return nil
}

func foreignGroup(mode fs.FileMode, st *syscall.Stat_t) bool {
	if runtime.GOOS == "linux" && mode&fs.ModeSetgid == 0 {
		return false
	}
	return st.Gid != 0 && int(st.Gid) != os.Getegid()
}
