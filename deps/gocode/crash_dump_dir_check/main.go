// @author Couchbase <info@couchbase.com>
// @copyright 2026-Present Couchbase, Inc.
//
// Use of this software is governed by the Business Source License included in
// the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
// file, in accordance with the Business Source License, use of this software
// will be governed by the Apache License, Version 2.0, included in the file
// licenses/APL2.txt.

// Checks that erlang crash dumps can be written to a directory. Run by
// crash_dump_mgr in a separate OS process, since file calls on a hung
// filesystem may never return.
//
// Usage: crash_dump_dir_check <absolute dir> <probe file name>
//
// Prints ok, does_not_exist, not_a_directory, unsafe_parent,
// not_owned_by_service_user, writable_by_others, accessible_by_group,
// path_too_long, not_writable or, if the directory can't be examined, the
// errno name (e.g. eacces).
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// A reason the directory can't be used, printed as is
type unusableError string

func (e unusableError) Error() string { return string(e) }

const (
	errDoesNotExist  unusableError = "does_not_exist"
	errNotADirectory unusableError = "not_a_directory"
	errPathTooLong   unusableError = "path_too_long"
	errNotWritable   unusableError = "not_writable"
)

func check(dir, probe string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errDoesNotExist
	case err != nil:
		return err
	case !info.IsDir():
		return errNotADirectory
	}
	if err := checkPermissions(dir); err != nil {
		return err
	}

	// The access bits don't reflect ACLs, so the only reliable check is to
	// create a file. It is created exclusively, so that a symlink planted by
	// others who can write to the directory isn't followed.
	path := filepath.Join(dir, probe)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if isNameTooLong(err) {
		return errPathTooLong
	} else if err != nil {
		return errNotWritable
	}
	f.Close()
	os.Remove(path)
	return nil
}

func resultName(err error) string {
	var unusable unusableError
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &unusable):
		return string(unusable)
	}
	return errnoName(err)
}

func main() {
	// The VMs would resolve a relative dir against their own working
	// directory, not ours
	if len(os.Args) != 3 || !filepath.IsAbs(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "usage: crash_dump_dir_check "+
			"<absolute dir> <probe file name>")
		os.Exit(2)
	}

	result := make(chan error, 1)
	go func() {
		result <- check(os.Args[1], os.Args[2])
	}()
	go func() {
		// The caller writes to stdin or closes it when it gives up on the
		// check. Exiting aborts a file call that is stuck on a hung
		// filesystem, if the filesystem allows it.
		os.Stdin.Read(make([]byte, 1))
		os.Exit(1)
	}()
	fmt.Println(resultName(<-result))
}
