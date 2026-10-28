// @author Couchbase <info@couchbase.com>
// @copyright 2026-Present Couchbase, Inc.
//
// Use of this software is governed by the Business Source License included in
// the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
// file, in accordance with the Business Source License, use of this software
// will be governed by the Apache License, Version 2.0, included in the file
// licenses/APL2.txt.

package main

import (
	"errors"
	"io/fs"

	"golang.org/x/sys/windows"
)

// Windows errors have no posix names, so only the common one is reported
func errnoName(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "eacces"
	}
	return "unknown"
}

func isNameTooLong(err error) bool {
	return errors.Is(err, windows.ERROR_FILENAME_EXCED_RANGE)
}
