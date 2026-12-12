//go:build !unix

package policy

import "os"

// A read-only attribute does not establish file ownership or ACL integrity.
// Refuse admin policy files until this platform has a native trust check.
func ownerOK(os.FileInfo) bool { return false }
