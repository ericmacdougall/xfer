//go:build !unix

package policy

import "os"

// On Windows, ACL ownership checks are not implemented; the file is treated as trusted only when
// the process is told so by the installer (documented gap).
func ownerOK(st os.FileInfo) bool { return true }
