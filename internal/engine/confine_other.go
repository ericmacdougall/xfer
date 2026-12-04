//go:build !unix

package engine

import "os"

// linkCount is unknown here: the standard library's FileInfo does not expose a link count on this platform,
// so a partial download file with other hard links is NOT detected. The regular-file and lstat/fstat identity
// checks still apply. This is a documented gap, not a claim of protection.
func linkCount(os.FileInfo) (n uint64, known bool) { return 0, false }

// fileIdentity is unknown here (FileInfo exposes no stable file id on this platform), so a published download
// whose completed record was lost cannot be recognised on replay; it fails instead of adopting the file.
func fileIdentity(os.FileInfo) (id string, known bool) { return "", false }

// dirIdentity is unknown here; directory sync is not done on this platform either (see syncDirPath).
func dirIdentity(os.FileInfo) (id string, known bool) { return "", false }

// dirGeneration is unknown here.
var dirGeneration = func(*os.File) (string, bool) { return "", false }

// dirIdentityFile is unknown here (empty id).
func dirIdentityFile(*os.File) (id string, gen bool, err error) { return "", false, nil }
