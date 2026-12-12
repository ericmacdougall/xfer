//go:build !unix && !windows

package journal

import (
	"errors"
	"os"
)

// Opening a journal without excluding other writers can silently lose records.
func lockFile(*os.File) (func(), error) { return nil, errors.ErrUnsupported }
