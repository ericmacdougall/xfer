//go:build !linux

package policy

func HasCapDACReadSearch() bool { return false }
