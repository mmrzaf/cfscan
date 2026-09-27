//go:build !linux && !darwin

package sysx

func fileLimit() uint64 { return 0 }
