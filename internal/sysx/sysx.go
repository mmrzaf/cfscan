// Package sysx holds the few operating-system specifics cfscan needs.
package sysx

// FileLimit returns the process's soft limit on open files, or 0 if it is
// unknown. Every in-flight probe holds one socket, so this caps useful
// concurrency. (Go already raises the soft limit to the hard limit at
// startup on Unix systems.)
func FileLimit() uint64 { return fileLimit() }
