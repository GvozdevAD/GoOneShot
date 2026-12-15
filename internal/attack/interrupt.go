package attack

import "sync/atomic"

// interrupted is set by the SIGINT (Ctrl-C) handler in main.
var interrupted atomic.Bool

// SetInterrupted sets or clears the interrupt flag.
func SetInterrupted(v bool) { interrupted.Store(v) }

// Interrupted reports whether an interrupt was requested.
func Interrupted() bool { return interrupted.Load() }
