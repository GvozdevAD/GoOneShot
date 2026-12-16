package attack

import "sync/atomic"

// interrupted is set by the SIGINT (Ctrl-C) handler in main.
var interrupted atomic.Bool

// forceExit is set on the second Ctrl-C; main should tear down and exit.
var forceExit atomic.Bool

// activeCleanup holds Cleanup for the Companion currently in use, so a forced
// exit can still stop wpa_supplicant before os.Exit.
var activeCleanup atomic.Value // stores func()

// SetInterrupted sets or clears the interrupt flag.
func SetInterrupted(v bool) { interrupted.Store(v) }

// Interrupted reports whether an interrupt was requested.
func Interrupted() bool { return interrupted.Load() }

// SetForceExit marks a hard abort (second Ctrl-C).
func SetForceExit(v bool) { forceExit.Store(v) }

// ForceExit reports whether a hard abort was requested.
func ForceExit() bool { return forceExit.Load() }

// SetActiveCleanup registers fn to run on forced exit (pass nil to clear).
func SetActiveCleanup(fn func()) {
	if fn == nil {
		activeCleanup.Store(func() {})
		return
	}
	activeCleanup.Store(fn)
}

// RunActiveCleanup runs the registered cleanup, if any.
func RunActiveCleanup() {
	v := activeCleanup.Load()
	if v == nil {
		return
	}
	if fn, ok := v.(func()); ok && fn != nil {
		fn()
	}
}
