package attack

import "testing"

func TestActiveCleanupRunsOnceStyle(t *testing.T) {
	n := 0
	SetActiveCleanup(func() { n++ })
	RunActiveCleanup()
	RunActiveCleanup()
	if n != 2 {
		// registered fn itself is not Once; Companion.Cleanup is.
		t.Fatalf("cleanup calls=%d want 2", n)
	}
	SetActiveCleanup(nil)
	RunActiveCleanup() // no-op empty func
	if n != 2 {
		t.Fatalf("after clear, n=%d", n)
	}
}

func TestInterruptAndForceExitFlags(t *testing.T) {
	SetInterrupted(false)
	SetForceExit(false)
	if Interrupted() || ForceExit() {
		t.Fatal("flags should start clear")
	}
	SetInterrupted(true)
	SetForceExit(true)
	if !Interrupted() || !ForceExit() {
		t.Fatal("flags should be set")
	}
	SetInterrupted(false)
	SetForceExit(false)
}
