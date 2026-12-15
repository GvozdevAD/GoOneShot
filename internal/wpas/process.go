package wpas

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"GoOneShot/internal/ui"
)

// Process manages a running wpa_supplicant process and its output stream.
type Process struct {
	cmd      *exec.Cmd
	reader   *bufio.Reader
	exited   atomic.Bool
	ctrlPath string
}

// Start launches wpa_supplicant and waits for the control interface to appear.
func Start(iface, confPath, ctrlPath string) (*Process, error) {
	spin := ui.StartSpinner("Running wpa_supplicant")
	p := &Process{ctrlPath: ctrlPath}
	p.cmd = exec.Command("wpa_supplicant", "-K", "-d",
		"-Dnl80211,wext,hostapd,wired", "-i"+iface, "-c"+confPath)

	pr, pw, err := os.Pipe()
	if err != nil {
		spin.Stop()
		return nil, err
	}
	p.cmd.Stdout = pw
	p.cmd.Stderr = pw
	if err := p.cmd.Start(); err != nil {
		spin.Stop()
		pw.Close()
		pr.Close()
		return nil, err
	}
	pw.Close() // parent copy is no longer needed
	p.reader = bufio.NewReader(pr)

	go func() {
		p.cmd.Wait()
		p.exited.Store(true)
	}()

	for {
		if p.exited.Load() {
			spin.Stop()
			return nil, fmt.Errorf("wpa_supplicant returned an error")
		}
		if _, err := os.Stat(ctrlPath); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	spin.Stop()
	return p, nil
}

// ReadLine reads one output line. ok is false when the stream has ended.
// The process is reaped by the goroutine started in Start, so we must not call
// cmd.Wait here (a second, concurrent Wait is a race and an error).
func (p *Process) ReadLine() (string, bool) {
	line, err := p.reader.ReadString('\n')
	if line == "" && err != nil {
		return "", false
	}
	return strings.TrimRight(line, "\n"), true
}

// CleanPipe discards any output buffered so far, without blocking. The old
// fixed 300-byte read could stall whenever wpa_supplicant was momentarily
// quiet (fewer than 300 bytes available).
func (p *Process) CleanPipe() {
	if n := p.reader.Buffered(); n > 0 {
		p.reader.Discard(n)
	}
}

// Stop terminates wpa_supplicant, giving it a short grace period to deinit the
// radio cleanly. A hard SIGKILL leaves the nl80211 interface busy, so the next
// `iw scan` fails with "Device or resource busy (-16)"; SIGINT first lets
// wpa_supplicant release the interface.
func (p *Process) Stop() {
	if p.cmd == nil || p.cmd.Process == nil {
		return
	}
	p.cmd.Process.Signal(os.Interrupt)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.exited.Load() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.cmd.Process.Kill()
}
