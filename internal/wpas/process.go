package wpas

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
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
	fmt.Println("[*] Running wpa_supplicant…")
	p := &Process{ctrlPath: ctrlPath}
	p.cmd = exec.Command("wpa_supplicant", "-K", "-d",
		"-Dnl80211,wext,hostapd,wired", "-i"+iface, "-c"+confPath)

	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p.cmd.Stdout = pw
	p.cmd.Stderr = pw
	if err := p.cmd.Start(); err != nil {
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
			return nil, fmt.Errorf("wpa_supplicant returned an error")
		}
		if _, err := os.Stat(ctrlPath); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return p, nil
}

// ReadLine reads one output line. ok is false when the stream has ended.
func (p *Process) ReadLine() (string, bool) {
	line, err := p.reader.ReadString('\n')
	if line == "" && err != nil {
		p.cmd.Wait()
		return "", false
	}
	return strings.TrimRight(line, "\n"), true
}

// CleanPipe discards buffered output (equivalent to stdout.read(300)).
func (p *Process) CleanPipe() {
	tmp := make([]byte, 300)
	io.ReadFull(p.reader, tmp)
}

// Stop terminates the wpa_supplicant process.
func (p *Process) Stop() {
	if p.cmd != nil && p.cmd.Process != nil {
		p.cmd.Process.Signal(os.Interrupt)
		p.cmd.Process.Kill()
	}
}
