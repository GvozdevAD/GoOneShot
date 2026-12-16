package wpas

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsOK(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"OK", true},
		{"OK\n", true},
		{"  OK  \n", true},
		{"FAIL", false},
		{"UNKNOWN COMMAND", false},
		{"OKAY", false},
		{"not OK really", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsOK(tc.in); got != tc.want {
			t.Errorf("IsOK(%q)=%v want %v", tc.in, got, tc.want)
		}
	}
}

func startCtrlStub(t *testing.T, remote string, reply func(req string, n int) []byte) {
	t.Helper()
	laddr := &net.UnixAddr{Name: remote, Net: "unixgram"}
	srv, err := net.ListenUnixgram("unixgram", laddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		os.Remove(remote)
	})
	go func() {
		buf := make([]byte, 256)
		nReq := 0
		for {
			n, addr, err := srv.ReadFromUnix(buf)
			if err != nil {
				return
			}
			nReq++
			if resp := reply(string(buf[:n]), nReq); resp != nil {
				_, _ = srv.WriteToUnix(resp, addr)
			}
		}
	}()
}

func TestSendReceiveOKAndFail(t *testing.T) {
	dir := t.TempDir()
	remote := filepath.Join(dir, "wpa")
	startCtrlStub(t, remote, func(req string, n int) []byte {
		if strings.Contains(req, "PING") {
			return []byte("OK\n")
		}
		return []byte("FAIL\n")
	})

	localOK := filepath.Join(dir, "cli-ok")
	c1, err := DialUnixgram(localOK, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c1.Close(); os.Remove(localOK) })

	r, err := c1.SendReceive("PING")
	if err != nil {
		t.Fatalf("OK reply: unexpected err %v", err)
	}
	if !IsOK(r) {
		t.Fatalf("want OK, got %q", r)
	}

	localFail := filepath.Join(dir, "cli-fail")
	c2, err := DialUnixgram(localFail, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c2.Close(); os.Remove(localFail) })

	r, err = c2.SendReceive("WPS_REG aa:bb:cc:dd:ee:ff 12345670")
	if err != nil {
		t.Fatalf("FAIL reply: unexpected err %v", err)
	}
	if IsOK(r) {
		t.Fatalf("want non-OK, got %q", r)
	}
	if strings.TrimSpace(r) != "FAIL" {
		t.Fatalf("want FAIL, got %q", r)
	}
}

func TestSendReceiveTimeout(t *testing.T) {
	old := sendReceiveTimeout
	sendReceiveTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sendReceiveTimeout = old })

	dir := t.TempDir()
	remote := filepath.Join(dir, "wpa-to")
	startCtrlStub(t, remote, func(string, int) []byte {
		return nil // never reply
	})

	local := filepath.Join(dir, "cli-to")
	c, err := DialUnixgram(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); os.Remove(local) })

	start := time.Now()
	_, err = c.SendReceive("WPS_REG x y")
	elapsed := time.Since(start)
	if !errors.Is(err, ErrCtrlTimeout) {
		t.Fatalf("want ErrCtrlTimeout, got %v", err)
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("timed out too early: %s", elapsed)
	}
}
