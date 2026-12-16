// Package wpas wraps wpa_supplicant: control socket, process lifecycle,
// and debug-log parsing into events.
package wpas

import (
	"errors"
	"net"
	"strings"
	"time"
)

// CtrlReadTimeout is the default bound for SendReceive waits. A wpa_supplicant
// that never answers (e.g. WPS_REG) fails cleanly instead of blocking forever —
// the attack watchdog is only armed after this call returns.
const CtrlReadTimeout = 10 * time.Second

// sendReceiveTimeout is the active deadline; tests may shorten it.
var sendReceiveTimeout = CtrlReadTimeout

// ErrCtrlTimeout is returned when wpa_supplicant does not reply in time.
var ErrCtrlTimeout = errors.New("wpa_supplicant control reply timeout")

// Client is an AF_UNIX/SOCK_DGRAM control socket for wpa_supplicant.
type Client struct {
	conn       *net.UnixConn
	socketFile string
}

// DialUnixgram binds a local socket and connects to remote.
func DialUnixgram(local, remote string) (*Client, error) {
	laddr := &net.UnixAddr{Name: local, Net: "unixgram"}
	raddr := &net.UnixAddr{Name: remote, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", laddr, raddr)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, socketFile: local}, nil
}

// Send sends a command without waiting for a reply.
func (c *Client) Send(command string) {
	if c == nil || c.conn == nil {
		return
	}
	_, _ = c.conn.Write([]byte(command))
}

// IsOK reports whether a control-interface reply is the success token "OK"
// (exact match after trim). Avoids false positives from strings.Contains.
func IsOK(reply string) bool {
	return strings.TrimSpace(reply) == "OK"
}

// SendReceive sends a command and returns the reply body.
// On timeout it returns ("", ErrCtrlTimeout); write/read errors are returned
// as-is. An empty reply with a nil error means wpa answered with zero bytes.
func (c *Client) SendReceive(command string) (string, error) {
	if c == nil || c.conn == nil {
		return "", errors.New("wpa control socket not connected")
	}
	if _, err := c.conn.Write([]byte(command)); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	_ = c.conn.SetReadDeadline(time.Now().Add(sendReceiveTimeout))
	n, err := c.conn.Read(buf)
	_ = c.conn.SetReadDeadline(time.Time{}) // clear the deadline
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "", ErrCtrlTimeout
		}
		return "", err
	}
	return string(buf[:n]), nil
}

// SocketFile returns the path to the local socket.
func (c *Client) SocketFile() string { return c.socketFile }

// Close closes the socket.
func (c *Client) Close() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}
