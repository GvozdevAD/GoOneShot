// Package wpas wraps wpa_supplicant: control socket, process lifecycle,
// and debug-log parsing into events.
package wpas

import (
	"net"
	"time"
)

// ctrlReadTimeout bounds how long SendReceive waits for a reply, so a
// wpa_supplicant that never answers a command (e.g. WPS_REG) fails cleanly
// instead of blocking the reader forever — the attack watchdog is only armed
// after this call returns.
const ctrlReadTimeout = 10 * time.Second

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
	c.conn.Write([]byte(command))
}

// SendReceive sends a command and returns the reply (empty on timeout).
func (c *Client) SendReceive(command string) string {
	c.conn.Write([]byte(command))
	buf := make([]byte, 4096)
	c.conn.SetReadDeadline(time.Now().Add(ctrlReadTimeout))
	n, _ := c.conn.Read(buf)
	c.conn.SetReadDeadline(time.Time{}) // clear the deadline
	return string(buf[:n])
}

// SocketFile returns the path to the local socket.
func (c *Client) SocketFile() string { return c.socketFile }

// Close closes the socket.
func (c *Client) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}
