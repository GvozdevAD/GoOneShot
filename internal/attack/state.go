package attack

// ConnectionStatus reflects the current WPS transaction state.
type ConnectionStatus struct {
	Status   string // WSC_NACK, WPS_FAIL, GOT_PSK, and intermediate states
	LastMMsg int
	Essid    string
	WpaPsk   string
	Bssid    string
}

// IsFirstHalfValid reports whether the first half of the PIN was accepted.
func (c *ConnectionStatus) IsFirstHalfValid() bool { return c.LastMMsg > 5 }

// Clear resets the status.
func (c *ConnectionStatus) Clear() { *c = ConnectionStatus{} }
