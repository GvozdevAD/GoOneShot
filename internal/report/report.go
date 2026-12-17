// Package report saves results (.txt/.csv), PIN files and sessions (.run),
// and loads the list of already known networks.
package report

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"GoOneShot/internal/ui"
)

// runFile returns the .run file path for a BSSID in the given directory.
func runFile(dir, bssid string) string {
	return filepath.Join(dir, strings.ToUpper(strings.ReplaceAll(bssid, ":", ""))+".run")
}

// SaveCredentials appends credentials to stored.txt and stored.csv.
func SaveCredentials(reportsDir, bssid, essid, wpsPin, wpaPsk string) {
	os.MkdirAll(reportsDir, 0o755)
	txt := filepath.Join(reportsDir, "stored.txt")
	csvPath := filepath.Join(reportsDir, "stored.csv")
	dateStr := time.Now().Format("02.01.2006 15:04")

	var writeErrs []string

	if f, err := os.OpenFile(txt, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		writeErrs = append(writeErrs, txt+": "+err.Error())
	} else {
		fmt.Fprintf(f, "%s\nBSSID: %s\nESSID: %s\nWPS PIN: %s\nWPA PSK: %s\n\n",
			dateStr, bssid, essid, wpsPin, wpaPsk)
		f.Close()
	}

	_, statErr := os.Stat(csvPath)
	writeHeader := os.IsNotExist(statErr)
	if cf, err := os.OpenFile(csvPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		writeErrs = append(writeErrs, csvPath+": "+err.Error())
	} else {
		w := csv.NewWriter(cf)
		w.Comma = ';'
		if writeHeader {
			w.Write([]string{"Date", "BSSID", "ESSID", "WPS PIN", "WPA PSK"})
		}
		w.Write([]string{dateStr, bssid, essid, wpsPin, wpaPsk})
		w.Flush()
		cf.Close()
	}

	if len(writeErrs) > 0 {
		ui.Failf("Failed to save credentials: %s", strings.Join(writeErrs, "; "))
	} else {
		ui.Infof("Credentials saved to %s, %s", txt, csvPath)
	}
}

// SavePin saves a computed PIN for a BSSID.
func SavePin(pixiewpsDir, bssid, pin string) {
	fn := runFile(pixiewpsDir, bssid)
	os.WriteFile(fn, []byte(pin), 0o644)
	ui.Infof("PIN saved in %s", fn)
}

// LoadPin loads a previously saved PIN.
func LoadPin(pixiewpsDir, bssid string) (string, bool) {
	data, err := os.ReadFile(runFile(pixiewpsDir, bssid))
	if err != nil {
		return "", false
	}
	return firstLine(data), true
}

// RemovePin deletes the PIN file (no error if missing).
func RemovePin(pixiewpsDir, bssid string) {
	os.Remove(runFile(pixiewpsDir, bssid))
}

// SaveSession saves the bruteforce mask for later resume.
func SaveSession(sessionsDir, bssid, mask string) {
	fn := runFile(sessionsDir, bssid)
	os.WriteFile(fn, []byte(mask), 0o644)
	ui.Infof("Session saved in %s", fn)
}

// LoadSession loads a saved bruteforce mask.
func LoadSession(sessionsDir, bssid string) (string, bool) {
	data, err := os.ReadFile(runFile(sessionsDir, bssid))
	if err != nil {
		return "", false
	}
	return firstLine(data), true
}

// attemptsFile is where per-BSSID attack outcomes are logged.
func attemptsFile(reportsDir string) string {
	return filepath.Join(reportsDir, "attempts.csv")
}

// Attempt is the aggregated attack history for one BSSID.
type Attempt struct {
	Result   string // success / failed / weak / locked
	Count    int    // total recorded attempts
	LastM    int    // furthest WPS M-message reached on the latest attempt
	LastSeen string // timestamp of the latest attempt (DD.MM.YYYY HH:MM)
}

// RecordAttempt appends an attack outcome for a BSSID so the scanner can show
// whether a network was already tried and with what result. lastM is the
// furthest WPS message number reached (0 if none). Unlike SaveCredentials this
// records failures too and is independent of --write (no secrets, only metadata).
func RecordAttempt(reportsDir, bssid, essid, result string, lastM int) {
	os.MkdirAll(reportsDir, 0o755)
	path := attemptsFile(reportsDir)
	_, statErr := os.Stat(path)
	writeHeader := os.IsNotExist(statErr)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Comma = ';'
	if writeHeader {
		w.Write([]string{"Date", "BSSID", "ESSID", "Result", "LastM"})
	}
	w.Write([]string{
		time.Now().Format("02.01.2006 15:04"),
		strings.ToUpper(bssid),
		essid,
		result,
		strconv.Itoa(lastM),
	})
	w.Flush()
}

// LoadAttempts reads attempts.csv and returns the aggregated history per BSSID
// (uppercase key, matching the scanner's BSSID formatting). "success" is sticky:
// once a network was cracked, a later failed attempt must not downgrade it, but
// Count and LastSeen still advance.
func LoadAttempts(reportsDir string) map[string]Attempt {
	res := make(map[string]Attempt)
	f, err := os.Open(attemptsFile(reportsDir))
	if err != nil {
		return res
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = ';'
	r.FieldsPerRecord = -1
	rows, _ := r.ReadAll()
	for i, row := range rows {
		if i == 0 {
			continue // header
		}
		if len(row) < 4 {
			continue
		}
		bssid := strings.ToUpper(row[1])
		result := row[3]
		lastM := 0
		if len(row) >= 5 {
			lastM, _ = strconv.Atoi(row[4])
		}
		cur := res[bssid]
		cur.Count++
		cur.LastSeen = row[0]
		cur.LastM = lastM
		if cur.Result != "success" {
			cur.Result = result
		}
		res[bssid] = cur
	}
	return res
}

// LoadStored reads stored.csv and returns a set of (BSSID, ESSID) pairs.
func LoadStored(reportsDir string) map[[2]string]bool {
	stored := make(map[[2]string]bool)
	f, err := os.Open(filepath.Join(reportsDir, "stored.csv"))
	if err != nil {
		return stored
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = ';'
	r.FieldsPerRecord = -1
	rows, _ := r.ReadAll()
	for i, row := range rows {
		if i == 0 {
			continue // header
		}
		if len(row) >= 3 {
			stored[[2]string{row[1], row[2]}] = true
		}
	}
	return stored
}

func firstLine(data []byte) string {
	return strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
}
