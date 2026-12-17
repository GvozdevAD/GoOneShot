package wps

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParsePinLine_Valid8Digit(t *testing.T) {
	pin, ok, warn := ParsePinLine("12345670")
	if !ok {
		t.Fatal("expected ok=true")
	}
	if pin != "12345670" {
		t.Fatalf("got %q", pin)
	}
	if warn != "" {
		t.Fatalf("unexpected warn: %q", warn)
	}
}

func TestParsePinLine_Valid7Digit(t *testing.T) {
	// 1234567 → checksum should be appended
	v, err := parseInt64("1234567")
	if err != nil {
		t.Fatal(err)
	}
	want := "1234567" + string(rune('0'+int(Checksum(v))))
	pin, ok, _ := ParsePinLine("1234567")
	if !ok {
		t.Fatal("expected ok=true")
	}
	if pin != want {
		t.Fatalf("got %q want %q", pin, want)
	}
}

func TestParsePinLine_BadChecksum(t *testing.T) {
	// 12345679 — checksum digit is 9 but should be 0
	pin, ok, warn := ParsePinLine("12345679")
	if !ok {
		t.Fatal("expected ok=true (broken checksums are kept)")
	}
	if pin != "12345679" {
		t.Fatalf("got %q", pin)
	}
	if warn == "" {
		t.Fatal("expected a checksum warning")
	}
}

func TestParsePinLine_Comment(t *testing.T) {
	for _, line := range []string{"", "   ", "# comment", "// another"} {
		_, ok, _ := ParsePinLine(line)
		if ok {
			t.Fatalf("expected ok=false for %q", line)
		}
	}
}

func TestParsePinLine_NonNumeric(t *testing.T) {
	_, ok, _ := ParsePinLine("abcdef")
	if ok {
		t.Fatal("expected ok=false for non-numeric")
	}
}

func TestParsePinLine_4Digit(t *testing.T) {
	// 4-digit PINs are rejected: they are only meaningful as bruteforce masks,
	// not as full WPS_REG PINs.
	_, ok, warn := ParsePinLine("1234")
	if ok {
		t.Fatal("expected ok=false for 4-digit PIN")
	}
	if warn == "" {
		t.Fatal("expected a warning explaining rejection")
	}
}

func TestParsePinLine_WrongLength(t *testing.T) {
	for _, s := range []string{"1", "12", "123", "12345", "123456", "123456789"} {
		_, ok, warn := ParsePinLine(s)
		if ok {
			t.Fatalf("expected ok=false for %q", s)
		}
		if warn == "" {
			t.Fatalf("expected warn for %q", s)
		}
	}
}

func TestLoadPinList_Empty(t *testing.T) {
	pins, warns, err := LoadPinList("")
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("expected no warnings for defaults, got %v", warns)
	}
	if len(pins) == 0 {
		t.Fatal("expected non-empty defaults")
	}
	for _, p := range pins {
		if p.Confidence != "HIGH" {
			t.Fatalf("expected HIGH confidence, got %q", p.Confidence)
		}
	}
}

func TestLoadPinList_FromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")
	content := "12345670\n00000000\n# a comment\nbad line\n20122012\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pins, _, err := LoadPinList(path)
	if err != nil {
		t.Fatal(err)
	}
	// Should have 3 valid PINs: 12345670, 00000000, 20122012
	if len(pins) != 3 {
		t.Fatalf("got %d pins, want 3", len(pins))
	}
	got := make([]string, 0, len(pins))
	for _, p := range pins {
		got = append(got, p.Pin)
	}
	want := []string{"12345670", "00000000", "20122012"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLoadPinList_FileNotFound(t *testing.T) {
	_, _, err := LoadPinList("/nonexistent/pins.txt")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadPinList_AllInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(path, []byte("abc\nxyz\n12\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadPinList(path)
	if err == nil {
		t.Fatal("expected error when no valid PINs found")
	}
}

func TestDefaultPinList_AllValid(t *testing.T) {
	pins := DefaultPinList()
	if len(pins) == 0 {
		t.Fatal("expected non-empty")
	}
	seen := make(map[string]bool)
	for _, p := range pins {
		if p.Pin == "" {
			t.Fatal("empty PIN in defaults")
		}
		if seen[p.Pin] {
			t.Fatalf("duplicate PIN %q in defaults", p.Pin)
		}
		seen[p.Pin] = true
	}
}

func TestLoadPinList_Warnings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "warn.txt")
	// 12345679 has bad checksum (should be 0), "bad" is invalid, 1234 is 4-digit (rejected)
	content := "12345679\nbad\n1234\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pins, warns, err := LoadPinList(path)
	if err != nil {
		t.Fatal(err)
	}
	// Only 12345679 should be kept (bad checksum is tolerated)
	if len(pins) != 1 {
		t.Fatalf("got %d pins, want 1", len(pins))
	}
	if pins[0].Pin != "12345679" {
		t.Fatalf("got %q, want 12345679", pins[0].Pin)
	}
	// Warnings: line 1 (checksum), line 2 (not numeric), line 3 (unsupported length)
	if len(warns) != 3 {
		t.Fatalf("got %d warnings, want 3: %v", len(warns), warns)
	}
}

// Helper to avoid importing strconv in test.
func parseInt64(s string) (int64, error) {
	var v int64
	for _, c := range s {
		v = v*10 + int64(c-'0')
	}
	return v, nil
}