package attack

import (
	"testing"

	"GoOneShot/internal/wps"
)

func TestAutoPinCandidates_WordlistFirst(t *testing.T) {
	c := &Companion{
		gen:   wps.New(),
		essid: "TestNet",
		pinList: []wps.SuggestedPin{
			{ID: "pinlist", Name: "Wordlist", Pin: "11111111", Confidence: "HIGH", Reason: "test"},
			{ID: "pinlist", Name: "Wordlist", Pin: "22222222", Confidence: "HIGH", Reason: "test"},
		},
	}
	cands := c.autoPinCandidates("aa:bb:cc:dd:ee:ff")
	if len(cands) == 0 {
		t.Fatal("expected non-empty candidates")
	}
	// Wordlist PINs must come before algorithmic ones.
	if cands[0].Pin != "11111111" {
		t.Fatalf("expected wordlist PIN first, got %q", cands[0].Pin)
	}
	if cands[1].Pin != "22222222" {
		t.Fatalf("expected second wordlist PIN, got %q", cands[1].Pin)
	}
}

func TestAutoPinCandidates_Dedup(t *testing.T) {
	c := &Companion{
		gen:   wps.New(),
		essid: "TestNet",
		pinList: []wps.SuggestedPin{
			{ID: "pinlist", Name: "Wordlist", Pin: "12345670", Confidence: "HIGH", Reason: "test"},
		},
	}
	// Use a MAC that might generate 12345670 via an algorithm (unlikely but
	// the dedup logic should handle it). More importantly, duplicate the
	// same PIN in the wordlist to verify dedup.
	c.pinList = append(c.pinList, wps.SuggestedPin{
		ID: "pinlist", Name: "Wordlist", Pin: "12345670", Confidence: "HIGH", Reason: "dup",
	})
	cands := c.autoPinCandidates("aa:bb:cc:dd:ee:ff")
	seen := make(map[string]int)
	for _, p := range cands {
		seen[p.Pin]++
	}
	for pin, count := range seen {
		if count > 1 {
			t.Fatalf("duplicate PIN %q appeared %d times", pin, count)
		}
	}
}

func TestAutoPinCandidates_EmptyPinList(t *testing.T) {
	c := &Companion{
		gen:   wps.New(),
		essid: "TestNet",
	}
	cands := c.autoPinCandidates("aa:bb:cc:dd:ee:ff")
	// Should still return algorithmic candidates.
	if len(cands) == 0 {
		t.Fatal("expected algorithmic candidates even without wordlist")
	}
}