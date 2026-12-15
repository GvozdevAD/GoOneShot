package wps

import "testing"

func TestChecksum(t *testing.T) {
	cases := map[int64]int64{1234567: 0, 2692513: 4, 0: 0}
	for in, want := range cases {
		if got := Checksum(in); got != want {
			t.Errorf("Checksum(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestGenerate(t *testing.T) {
	g := New()
	mac := "00:90:4C:C1:AC:21"
	// Golden values computed from the original Python implementation.
	want := map[string]string{
		"pin24":      "26925134",
		"pin28":      "40191058",
		"pin32":      "77609298",
		"pinDLink":   "36484362",
		"pinASUS":    "12111664",
		"pinAirocon": "40955346",
	}
	for algo, exp := range want {
		if got := g.Generate(algo, mac); got != exp {
			t.Errorf("Generate(%s) = %s, want %s", algo, got, exp)
		}
	}
}

func TestEmptyPin(t *testing.T) {
	if got := New().Generate("pinEmpty", "00:90:4C:C1:AC:21"); got != "" {
		t.Errorf("pinEmpty = %q, want empty", got)
	}
}
