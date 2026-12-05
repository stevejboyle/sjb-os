package lldp

import "testing"

func TestShortAge(t *testing.T) {
	for in, want := range map[string]string{
		"0 day, 00:08:10":  "8m10s",
		"0 day, 00:00:45":  "45s",
		"0 day, 03:04:05":  "3h4m",
		"2 days, 03:04:05": "2d3h",
		"1 day, 00:00:00":  "1d0h",
		"":                 "",
		"soon":             "soon",
	} {
		if got := ShortAge(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
