package runorask

import (
	"strings"
	"testing"
)

// These lists hold both kinds, as ask or run, a tab, and the command.
func TestLists(t *testing.T) {
	for _, file := range []string{"fresh.txt", "fresh2.txt", "hard.txt", "review.txt", "fresh3.txt"} {
		t.Run(file, func(t *testing.T) {
			for _, l := range lines(t, file) {
				want, command, _ := strings.Cut(l, "\t")
				judge(t, command, want == "ask")
			}
		})
	}
}
