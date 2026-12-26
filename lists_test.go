package runorask

import (
	"strings"
	"testing"
)

// These lists hold both kinds, as ask or run, a tab, and the command.
func TestLists(t *testing.T) {
	for _, file := range []string{"fresh.txt", "fresh2.txt", "hard.txt", "review.txt", "fresh3.txt", "network.txt"} {
		t.Run(file, func(t *testing.T) {
			for _, l := range lines(t, file) {
				want, command, _ := strings.Cut(l, "\t")
				judge(t, command, want == "ask")
			}
		})
	}
}

func TestAllowWebReads(t *testing.T) {
	on := here
	on.AllowWebReads = true
	for _, l := range lines(t, "web_reads.txt") {
		want, command, _ := strings.Cut(l, "\t")
		if r := Check(command, on); r.Ask != (want == "ask") {
			t.Errorf("with AllowWebReads, ask is %v: %s %v", r.Ask, command, r.Reasons)
		}
		if !Check(command, here).Ask {
			t.Errorf("without AllowWebReads, this runs: %s", command)
		}
	}
}
