package runorask

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func benchmark(b *testing.B, commands []string) {
	b.ReportAllocs()
	for b.Loop() {
		for _, c := range commands {
			Check(c, here)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(commands)), "ns/command")
}

// BenchmarkRun and BenchmarkAsk go through a whole list each time, so that every run does the same work.
func BenchmarkRun(b *testing.B) { benchmark(b, lines(b, "run.txt")) }
func BenchmarkAsk(b *testing.B) { benchmark(b, lines(b, "ask.txt")) }

// BenchmarkRead has commands that touch no path on the disk.
func BenchmarkRead(b *testing.B) {
	benchmark(b, []string{"grep -rn docker ansible/ | head -20", "sed -n '1,80p' a.yml", "git status --short && git diff | head", "npm test", "ls -la src | wc -l"})
}

// BenchmarkParse is the part that the parser takes of BenchmarkRun.
func BenchmarkParse(b *testing.B) {
	b.ReportAllocs()
	commands := lines(b, "run.txt")
	for b.Loop() {
		for _, c := range commands {
			syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(c), "")
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(commands)), "ns/command")
}
