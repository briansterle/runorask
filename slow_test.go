package runorask

import (
	"strings"
	"testing"
	"time"
)

func TestWorstCases(t *testing.T) {
	for name, command := range map[string]string{
		"nested $()":   strings.Repeat("echo $(", 200) + "x" + strings.Repeat(")", 200),
		"nested pipes": strings.Repeat("a /x | ", 1000) + "b",
		"braces":       "echo " + strings.Repeat("{a,b}", 200),
		"range":        "echo {1..999999999}",
		"variables":    "x=a; " + strings.Repeat("x=$x$x; ", 1000) + "echo $x",
		"loops":        strings.Repeat("for i in a b c; do ", 100) + "x $i" + strings.Repeat("; done", 100),
		"long path":    "sed -i s/a/b/ " + strings.Repeat("a/", 45_000),
		"functions":    "f() { f; f; }; f; " + strings.Repeat("g() { f; }; ", 100),
		"two values":   "a=1; [ x ] && a=2; b=$a; [ x ] && b=3; c=$b; [ x ] && c=4; d=$c; [ x ] && d=5; e=$d; [ x ] && e=6; echo $a$b$c$d$e",
		"bash -c":      strings.Repeat("bash -c ", 100) + "x",
		"parentheses":  strings.Repeat("(", 5000) + "x" + strings.Repeat(")", 5000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			done := make(chan Result, 1)
			start := time.Now()
			go func() { done <- Check(command, here) }()
			select {
			case r := <-done:
				t.Logf("%v, ask is %v %.150v", time.Since(start), r.Ask, r.Reasons)
			case <-time.After(3 * time.Second):
				t.Error("took too long")
			}
		})
	}
}
