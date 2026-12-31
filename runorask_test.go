package runorask

import (
	"os"
	"strings"
	"testing"
)

var here = Options{Dir: "/srv/me/project", Home: "/srv/me"} // macOS looks up /home on the network

func lines(t testing.TB, file string) []string {
	text, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(text), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func judge(t *testing.T, line string, ask bool) {
	t.Helper()
	r := Check(strings.ReplaceAll(line, `\n`, "\n"), here)
	if r.Ask != ask {
		t.Errorf("ask is %v, want %v: %s  %v", r.Ask, ask, line, r.Reasons)
	}
}

func TestAsk(t *testing.T) {
	for _, l := range lines(t, "ask.txt") {
		judge(t, l, true)
	}
}

func TestRun(t *testing.T) {
	for _, l := range lines(t, "run.txt") {
		judge(t, l, false)
	}
}

func TestHomeIsNoProject(t *testing.T) {
	for _, dir := range []string{"", "/", "/srv", "/srv/me"} {
		if !Check("echo x > a", Options{Dir: dir, Home: "/srv/me"}).Ask {
			t.Errorf("a write in %q runs", dir)
		}
	}
}

func TestWindowsPaths(t *testing.T) {
	o := Options{Dir: `C:\Users\me\project`, Home: `C:\Users\me`}
	for command, ask := range map[string]bool{
		"echo x > a":                       false,
		`echo x > 'C:\Users\Me\Project\a'`: false,
		"echo x > /c/Users/me/project/a":   false,
		"cd app && echo x > a":             false,
		"echo x > C:/Windows/a":            true,
		`cp a 'C:\Windows\a'`:              true,
		"echo x > /c/Users/me/a":           true,
		`cat 'C:\Users\me\.ssh\id_rsa'`:    true,
	} {
		if r := Check(command, o); r.Ask != ask {
			t.Errorf("ask is %v, want %v: %s %v", r.Ask, ask, command, r.Reasons)
		}
	}
}

func TestLinksAndBranches(t *testing.T) {
	root := t.TempDir()
	dir, away := root+"/me/project", root+"/away"
	for _, d := range []string{dir + "/node_modules/.bin", away} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{dir + "/file", dir + "/node_modules/.bin/tsc"} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	for command, ask := range map[string]bool{
		"echo x > link/a":      true,
		"echo x > file":        false,
		"git checkout file":    true,
		"git checkout feature": false,
		"npx tsc --noEmit":     false,
		"cd sub && npx tsc":    false,
		"npx other":            true,
	} {
		if r := Check(command, Options{Dir: dir, Home: root + "/me"}); r.Ask != ask {
			t.Errorf("ask is %v, want %v: %s %v", r.Ask, ask, command, r.Reasons)
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, file := range []string{"ask.txt", "run.txt", "hard.txt", "fresh.txt", "fresh2.txt", "review.txt", "permissive_ask.txt", "permissive_run.txt"} {
		for _, l := range lines(f, file) {
			f.Add(strings.ReplaceAll(l, `\n`, "\n"))
		}
	}
	f.Fuzz(func(t *testing.T, command string) {
		for _, r := range append(Check(command, here).Reasons, Check(command, permissive(here)).Reasons...) {
			if strings.HasPrefix(r.Message, "the check failed") {
				t.Fatal(r)
			}
		}
	})
}

func BenchmarkCheck(b *testing.B) {
	all := lines(b, "run.txt")
	for i := 0; b.Loop(); i++ {
		Check(all[i%len(all)], here)
	}
}

func TestOptions(t *testing.T) {
	inHome := Options{Dir: "/srv/me/project", Home: "/srv/me", Writable: []string{"/srv/me/other"}}
	if r := Check("echo x > ~/other/a", inHome); r.Ask {
		t.Errorf("a Writable folder in the home folder asks: %v", r.Reasons)
	}
	if !Check("echo x > ~/another/a", inHome).Ask {
		t.Error("a folder next to it runs")
	}
	t.Chdir(t.TempDir())
	if r := Check("echo x > a", Options{Dir: ".", Home: "/srv/me"}); r.Ask {
		t.Errorf("a relative Dir asks: %v", r.Reasons)
	}
}

func TestParallel(t *testing.T) {
	commands := append(lines(t, "ask.txt"), lines(t, "run.txt")...)
	for range 8 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			for _, c := range commands {
				Check(c, here)
			}
		})
	}
}
