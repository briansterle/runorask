package runorask

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinks(t *testing.T) {
	top, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("TMPDIR", "/tmp")
	project, outside := filepath.Join(top, "me/project"), "/usr/elsewhere"
	os.MkdirAll(filepath.Join(project, "src/deep"), 0o755)
	for name, to := range map[string]string{"in": "src", "out": outside, "up": "../..", "chain": "in/deep", "far": "chain/../../out", "back": "src/../in", "a": "b", "b": "a"} {
		if err := os.Symlink(to, filepath.Join(project, name)); err != nil {
			t.Skip(err)
		}
	}
	c := newChecker(Options{Dir: project, Home: filepath.Join(top, "me")})
	for p, want := range map[string]string{
		"src/new/file": project + "/src/new/file", "in/x": project + "/src/x", "chain/x": project + "/src/deep/x", "back/x": project + "/src/x",
		"out/x": outside + "/x", "up/x": top + "/x", "far/x": outside + "/x", "missing/x": project + "/missing/x",
	} {
		if got := c.real(project + "/" + p); got != want {
			t.Errorf("%s leads to %s, want %s", p, got, want)
		}
	}
	if !Check("echo x > a/file", Options{Dir: project, Home: "/srv/me"}).Ask {
		t.Error("a loop of links runs")
	}
}
