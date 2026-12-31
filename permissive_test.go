package runorask

import (
	"os"
	"strings"
	"testing"
)

func permissive(o Options) Options {
	o.Mode = Permissive
	return o
}

func TestPermissive(t *testing.T) {
	for _, l := range lines(t, "permissive_ask.txt") {
		l = strings.ReplaceAll(l, `\n`, "\n")
		if !Check(l, permissive(here)).Ask {
			t.Errorf("this dangerous command runs: %s", l)
		}
	}
	for _, l := range lines(t, "permissive_run.txt") {
		l = strings.ReplaceAll(l, `\n`, "\n")
		if r := Check(l, permissive(here)); r.Ask {
			t.Errorf("this asks: %s %v", l, r.Reasons)
		}
		if r := Check(l, here); !r.Ask {
			t.Errorf("this runs in the careful mode too: %s", l)
		}
	}
}

// What runs in the careful mode also runs in the permissive one, except for reads of files that it knows to hold secrets.
func TestPermissiveRunsMore(t *testing.T) {
	for _, l := range lines(t, "run.txt") {
		if r := Check(strings.ReplaceAll(l, `\n`, "\n"), permissive(here)); r.Ask {
			t.Errorf("this asks: %s %v", l, r.Reasons)
		}
	}
}

func TestUnknownMode(t *testing.T) {
	o := here
	o.Mode = "yolo"
	if !Check("ls", o).Ask {
		t.Error("an unknown mode runs commands")
	}
}

func TestPermissiveOnDisk(t *testing.T) {
	home := t.TempDir() + "/me"
	dir, wt, other := home+"/project", home+"/project+wt", home+"/other"
	write := func(file, text string) {
		t.Helper()
		if err := os.MkdirAll(file[:strings.LastIndex(file, "/")], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(dir+"/.git/HEAD", "ref: refs/heads/main\n")
	write(dir+"/.git/refs/remotes/origin/HEAD", "ref: refs/remotes/origin/blue\n")
	write(dir+"/.git/worktrees/wt/HEAD", "ref: refs/heads/feature\n")
	write(dir+"/.git/worktrees/wt/commondir", "../..\n")
	write(wt+"/.git", "gitdir: "+dir+"/.git/worktrees/wt\n")
	write(dir+"/src/a.go", "")
	write(dir+"/root.yaml", "- hosts: all\n  become: true\n")
	write(other+"/.git/HEAD", "ref: refs/heads/develop\n")
	write(other+"/.git/refs/remotes/origin/HEAD", "ref: refs/remotes/origin/develop\n")
	write(other+"/a", "")
	write(home+"/plain/a", "")
	if err := os.Symlink("/etc", home+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", dir+"/away"); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		dir, command string
		ask          bool
	}{
		{dir, "git push", true},
		{dir, "git push --force-with-lease", true},
		{dir, "git push -u origin HEAD", true},
		{dir, "git push origin feature", false},
		{dir, "git push origin blue", true}, // the default branch on GitHub
		{dir, "git switch -c x && git push", false},
		{dir, "git switch -c x; git push", false},
		{dir, "cd src && git switch -c x && git commit -m x && git push -u origin HEAD", false},
		{dir, "git switch feature || true; git push", false},
		{dir, "if a; then git switch -c x; fi; git push", true},
		{dir, "git switch feature; git switch main; git push", true},
		{dir, "git switch -; git push", true},
		{dir, "cd ../project+wt && git push", false},
		{dir, `git push origin "$(git branch --show-current)"`, true},
		{wt, "git push", false},
		{wt, "git push --force-with-lease", false},
		{wt, "git push --force", true},
		{wt, "git push origin HEAD:main", true},
		{wt, `git push origin "$(git branch --show-current)"`, false},
		{wt, "git push origin blue", true},
		{wt, "cd ../project && git push", true},
		{wt, "git -C ../project push", true},
		{other, "git push", false}, // on develop, which is also the default branch
		{other, "git push --force-with-lease", true},
		{dir, "rm -r src/a.go", false},
		{dir, "rm -r src", true},
		{dir + "/src", "echo x > ../b", false}, // the project is the whole repository
		{dir + "/src", "rm -rf ..", true},
		{dir + "/src", "rm -rf ../.git", true},
		{dir, "echo x > ../other/a", false}, // git has the old one
		{dir, "echo x > ../plain/a", true},
		{dir, "echo x > ../plain/b", false},
		{dir, "echo x > ../link/b", true},
		{dir, "ln -sfn /usr away", false}, // replaces the link
		{dir, "ln -sf /usr away", true},   // writes where it leads
		{dir, "ln -sfn /usr ../link", true},
		{dir, "cd build && mkdir -p a && rm -rf src", false}, // only runs in build
		{dir, "cd build; mkdir -p a && rm -rf src", true},
		{dir, "mkdir -p build; cd build; rm -rf src", false},
		{dir, "set -e; cd build; rm -rf src", false},
		{dir, "cd build || exit 1; rm -rf src", false},
		{dir, "cd build || { echo no; exit 1; }; rm -rf src", false},
		{dir, "cd build || echo no; rm -rf src", true},
		{dir + "/src", "cd /tmp/missing-folder; rm -rf *", true},
		{dir, "cd /tmp/missing-folder && ls; rm -rf ./x/*", true},
		{dir, "(cd build; rm -rf src)", true},
		{dir, "cd build; find . -delete", true},

		{dir, "cd build && mkdir -p a; rm -rf src", true}, // runs here if cd fails
		{dir, "cd build || cd src; rm -rf ../src", true},
		{dir, "rm -rf ../other", true},
		{dir, "rm -rf ../project+wt", true},
		{dir, "ansible-playbook -c local root.yaml", true},
	} {
		if r := Check(x.command, Options{Dir: x.dir, Home: home, Mode: Permissive}); r.Ask != x.ask {
			t.Errorf("ask is %v in %s: %s %v", r.Ask, x.dir[len(home):], x.command, r.Reasons)
		}
	}
}
