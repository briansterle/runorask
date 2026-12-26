package runorask

import (
	"fmt"
	"strings"
	"testing"
)

func TestAsked(t *testing.T) {
	const dir = "/srv/me/project"
	for command, want := range map[string]string{
		"rm a b":                               dir + " rm a b",
		"ls | head; rm a | tail -n 5; echo $?": dir + " rm a",
		"rm a; rm a; git push":                 dir + " rm a, " + dir + " git push",
		"cd ansible && timeout 600 ansible-playbook site.yaml --check 2>&1 | tail -n 40; echo \"exit: ${PIPESTATUS[0]}\"": dir + "/ansible timeout 600 ansible-playbook site.yaml --check",
		"bash -c 'rm a; rm b'":        dir + " bash -c rm a; rm b",
		"for i in 1 2; do rm a; done": "",
		"ls":                          "",

		// The same words could mean something else next time.
		"D=a; rm -rf $D":          "",
		"export A=1; rm a":        "",
		"A=1 rm a":                "",
		"rm $X":                   "",
		"rm *.log":                "",
		"rm $(cat list)":          "",
		"cat list | xargs rm":     "",
		"cat x | ssh box sh":      "",
		"ssh box sh < x":          "",
		"cd $X && rm a":           "",
		"f() { rm a; }; f":        "",
		"rm a; rm $X":             "",
		"rm a; echo x > ~/.zshrc": "",
		"rm a; if true":           "",
		"rm a 'it":                "",
	} {
		var got []string
		for _, c := range Check(command, here).Asked {
			got = append(got, fmt.Sprint(c.Dir, " ", strings.Join(c.Args, " ")))
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("%s: got %q, want %q", command, strings.Join(got, ", "), want)
		}
	}
}

func TestSkippedHooks(t *testing.T) {
	for _, command := range []string{
		"git push --no-verify", "git push --no-verify origin main 2>&1 | tail -3", "git commit --no-verify -m x", "git commit -n -m x", "git commit -nm x",
		"git commit -anm x", "git commit --no-veri", "git -c core.hooksPath=/dev/null commit -m x", "git -c core.hookspath= commit", "git merge --no-verify x", "git am -n x", "HUSKY=0 git commit -m x",
		"export HUSKY=0; git commit -m x",
	} {
		if r := Check(command, here); !strings.Contains(fmt.Sprint(r.Reasons), noHooks) {
			t.Errorf("%s: %v", command, r.Reasons)
		}
	}
	for _, command := range []string{"git push", "git push -n", "git commit -m -n", "git commit -am 'use --no-verify'", "git commit -m x -- -n", "git merge -n x", "git log -n 5", "git commit --amend --no-edit"} {
		if r := Check(command, here); strings.Contains(fmt.Sprint(r.Reasons), noHooks) {
			t.Errorf("%s: %v", command, r.Reasons)
		}
	}
}
