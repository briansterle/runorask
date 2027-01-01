package runorask

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// special holds the programs that a table cannot describe. It is filled in init, because these call each other.
var special map[string]func(*call)

func init() {
	special = map[string]func(*call){
		"cd": (*call).cd, "pushd": (*call).cd, "popd": func(p *call) { p.enter(p.st, "-") },
		"sh": (*call).sh, "eval": (*call).eval, "trap": (*call).trap, "alias": (*call).alias, ".": (*call).sourced,
		"env": (*call).env, "printenv": (*call).printenv, "export": func(*call) {}, "set": (*call).set, "read": (*call).read, "mapfile": (*call).read, "readarray": (*call).read,
		"shift": func(p *call) {
			if p.permissive && p.shifted() {
				return
			}
			p.st.vars["@"] = variable{[]string{unknown}, true}
			delete(p.st.vars, "1")
		},
		"xargs": (*call).xargs, "parallel": (*call).parallel, "dd": (*call).dd, "nc": (*call).nc, "ncat": (*call).nc, "netcat": (*call).nc, "mount": (*call).mount, "networksetup": (*call).networksetup,
		"poetry": (*call).poetry, "pipenv": (*call).poetry, "mise": (*call).poetry, "tmux": (*call).tmux, "hyperfine": (*call).hyperfine, "nix-shell": (*call).nixShell,
		"patch": (*call).patch, "zip": (*call).zip, "split": (*call).split, "yq": (*call).yq, "cargo": (*call).cargo, "bundle": (*call).bundle, "ninja": (*call).targets, "mvn": (*call).targets, "gradle": (*call).targets, "find": (*call).find, "fd": (*call).fd,
		"cp": (*call).copy, "mv": (*call).copy, "ln": (*call).copy, "install": (*call).copy, "ditto": (*call).copy, "rsync": (*call).rsync,
		"chmod": (*call).mode, "chown": (*call).mode, "chgrp": (*call).mode, "chflags": (*call).mode,
		"sed": (*call).sed, "awk": (*call).awk, "perl": (*call).perl, "uniq": (*call).uniq, "jq": (*call).jq,
		"tar": (*call).tar, "unzip": (*call).unzip, "python": (*call).python, "node": (*call).code, "ruby": (*call).code, "php": (*call).code, "deno": (*call).code, "lua": (*call).code,
		"git": (*call).git, "gh": (*call).gh, "glab": (*call).gh, "curl": (*call).fetch, "openssl": (*call).openssl, "dig": (*call).lookup, "nslookup": (*call).lookup, "host": (*call).lookup, "drill": (*call).lookup, "ping": (*call).lookup, "ping6": (*call).lookup, "traceroute": (*call).lookup, "tracepath": (*call).lookup, "mtr": (*call).lookup, "whois": (*call).lookup, "wget": (*call).fetch, "aria2c": (*call).fetch, "axel": (*call).fetch, "http": (*call).fetch, "https": (*call).fetch, "xh": (*call).fetch,
		"npm": (*call).npm, "pnpm": (*call).npm, "yarn": (*call).npm, "bun": (*call).npm, "npx": (*call).npx,
		"uv": (*call).uv, "make": (*call).targets, "just": (*call).targets, "task": (*call).targets, "rake": (*call).targets, "mage": (*call).targets,
		"psql": (*call).sql, "mysql": (*call).sql, "sqlite3": (*call).sql, "duckdb": (*call).sql, "sqlcmd": (*call).sql, "clickhouse-client": (*call).sql, "mongosh": (*call).sql, "mongo": (*call).sql, "cqlsh": (*call).sql,
		"aws": (*call).cloud, "gcloud": (*call).cloud, "az": (*call).cloud, "gsutil": (*call).cloud, "doctl": (*call).cloud, "hcloud": (*call).cloud, "oci": (*call).cloud,
		"kill": (*call).kill, "service": (*call).service, "crontab": (*call).crontab, "iptables": (*call).iptables, "ip6tables": (*call).iptables, "ip": (*call).ip,
		"ansible-playbook": (*call).playbook, "kubectl": (*call).kubectl,
	}
	for name, valued := range wrappers {
		special[name] = func(p *call) { p.wrapper(valued) }
	}
}

// wrappers run the program that follows their own options.
var wrappers = map[string]string{
	"command": "", "builtin": "", "exec": "-a", "nohup": "", "time": "-f -o", "nice": "-n", "ionice": "-c -n -p", "stdbuf": "-i -o -e",
	"timeout": "-k -s --signal --kill-after", "gtimeout": "-k -s --signal --kill-after", "caffeinate": "-t -w", "setsid": "", "watch": "-n --interval",
	"script": "", "unbuffer": "", "busybox": "", "toybox": "", "direnv": "", "arch": "", "chronic": "", "strace": "-e -o -p", "ltrace": "-e -o", "flock": "-w",
}

func (p *call) wrapper(valued string) {
	args := p.args
	for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
		if p.name == "command" && (args[0].s == "-v" || args[0].s == "-V") {
			return
		}
		if in(valued, args[0].s) && len(args) > 1 {
			if args[0].s == "-o" && (p.name == "time" || p.name == "strace" || p.name == "ltrace") {
				p.writes(args[1].s)
			}
			args = args[1:]
		}
		args = args[1:]
	}
	switch p.name {
	case "flock", "script":
		for i, a := range p.args {
			if a.s == "-c" && i+1 < len(p.args) {
				p.text(p.args[i+1].s)
				return
			}
		}
		fallthrough
	case "timeout", "gtimeout": // a duration or a file comes first
		if len(args) > 0 {
			args = args[1:]
		}
	case "direnv":
		if len(args) < 3 || args[0].s != "exec" {
			return
		}
		args = args[2:]
	case "watch":
		p.shell(strings.Join(args.texts(), " "))
		return
	}
	p.run(args)
}

func (p *call) cd() {
	for _, a := range p.args {
		if a.s == "-" || !strings.HasPrefix(a.s, "-") {
			p.enter(p.st, a.s)
			return
		}
	}
	p.enter(p.st, p.home)
}

func (p *call) sh() {
	text, input := false, false
	for i := 0; i < len(p.args); i++ {
		a := p.args[i].s
		switch {
		case a == "--rcfile" || a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			text = text || (a[0] == '-' && strings.Contains(a, "c"))
			input = input || a == "-s"
			if last := a[len(a)-1]; last == 'o' || last == 'O' {
				i++ // the name of a setting
			}
		case text:
			p.text(a)
			return
		case input || a == "-":
			p.stdin()
			return
		default:
			p.stream(a, p.stdin)
			return // a script file
		}
	}
	p.stdin()
}

// sourced judges the program source, or a dot.
func (p *call) sourced() {
	args := p.args
	if len(args) > 0 && args[0].s == "--" {
		args = args[1:]
	}
	if len(args) > 0 {
		p.stream(args[0].s, p.stdin)
	}
}

// stream judges a script whose path names an open stream and not a file, such as /dev/stdin or <(...).
func (p *call) stream(script string, input func()) {
	switch file := path.Clean(script); {
	case file == "/dev/stdin" || file == "/dev/fd/0" || file == "/proc/self/fd/0":
		input()
	case strings.HasPrefix(file, "/dev/fd/") || strings.HasPrefix(file, "/proc/"):
		p.why("runs text that another program prints")
	}
}

func (p *call) stdin() {
	switch {
	case p.in.known:
		p.text(p.in.text)
	case p.in.piped:
		p.why("runs text that another program prints")
	}
}

// text judges a script that is given as text.
func (p *call) text(script string) {
	if !p.certainText(script) {
		p.why("runs text that is only known when it runs")
	}
	p.shellIn(strings.NewReplacer(unknown, "x", listed, "x", dull, "", mine, "").Replace(script))
}

// certainText reports whether a script can be judged. In the permissive mode, text from the user's files counts as a script file.
func (p *call) certainText(script string) bool {
	return isKnown(script) || (p.permissive && p.st.limit == free && isMine(script))
}

func (p *call) shellIn(script string) { p.script(p.st.copy(), script) }

func (p *call) eval() {
	script := strings.Join(p.args.texts(), " ")
	if !p.certainText(script) {
		p.why("runs text that is only known when it runs")
		return
	}
	p.shell(dropMine.Replace(script))
}

func (p *call) trap() {
	if len(p.args) > 1 && !strings.HasPrefix(p.args[0].s, "-") {
		p.text(p.args[0].s)
	}
}

func (p *call) alias() {
	for _, a := range p.args {
		if _, script, ok := strings.Cut(a.s, "="); ok {
			p.text(script)
		}
	}
}

func (p *call) env() {
	args := p.args
	st := p.st.copy()
	for len(args) > 0 {
		a := args[0].s
		name, value, assigns := strings.Cut(a, "=")
		switch {
		case a == "-u" || a == "-P":
			args = args[min(2, len(args)):]
			continue
		case (a == "-C" || a == "--chdir") && len(args) > 1:
			p.enter(st, args[1].s)
			args = args[2:]
			continue
		case name == "--chdir":
			p.enter(st, value)
		case strings.HasPrefix(a, "-C"):
			p.enter(st, a[2:])
		case strings.HasPrefix(a, "-S"), name == "--split-string":
			words := args[1:].texts()
			if assigns && name == "--split-string" {
				words = append([]string{value}, words...)
			} else if a != "-S" && name != "--split-string" {
				words = append([]string{a[2:]}, words...)
			}
			p.text(strings.Join(words, " "))
			return
		case strings.HasPrefix(a, "-"):
		case assigns:
			if loads(name, value) {
				p.ask(name, "makes other programs run code")
			}
		default:
			p.program(st, args, p.in)
			return
		}
		args = args[1:]
	}
	p.why("prints the environment, which can hold secrets")
}

var secretVariable = regexp.MustCompile(`(?i)(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)`)

func (p *call) printenv() {
	for _, a := range p.args {
		if !secretVariable.MatchString(a.s) {
			return
		}
	}
	p.why("prints the environment, which can hold secrets")
}

func (p *call) set() {
	if len(p.args) > 0 && setsExit.MatchString(p.args[0].s) {
		p.st.strict = true
	}
	if len(p.args) == 0 {
		p.why("prints the environment, which can hold secrets")
	}
}

func (p *call) read() {
	value := listed
	if p.in.far || !p.in.piped {
		value = unknown
	}
	o := parse(p.args.texts(), "-p -d -n -N -t -u -a -i")
	for _, name := range append(o.rest, o.values("-a")...) {
		p.st.vars[name] = variable{[]string{value}, p.name != "read"}
	}
}

// listedPath is what a program receives for a name from a list.
func listedPath(far bool) string {
	if far {
		return unknown
	}
	return listed
}

func (p *call) xargs() {
	const letters = "nPLsEIJRSda" // these take a value
	args := p.args
	replace, far := "", p.in.far
	for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
		a := args[0].s
		args = args[1:]
		if strings.HasPrefix(a, "--") {
			name, value, has := strings.Cut(a, "=")
			if !has && in("--max-args --max-procs --delimiter --arg-file --max-chars --max-lines", name) && len(args) > 0 {
				value, args = args[0].s, args[1:]
			}
			if name == "--replace" {
				if replace = value; value == "" {
					replace = "{}"
				}
			}
			far = far || (name == "--arg-file" && p.outside(p.st, value))
			continue
		}
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(letters, a[j]) < 0 {
				continue
			}
			value := a[j+1:]
			if value == "" && len(args) > 0 {
				value, args = args[0].s, args[1:]
			}
			if a[j] == 'I' || a[j] == 'J' {
				replace = value
			}
			far = far || (a[j] == 'a' && p.outside(p.st, value))
			break
		}
	}
	p.each(args, replace, listedPath(far))
}

// each judges a program that receives names from a list, in place of a mark or at its end.
func (p *call) each(args arglist, mark, value string) {
	if len(args) == 0 {
		return
	}
	inner := slices.Clone(args)
	if mark == "" {
		inner = append(inner, arg{s: value})
	}
	for i := range inner {
		if mark != "" {
			inner[i].s = strings.ReplaceAll(inner[i].s, mark, value)
		}
	}
	p.program(p.st, inner, input{})
}

func (p *call) parallel() {
	args := p.args
	for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
		if in("-j -a -n -N --jobs --colsep --delay --timeout --joblog", args[0].s) && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a.s, ":::") {
			break
		}
		words = append(words, a.s)
	}
	if text := strings.Join(words, " "); text != "" {
		p.shellIn(strings.NewReplacer(unknown, "$unknown", listed, "x", "{}", "$unknown", "{.}", "$unknown", "{/}", "x").Replace(text))
	} else {
		p.why("runs text that another program prints")
	}
}

func (p *call) find() {
	far, roots := false, true
	for i := 0; i < len(p.args); i++ {
		switch a := p.args[i].s; a {
		case "-H", "-L", "-P", "-E", "-X", "-x", "-s", "-d":
		case "-f":
			roots = true
		case "-delete":
			if !p.permissive || !p.clears() {
				p.why(deletes)
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if i+1 < len(p.args) {
				p.writes(p.args[i+1].s)
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			var inner arglist
			for i++; i < len(p.args) && p.args[i].s != ";" && p.args[i].s != "+"; i++ {
				inner = append(inner, p.args[i])
			}
			if len(inner) > 0 && !namesOnly[programName(inner[0].s)] {
				for _, root := range p.args {
					if strings.HasPrefix(root.s, "-") && len(root.s) > 2 {
						break
					}
					p.secret(p.name, root)
				}
			}
			p.each(inner, "{}", listedPath(far))
		default:
			if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
				roots = false
			}
			far = far || (roots && p.outside(p.st, a))
		}
	}
}

func (p *call) fd() {
	far := false
	for i, a := range p.args {
		if a.s == "-x" || a.s == "-X" || a.s == "--exec" || a.s == "--exec-batch" {
			mark := ""
			for _, b := range p.args[i+1:] {
				if strings.Contains(b.s, "{}") {
					mark = "{}"
				}
			}
			p.each(p.args[i+1:], mark, listedPath(far))
			return
		}
		far = far || (i > 0 && !strings.HasPrefix(a.s, "-") && p.outside(p.st, a.s))
	}
}

func (p *call) dd() {
	for _, a := range p.args {
		if file, ok := strings.CutPrefix(a.s, "of="); ok {
			p.writes(file)
		}
	}
}

func (p *call) nc() {
	o := p.parse("-w -p -s -i -x -X")
	if o.has("-z") && len(o.rest) > 0 && localURL.MatchString(o.rest[0]) {
		return
	}
	p.why(remote)
}

func (p *call) mount() {
	if o := p.parse("-t"); len(o.rest) > 0 || o.has("-a --all") {
		p.why(disks)
	}
}

func (p *call) networksetup() {
	if len(p.args) > 0 && !strings.HasPrefix(p.args[0].s, "-get") && !strings.HasPrefix(p.args[0].s, "-list") {
		p.why(services)
	}
}

// poetry, pipenv and mise run programs, or change what is installed.
func (p *call) poetry() {
	o := p.parse("-C --directory -P --project")
	for i, a := range p.args {
		if a.s == "run" || (a.s == "exec" && p.name == "mise") {
			args := p.args[i+1:]
			for j, b := range args {
				if b.s == "--" {
					args = args[j+1:]
					break
				}
			}
			if p.name != "mise" || a.s == "exec" {
				p.run(args)
			}
			return
		}
	}
	if len(o.rest) == 0 {
		return
	}
	switch o.rest[0] {
	case "publish":
		p.why(shares)
	case "install", "add", "remove", "uninstall", "update", "upgrade", "sync", "use", "i", "u", "self", "clean", "prune":
		p.why(installs)
	}
}

func (p *call) tmux() {
	o := p.parse("-L -S -f -s -t -n -c -x -y -F -e")
	if len(o.rest) == 0 {
		return
	}
	switch sub := o.rest[0]; {
	case p.permissive && (sub == "kill-session" || sub == "kill-window" || sub == "kill-pane") && len(o.values("-t")) > 0 && !o.has("-a"):
	case strings.HasPrefix(sub, "kill"):
		p.why(stops)
	case strings.HasPrefix(sub, "new"), strings.HasPrefix(sub, "split"), strings.HasPrefix(sub, "respawn"):
		p.text(strings.Join(o.rest[1:], " "))
	case sub == "send-keys" || sub == "send" || sub == "run-shell" || sub == "run":
		for _, text := range o.rest[1:] {
			p.text(text)
		}
	}
}

func (p *call) hyperfine() {
	o := p.parse("-w -m -M -r -p -c -s -S -n -L -P --warmup --min-runs --max-runs --runs --prepare --cleanup --setup --shell --export-json --export-markdown --export-csv")
	for _, text := range append(o.rest, o.values("-p -c -s --prepare --cleanup --setup")...) {
		p.text(text)
	}
	for _, f := range o.values("--export-json --export-markdown --export-csv") {
		p.writes(f)
	}
}

func (p *call) nixShell() {
	for _, text := range p.parse("--run --command -p -A -I").values("--run --command") {
		p.text(text)
	}
}

func (p *call) patch() {
	o := p.parse("-d -i -p -o -r -B -D -F --directory --input --strip --output")
	if o.has("--dry-run -C --check") {
		return
	}
	into := o.values("-d --directory")
	if len(into) == 0 {
		into = []string{"."}
	}
	for _, f := range append(into, o.rest...) {
		p.writes(f)
	}
}

func (p *call) zip() {
	o := p.parse("-x -i -n -P -b -t -tt")
	if o.has("-m --move") {
		p.why(deletes)
	}
	if len(o.rest) > 0 {
		p.writes(o.rest[0])
	}
}

func (p *call) split() {
	if o := p.parse("-l -b -a -n -C -p"); len(o.rest) > 1 {
		p.writes(o.rest[1])
	}
}

func (p *call) yq() {
	if o := p.parse("-o -p -I --output-format --input-format"); o.has("-i --inplace --in-place") && len(o.rest) > 1 {
		for _, f := range o.rest[1:] {
			p.writes(f)
		}
	}
}

func (p *call) cargo() {
	if len(p.args) > 0 && strings.HasPrefix(p.args[0].s, "+") {
		p.args = p.args[1:]
	}
	p.apply(rules["cargo"])
}

func (p *call) bundle() {
	if len(p.args) > 0 && p.args[0].s == "exec" {
		p.run(p.args[1:])
		return
	}
	if len(p.args) == 0 {
		p.why(installs)
	}
	p.apply(rules["bundle"])
}

func (p *call) copy() {
	if p.permissive {
		p.keepCopy()
	}
	o := p.parse("-t -S -m -o -g --target-directory --suffix --mode --owner --group")
	if p.name == "install" && o.has("-d --directory") {
		for _, f := range o.rest {
			p.writes(f)
		}
		return
	}
	targets, files := o.values("-t --target-directory"), o.rest
	if p.name == "ln" && len(targets) == 0 && len(files) == 1 {
		targets, files = []string{path.Base(files[0])}, nil
	}
	p.into(targets, files)
}

// into judges a copy of files. Without targets, the last file is the target.
func (p *call) into(targets, files []string) {
	if len(targets) == 0 && len(files) > 0 {
		targets, files = files[len(files)-1:], files[:len(files)-1]
	}
	for _, f := range targets {
		p.writes(f)
	}
	for _, f := range files {
		if p.name != "ln" {
			for _, a := range p.args {
				if a.s == f {
					p.secret(p.name, a)
				}
			}
		}
		if p.name == "mv" { // the file leaves its old place
			p.writes(f)
		}
	}
}

func (p *call) rsync() {
	o := p.parse("-e --rsh --exclude --include --filter -f --files-from --rsync-path --max-size --min-size --log-file --bwlimit")
	for _, f := range o.rest {
		if strings.Contains(strings.SplitN(f, "/", 2)[0], ":") {
			p.why(remote)
			return
		}
	}
	for _, x := range o.options {
		if strings.HasPrefix(x.name, "--del") || x.name == "--remove-source-files" {
			if n := len(o.rest); p.permissive && x.name != "--remove-source-files" && n > 0 && p.deletable(arg{s: o.rest[n-1] + "/x", glob: true}, true) {
				continue
			}
			p.why(deletes)
		}
	}
	p.into(nil, o.rest)
}

func (p *call) mode() {
	files := p.args
	for _, a := range files {
		if strings.HasPrefix(a.s, "--reference") {
			files = append(arglist{{s: "0"}}, files...) // it stands in for the mode
			break
		}
	}
	for i, a := range files {
		if !strings.HasPrefix(a.s, "-") || (len(a.s) > 1 && strings.IndexByte("rwxXst", a.s[1]) >= 0) {
			files = files[i+1:]
			break
		}
	}
	for _, f := range files {
		if !strings.HasPrefix(f.s, "-") {
			p.writes(f.s)
		}
	}
}

var awkRuns = regexp.MustCompile(`\bsystem\s*\(|(^|[^|])\|\s*("|&)|\|\s*getline`)
var awkText = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
var awkWrites = regexp.MustCompile(`>\s*"([^"]*)"`)

func (p *call) awk() {
	o := p.parse("-F -v -f -i --field-separator --assign --file --include")
	for _, v := range o.values("-i --include") {
		if v == "inplace" {
			for i, f := range o.rest {
				if i > 0 || o.has("-f --file") {
					p.writes(f)
				}
			}
		}
	}
	if len(o.values("-f --file")) > 0 || len(o.rest) == 0 {
		return
	}
	program := o.rest[0]
	if awkRuns.MatchString(awkText.ReplaceAllString(program, `""`)) {
		p.why("runs other programs")
	}
	for _, m := range awkWrites.FindAllStringSubmatch(program, -1) {
		p.writes(m[1])
	}
}

func (p *call) uniq() {
	if o := p.parse("-f -s -w --skip-fields --skip-chars --check-chars"); len(o.rest) > 1 {
		p.writes(o.rest[1])
	}
}

var jqEnv = regexp.MustCompile(`\$ENV\b|(^|[^.\w"$-])env\b($|[^:\w"-])`)

func (p *call) jq() {
	args := p.args.texts()
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--arg" || a == "--argjson" || a == "--slurpfile" || a == "--rawfile" || a == "--argfile":
			i += 2
		case a == "--indent" || a == "-L":
			i++
		case a == "-f" || a == "--from-file":
			return
		case !strings.HasPrefix(a, "-"):
			if jqEnv.MatchString(a) {
				p.why("prints the environment, which can hold secrets")
			}
			for _, file := range p.args[i+1:] {
				p.secret(p.name, file)
			}
			return
		}
	}
}

func (p *call) tar() {
	if len(p.args) == 0 {
		return
	}
	args := p.args.texts()
	if !strings.HasPrefix(args[0], "-") {
		args[0] = "-" + args[0]
	}
	o := parse(args, "-f -C -T -X -b -I --file --directory --exclude --files-from --exclude-from --use-compress-program --to-command")
	for _, x := range o.values("-I --use-compress-program") {
		if !in("gzip pigz bzip2 pbzip2 xz zstd lz4 lzma zstdmt", programName(strings.Fields(x + " x")[0])) {
			p.why("runs another program")
		}
	}
	if o.has("--to-command --checkpoint-action") {
		p.why("runs another program")
	}
	if o.has("--remove-files") {
		p.why(deletes)
	}
	switch {
	case o.has("-x --extract --get"):
		into := o.values("-C --directory")
		if len(into) == 0 {
			into = []string{"."}
		}
		for _, f := range into {
			p.folder(f)
		}
		if o.has("-P --absolute-names") {
			p.why("can write outside the project")
		}
	case o.has("-c -r -u --create --append --update"):
		for _, f := range o.values("-f --file") {
			if f != "-" {
				p.writes(f)
			}
		}
	}
}

// folder is for programs that write files into a folder with names that the command does not show.
func (p *call) folder(f string) {
	if p.permissive {
		p.writes(f) // a new file may be harmless, but these could replace old ones
	}
	p.writes(strings.TrimSuffix(f, "/") + "/x")
}

func (p *call) unzip() {
	o := p.parse("-d -x -P")
	if o.has("-l -t -p -v -Z") {
		return
	}
	into := o.values("-d")
	if len(into) == 0 {
		into = []string{"."}
	}
	for _, f := range into {
		p.folder(f)
	}
}

// Code in another language is only searched for the usual ways to delete files or to start programs.
var (
	codeDeletes = regexp.MustCompile(`\brmtree\b|\bos\.(remove|unlink|rmdir|removedirs)\b|\.unlink\(|\b(rm|unlink|rmdir)(Sync)?\s*\(|\bunlink\b|\bFile\.delete\b|\bFileUtils\.(rm|remove)|\bDeno\.remove\b`)
	codeRuns    = regexp.MustCompile(`\bos\.(system|popen|exec\w*|spawn\w*|kill)\b|\bsubprocess\b|\bpty\.spawn\b|\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bsystem\s*\(|\bBun\.spawn\b|\bshell_exec\b`)
	codeWrites  = regexp.MustCompile(`\bopen\(\s*(?:os\.path\.expanduser\()?\s*[rbf]*['"]([^'"]*)['"]\)?\s*,\s*(?:mode\s*=\s*)?['"][wax]|\bPath\(\s*[rbf]*['"]([^'"]*)['"]\s*\)(?:\.expanduser\(\))?\.(?:write_|touch|mkdir|rename|replace)|\b(?:writeFile|appendFile|copyFile|Bun\.write)(?:Sync)?\(\s*['"]([^'"]*)['"]`)
	codeText    = regexp.MustCompile(`['"]([^'"\s]*[./][^'"\s]*)['"]`)
	codeFills   = regexp.MustCompile(`\{[^}]*\}`)
	codeEnv     = regexp.MustCompile(`\bprint\(\s*(dict\()?os\.environ\s*\)|console\.log\(\s*process\.env\s*\)`)
)

func (p *call) source(code string) {
	if p.permissive && p.fetches > 0 && strings.Contains(code, dull) {
		p.why("runs text from the web")
	}
	p.codeNetwork(code)
	if codeDeletes.MatchString(code) {
		p.why(deletes)
	}
	if codeRuns.MatchString(code) {
		p.why("runs other programs")
	}
	if codeEnv.MatchString(code) {
		p.why("prints the environment, which can hold secrets")
	}
	for _, m := range codeWrites.FindAllStringSubmatch(code, -1) {
		file := codeFills.ReplaceAllString(m[1]+m[2]+m[3], listed)
		if strings.HasPrefix(file, "~") {
			file = p.tilde(file)
		}
		p.writes(file)
	}
	for _, m := range codeText.FindAllStringSubmatch(code, -1) {
		p.secret(p.name, arg{s: m[1]})
	}
}

func (p *call) code() {
	for i, a := range p.args {
		s := a.s
		switch {
		case s == "eval" && p.name == "deno", s == "-e", s == "-p", s == "-pe", s == "-r" && p.name == "php", s == "--eval", s == "--print":
			if i+1 < len(p.args) {
				p.source(p.args[i+1].s)
			}
			return
		case strings.HasPrefix(s, "--eval="), strings.HasPrefix(s, "--print="), strings.HasPrefix(s, "-e") && !strings.HasPrefix(s, "-env"):
			p.source(s)
			return
		case s == "-" || !strings.HasPrefix(s, "-"):
			if s != "-" {
				p.stream(s, p.input)
				return // a script file
			}
		}
	}
	p.input()
}

func (p *call) input() {
	switch {
	case p.in.known:
		p.source(p.in.text)
	case p.in.piped:
		p.why("runs text that another program prints")
	}
}

var pythonCode = regexp.MustCompile(`^-[bBdEiIOqsSuvx]*c`)

func (p *call) python() {
	for i, a := range p.args {
		switch s := a.s; {
		case s == "-W" || s == "-X":
			continue
		case s == "-m":
			if i+1 < len(p.args) && isKnown(p.args[i+1].s) {
				if in("pip pipx uv poetry twine ansible conda", p.args[i+1].s) {
					p.run(p.args[i+1:])
				}
			}
			return
		case pythonCode.MatchString(s):
			if code := pythonCode.ReplaceAllString(s, ""); code != "" {
				p.source(code)
			} else if i+1 < len(p.args) {
				p.source(p.args[i+1].s)
			}
			return
		case s != "-" && !strings.HasPrefix(s, "-"):
			if i > 0 && (p.args[i-1].s == "-W" || p.args[i-1].s == "-X") {
				continue
			}
			p.stream(s, p.input)
			return // a script file
		}
	}
	p.input()
}

var (
	perlInPlace = regexp.MustCompile(`^-[a-zA-Z0-9]*?i`)
	perlRuns    = regexp.MustCompile(`\b(system|exec|qx)\b`)
)

func (p *call) perl() {
	o := p.parse("-e -E -I -M")
	inPlace, code := false, false
	for _, a := range p.args {
		if a.s == "--" || !strings.HasPrefix(a.s, "-") {
			break
		}
		if m := perlInPlace.FindString(a.s); m != "" && !strings.ContainsAny(m, "eEMI") {
			inPlace = true
		}
	}
	for _, text := range o.values("-e -E") {
		code = true
		p.source(text)
		if strings.Contains(text, "`") || perlRuns.MatchString(text) {
			p.why("runs other programs")
		}
	}
	if inPlace {
		for _, f := range o.rest {
			p.writes(f)
		}
	}
	if !code && len(o.rest) == 0 {
		p.input()
	} else if !code {
		p.stream(o.rest[0], p.input)
	}
}

// These settings of git name programs that it runs.
var gitPrograms = regexp.MustCompile(`(?i)(pager|editor|command|alias|external|hook|fsmonitor|helper|textconv|program|proxy|driver|filter|askpass|include|\.cmd|\.path|uploadpack|receivepack)`)

const noHooks = "skips the checks that git hooks run"

// noVerify are the options of git's commands that skip hooks. For push and merge, -n means something else.
var noVerify = map[string]string{"commit": "-n --no-verify", "am": "-n --no-verify", "push": "--no-verify", "merge": "--no-verify", "rebase": "--no-verify"}

func (p *call) git() {
	args := p.args
	st := p.st.copy()
	for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
		a := args[0].s
		if len(a) > 2 && (a[:2] == "-C" || a[:2] == "-c") {
			args = append(arglist{{s: a[:2]}, {s: a[2:]}}, args[1:]...)
			a = a[:2]
		}
		switch a {
		case "--version", "--help", "--exec-path":
			return
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace":
			if len(args) < 2 {
				return
			}
			if a == "-C" {
				p.enter(st, args[1].s)
			}
			if name, _, _ := strings.Cut(args[1].s, "="); a == "-c" && strings.EqualFold(name, "core.hooksPath") {
				p.why(noHooks)
			} else if a == "-c" && (gitPrograms.MatchString(args[1].s) || !isKnown(args[1].s)) {
				if _, value, _ := strings.Cut(args[1].s, "="); !quietPrograms[value] {
					p.why("sets a program that git runs")
				}
			}
			args = args[1:]
		}
		if strings.HasPrefix(a, "--config-env") || strings.HasPrefix(a, "--exec-path=") {
			p.why("sets a program that git runs")
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return
	}
	o := parse(args.texts(), "-m -F -n -S -G -L -C --message --file --grep --author --since --until --format --pretty --max-count --source")
	switch args[0].s { // the same letters mean something else here
	case "branch", "switch", "checkout", "archive", "init":
		o = parse(args.texts(), "--format --sort --contains --merged --points-at -o --output --prefix")
	case "commit":
		o = parse(args.texts(), "-m -F -C -c -t --message --file --reuse-message --reedit-message --template --author --date --fixup --squash --trailer --cleanup --pathspec-from-file")
	case "restore":
		o = parse(args.texts(), "-s --source")
	case "worktree":
		o = parse(args.texts(), "-b -B --reason")
	case "grep":
		o = parse(args.texts(), "-e -f -A -B -C -m")
	case "format-patch":
		o = parse(args.texts(), "-o --output-directory")
	}
	sub := o.rest
	if len(sub) == 0 || o.has("--help") {
		return
	}
	if hooked := noVerify[sub[0]]; hooked != "" && o.has(hooked) {
		p.why(noHooks)
	}
	set := slices.ContainsFunc(p.args[:len(p.args)-len(args)], func(a arg) bool { return strings.HasPrefix(a.s, "-c") })
	if p.permissive && !(set && args[0].s == "push") && p.gitRelaxed(st, args, o) { // a setting can change what a push does
		return
	}
	for _, d := range gitRules {
		if o.starts(d.words) && (d.options == "" || o.has(d.options)) {
			if (sub[0] == "rm" && o.has("--cached")) || (sub[0] == "symbolic-ref" && len(sub) < 3 && !o.has("-d --delete")) {
				continue
			}
			p.why(d.words + " " + d.why)
			return
		}
	}
	switch sub[0] {
	case "clean":
		if !o.has("-n --dry-run") {
			p.why(deletes)
		}
	case "restore":
		if !o.has("-S --staged") || o.has("-W --worktree") {
			p.why("restore " + loses)
		}
	case "checkout":
		p.checkout(st, args[1:], o)
	case "config":
		p.config(o)
	case "worktree":
		if len(sub) > 2 && sub[1] == "add" {
			p.write(st, p.name, sub[2])
		}
	case "bisect":
		if len(sub) > 2 && sub[1] == "run" {
			if args = args[2:]; args[0].s == "--" {
				args = args[1:]
			}
			p.run(args)
		}
	case "init":
		for _, f := range sub[1:] {
			p.write(st, p.name, f)
		}
	case "bundle":
		if len(sub) > 2 && sub[1] == "create" {
			p.write(st, p.name, sub[2])
		}
	case "submodule":
		if len(sub) > 2 && sub[1] == "foreach" {
			for i, a := range args {
				if a.s == "foreach" {
					p.text(strings.TrimPrefix(strings.Join(args[i+1:].texts(), " "), "--recursive "))
				}
			}
		}
	case "grep":
		if o.has("-O --open-files-in-pager") {
			p.why("runs another program")
		}
	case "fetch", "pull", "ls-remote", "archive":
		for _, a := range args[1:] {
			word := strings.TrimPrefix(a.s, "--remote=")
			p.address(word)
		}
	case "difftool", "mergetool":
		if o.has("-x --extcmd") {
			p.why("runs another program")
		}
	}
	for _, a := range args[1:] {
		if name, file, ok := strings.Cut(a.s, "="); ok && len(name) > 4 && strings.HasPrefix("--output", name) {
			p.write(st, p.name, file)
		}
	}
	for i, a := range args[1:] {
		if a.s == "--output" && i+2 < len(args) {
			p.write(st, p.name, args[i+2].s)
		}
	}
	if sub[0] == "archive" || sub[0] == "format-patch" {
		for _, f := range o.values("-o --output-directory") {
			p.write(st, p.name, f)
		}
	}
}

// checkout switches branches safely, but it overwrites files that it is given.
func (p *call) checkout(st *state, args arglist, o parsed) {
	if o.has("-b --orphan --track -t") {
		return
	}
	for _, a := range args {
		if a.s == "--" || a.glob || (!isKnown(a.s) && !strings.HasPrefix(a.s, "-")) {
			p.why("checkout " + loses)
			return
		}
	}
	names := o.rest[1:]
	if len(names) > 1 {
		p.why("checkout " + loses)
		return
	}
	for _, n := range names {
		if n == "." || strings.HasPrefix(n, "./") || strings.HasPrefix(n, "../") || strings.HasPrefix(n, ":") {
			p.why("checkout " + loses)
		} else if p.exists(st, n) {
			p.why("checkout " + loses)
		}
	}
}

func (p *call) config(o parsed) {
	if o.has("--get --get-all --get-regexp --list -l --get-urlmatch") || o.starts("config get") || o.starts("config list") {
		return
	}
	if len(o.rest) == 2 && !o.has("--unset --unset-all --add --edit -e --remove-section --replace-all") {
		return // prints one setting
	}
	p.why(setup)
}

func (p *call) gh() {
	o := p.parse("-R --repo -X --method -f -F --field --raw-field --input -H --header -q --jq -t --template -L --limit -l --label -s --state --json")
	if len(o.rest) == 0 || o.has("--help") {
		return
	}
	switch o.rest[0] {
	case "api":
		for _, m := range o.values("-X --method") {
			if !strings.EqualFold(m, "GET") {
				p.why(shares)
				return
			}
		}
		if len(o.rest) > 1 && o.rest[1] == "graphql" {
			for _, f := range o.values("-f -F --field --raw-field") {
				if strings.Contains(f, "mutation") {
					p.why(shares)
				}
			}
			return
		}
		if len(o.values("-X --method")) == 0 && o.has("-f -F --field --raw-field --input") {
			p.why(shares)
		}
		return
	case "search", "status", "browse", "completion", "help", "version":
		return
	case "auth":
		if o.starts("auth status") && !o.has("-t --show-token") {
			return
		}
		p.why(reveals)
		return
	}
	if len(o.rest) == 1 {
		return
	}
	switch o.rest[1] {
	case "list", "view", "status", "diff", "checks", "watch", "ls", "verify", "get":
		return
	case "checkout", "clone", "download":
		p.why("downloads files")
		return
	}
	p.why(shares)
}

var localURL = regexp.MustCompile(`(?i)^(https?://)?(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|[\w-]+\.localhost)(:[\d\x00\x01]+)?([/?#]|$)|^https?://?$`)

func (p *call) fetch() {
	o := p.parse("-o -H -d -X -w -u -m -b -c -e -A -F -T -K -x -U -r -C -E -y -Y -z -Q -t -P -D -O_ --output --header --data --data-raw --data-binary --data-urlencode --json " +
		"--request --write-out --user --max-time --connect-timeout --retry --retry-delay --cookie --cookie-jar --referer --user-agent --form --upload-file --config --proxy --range --cert --key --cacert --resolve --url --url-query --dump-header --unix-socket --output-dir --limit-rate --max-redirs --output-document --directory-prefix")
	if o.has("--help --version") {
		return
	}
	if o.has("-K --config --unix-socket --proxy -x") {
		p.why("uses the network in a way that is not checked")
	}
	for _, f := range o.values("-o --output -D --dump-header -c --cookie-jar --output-dir --output-document --directory-prefix") {
		if f != "-" {
			p.writes(f)
		}
	}
	for _, url := range append(o.rest, o.values("--url")...) {
		if strings.HasPrefix(p.name, "http") || p.name == "xh" {
			if strings.HasPrefix(url, ":") || strings.Contains(url, "=") || url == strings.ToUpper(url) {
				continue
			}
		}
		if !localURL.MatchString(url) {
			if !p.reads(url) {
				p.why("uses the network")
				return
			}
		}
	}
}

var bigTarget = regexp.MustCompile(`(?i)^(deploy|release|publish|install|uninstall|destroy|nuke|wipe|teardown|rollback|db[:_.-](drop|reset|migrate))($|[:_.-])`)
var smallTarget = regexp.MustCompile(`(?i)[:_.-](notes?|docs?|check|dry[_-]?run|preview|plan|status|test)$`)

func (p *call) target(name string) {
	if bigTarget.MatchString(name) && !smallTarget.MatchString(name) {
		p.why("runs the target " + name + ", which can change more than this project")
	}
}

func (p *call) targets() {
	o := p.parse("-C -f -j -I -o -W -l --file --directory --jobs --justfile --working-directory -d -t --taskfile --dir")
	if o.has("-n --dry-run --just-print") {
		return
	}
	for _, t := range o.rest {
		p.target(t)
	}
}

func (p *call) npm() {
	o := p.parse("-C --prefix --dir --filter -F -w --workspace --cwd")
	if len(o.rest) == 0 {
		if p.name == "yarn" && !o.has("--version -v --help") {
			p.why(installs)
		}
		return
	}
	if p.name == "bun" && len(p.args) > 1 && (p.args[0].s == "-e" || p.args[0].s == "--eval" || p.args[0].s == "-p") {
		p.source(p.args[1].s)
		return
	}
	if p.name == "yarn" && o.rest[0] == "workspace" && len(o.rest) > 2 {
		o.rest = o.rest[2:]
	}
	if o.starts("audit fix") {
		p.why(installs)
		return
	}
	switch sub := o.rest[0]; sub {
	case "global", "install", "i", "ci", "add", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "link", "unlink", "dedupe", "prune", "import", "rebuild", "approve-builds", "install-test", "it", "clean-install":
		p.why(installs)
	case "publish", "unpublish", "deprecate", "dist-tag", "owner", "access", "team", "token", "login", "logout", "adduser":
		p.why(shares)
	case "exec", "dlx", "x", "create", "init":
		if sub == "init" && p.name == "npm" && len(o.rest) == 1 {
			return
		}
		if sub == "exec" || sub == "x" {
			for i, a := range p.args {
				if a.s == sub {
					p.local(p.args[i+1:])
					return
				}
			}
		}
		p.why("downloads and runs a program")
	case "run", "run-script":
		if len(o.rest) > 1 {
			p.target(o.rest[1])
		}
	case "config", "set", "cache", "store":
		if len(o.rest) > 1 && (o.rest[1] == "get" || o.rest[1] == "list" || o.rest[1] == "ls" || o.rest[1] == "path" || o.rest[1] == "verify") {
			return
		}
		p.why("changes the settings or the cache of " + p.name)
	default:
		p.target(sub)
	}
}

func (p *call) npx() { p.local(p.args) }

// local judges npx x. It only downloads x if the project does not have it.
func (p *call) local(args arglist) {
	if p.permissive && p.npxTool(args) {
		return
	}
	never := false
	for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
		if args[0].s == "--no-install" || args[0].s == "--no" {
			never = true
		}
		if (args[0].s == "-p" || args[0].s == "--package" || args[0].s == "-c" || args[0].s == "--call") && len(args) > 1 {
			p.why("downloads and runs a program")
			return
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return
	}
	if !never && !p.hasLocal(args[0].s) {
		p.why("downloads and runs a program")
		return
	}
	p.run(args)
}

func (p *call) hasLocal(name string) bool {
	if !isKnown(name) || strings.ContainsAny(name, "/@") || len(p.st.cwds) != 1 {
		return false
	}
	for at := p.st.cwds[0]; within(p.dir, at); at = path.Dir(at) {
		if _, err := os.Lstat(path.Join(at, "node_modules/.bin", name)); err == nil {
			return true
		}
		if at == "/" {
			break
		}
	}
	return false
}

func (p *call) uv() {
	const valued = "-p --python --with --directory --project --package --extra --group --env-file --with-requirements --index-url"
	o := p.parse(valued)
	if len(o.rest) == 0 {
		return
	}
	switch o.rest[0] {
	case "run":
		args := p.args
		for i := 0; i < len(args); i++ {
			if args[i].s != "run" {
				continue
			}
			for args = args[i+1:]; len(args) > 0 && strings.HasPrefix(args[0].s, "-"); args = args[1:] {
				if args[0].s == "-m" || args[0].s == "-" {
					p.run(append(arglist{{s: "python"}}, args...))
					return
				}
				if in(valued, args[0].s) && len(args) > 1 {
					args = args[1:]
				}
			}
			p.run(args)
			return
		}
	case "tree", "version", "build", "lock", "export", "venv", "format", "help", "init":
	case "pip":
		if len(o.rest) > 1 && (o.rest[1] == "list" || o.rest[1] == "show" || o.rest[1] == "freeze" || o.rest[1] == "check" || o.rest[1] == "tree" || o.rest[1] == "compile") {
			return
		}
		p.why(installs)
	case "python", "tool", "cache":
		if len(o.rest) > 1 && (o.rest[1] == "list" || o.rest[1] == "find" || o.rest[1] == "dir") {
			return
		}
		p.why(installs)
	case "publish":
		p.why(shares)
	default:
		p.why(installs)
	}
}

var changesData = regexp.MustCompile(`(?i)\bcopy\b[^;]*\b(program|to)\b|\battach\b|\b(drop|truncate|delete\s+from|alter|grant|revoke|update\s+\S+\s+set|insert\s+into|replace\s+into|create\s+(or\s+replace\s+)?(table|database|user|role|index|view|function))\b|\.(drop|dropDatabase|deleteOne|deleteMany|remove|updateOne|updateMany|insertOne|insertMany|replaceOne)\(|(^|\s)\\!|^\s*\.(shell|system|restore|import)\b`)

var sqlText = regexp.MustCompile(`'[^']*'`)

func (p *call) sql() {
	for _, text := range append(p.args.texts(), p.in.text) {
		if text = sqlText.ReplaceAllString(text, "''"); changesData.MatchString(text) {
			p.why(database)
			return
		}
	}
	if p.in.piped && !p.in.known {
		p.why("runs statements that this check cannot see")
	}
}

var cloudWrites = regexp.MustCompile(`^(delete|remove|rm|terminate|update|create|put|set|add|stop|start|deploy|apply|destroy|purge|reset|cp|mv|sync|rsync|run|modify|attach|detach|reboot|invoke|send|publish|import|enable|disable|cancel)($|-)`)
var cloudReads = regexp.MustCompile(`^(describe|list|ls|show|head|filter|lookup|tail|info|help|version|config-helper)($|-)|^get-(caller-identity|object-attributes|bucket|metric|log|cost|resources|function|policy|role|user)`)

func (p *call) cloud() {
	o := p.parse("--region --profile --output --query --project --format --filter --zone -o -g --resource-group --subscription --account --endpoint-url")
	if len(o.rest) == 0 || o.has("--help --version") {
		return
	}
	words := o.rest[1:]
	switch {
	case p.name == "gsutil":
		words = o.rest[:1]
	case p.name == "aws" && len(words) > 1: // the action always comes second
		words = words[:1]
	}
	reads := false
	for i, w := range words {
		if cloudWrites.MatchString(w) && !(w == "run" && i == 0) {
			p.why(infra)
			return
		}
		reads = reads || cloudReads.MatchString(w) || w == "get-value"
	}
	if !reads {
		p.why(infra)
	}
}

func (p *call) kill() {
	if len(p.args) > 0 && (p.args[0].s == "-0" || p.args[0].s == "-l") {
		return
	}
	for _, a := range p.args {
		if !strings.HasPrefix(a.s, "-") && !strings.HasPrefix(a.s, "%") {
			p.why(stops)
			return
		}
	}
}

func (p *call) service() {
	if len(p.args) > 0 && (p.args[len(p.args)-1].s == "status" || p.args[0].s == "--status-all") {
		return
	}
	p.why(services)
}

func (p *call) crontab() {
	if o := p.parse("-u"); !o.has("-l") {
		p.why(services)
	}
}

func (p *call) iptables() {
	if o := p.parse("-t"); !o.has("-L -S --list --list-rules") || o.has("-F -Z --flush --zero") {
		p.why(services)
	}
}

func (p *call) ip() {
	for i, a := range p.args {
		if i > 0 && in("add del delete set change replace flush append", a.s) {
			p.why(services)
			return
		}
	}
}

var kubeSecret = regexp.MustCompile(`(?i)(^|,)secrets?($|[,/.])`)

func (p *call) kubectl() {
	o := p.parse(rules["kubectl"].valued + " --raw")
	for _, path := range o.values("--raw") {
		if strings.Contains(path, "secrets") {
			p.why(reveals)
		}
	}
	if o.starts("apply") {
		for _, x := range o.options {
			if x.name == "--dry-run" && x.value != "none" {
				return
			}
		}
	}
	if o.starts("get") {
		for _, a := range o.rest[1:] {
			if kubeSecret.MatchString(a) {
				p.why(reveals)
				return
			}
		}
	}
	p.apply(rules["kubectl"])
}

func (p *call) playbook() {
	if o := p.parse("-i"); !o.has("--syntax-check --list-hosts --list-tasks --list-tags --version --help") {
		p.why(remote)
	}
}
