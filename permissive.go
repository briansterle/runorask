package runorask

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Mode says how much runs without asking.
type Mode string

const (
	Careful    Mode = ""           // asks before anything that deletes, installs, shares or leaves the project
	Permissive Mode = "permissive" // runs what is routine or can be undone
)

// limit is on programs that run as root or on another machine. Those that are not known to only read ask.
type limit int

const (
	free limit = iota
	asRoot
	elsewhere
)

func (l limit) why() string {
	if l == asRoot {
		return root
	}
	return remote
}

// A mark follows unknown or listed, and says where that text comes from. It only appears in the permissive mode.
const (
	dull = "\x02" // the web, the clock or a commit, so it holds nothing private
	mine = "\x03" // files on this machine that the command names, so running it is like running a script
)

var (
	dropDull = strings.NewReplacer(unknown+dull, "x", listed+dull, "x")
	dropMine = strings.NewReplacer(unknown+mine, "x", listed+mine, "x")
)

func isDull(s string) bool { return isKnown(s) || isKnown(dropDull.Replace(s)) }
func isMine(s string) bool { return isKnown(s) || isKnown(dropMine.Replace(s)) }

// unsure is what is left of a text after a change that cannot be followed.
func unsure(s string) string {
	if strings.Contains(s, dull) && isDull(s) {
		return unknown + dull
	}
	return unknown
}

// relaxed holds the rules of the permissive mode. Each reports whether it decided. If not, the careful rule does.
var relaxed map[string]func(*call) bool

func init() {
	relaxed = map[string]func(*call) bool{
		"sudo": (*call).asRoot, "doas": (*call).asRoot, "ssh": (*call).ssh,
		"dnf": (*call).packages, "yum": (*call).packages, "apt": (*call).packages, "apk": (*call).packages, "zypper": (*call).packages, "pacman": (*call).packages, "brew": (*call).packages,
		"rm": (*call).remove, "unlink": (*call).remove, "rmdir": (*call).remove, "trash": (*call).remove, "rimraf": (*call).remove,
		"curl": (*call).download, "wget": (*call).download, "openssl": (*call).handshake,
		"uvx": (*call).uvx, "npm": (*call).packageManager, "pnpm": (*call).packageManager, "yarn": (*call).packageManager, "bun": (*call).packageManager,
		"pip": (*call).pip, "uv": (*call).uvProject, "cargo": (*call).dependencies, "go": (*call).dependencies, "bundle": (*call).dependencies, "composer": (*call).dependencies,
		"poetry": (*call).dependencies, "pipenv": (*call).dependencies, "dotnet": (*call).dependencies, "pod": (*call).dependencies,
		"docker": (*call).containers, "compose": (*call).compose,
		"ansible-playbook": (*call).dryRun, "ansible": (*call).adHoc,
		"ln": (*call).link, "mkdir": (*call).mkdir, "env": (*call).filteredEnv, "printenv": (*call).filteredEnv, "kill": (*call).ownPrograms, "pkill": (*call).ownPrograms, "killall": (*call).ownPrograms,
		"gh": (*call).ghDownload,
	}
}

// judgesInner are programs whose arguments are judged as a command of their own, so a secret file there is found later.
var judgesInner = set("sudo doas ssh uvx npx docker compose")

// relaxedForRoot are the only rules of these that count for root. On other machines, packages refuses.
var relaxedForRoot = set("sudo doas dnf yum apt apk zypper pacman brew")

// ---- Root and other machines

// readers only show something, or run a program that is judged in turn. Their careful rules still apply.
var readers = set("cat ls stat head tail grep rg tr cut sort uniq wc find du df file readlink realpath basename dirname test [ true false : echo printf pwd cd id whoami who w last uptime uname date hostname " +
	"ps free lsblk blkid lscpu lspci lsusb lsmod dmidecode dmesg journalctl ss netstat lsof ip iptables ip6tables crontab getent md5sum sha256sum cmp diff column tac nl awk sed jq sleep which nproc findmnt getenforce sestatus " +
	"systemctl docker kubectl zfs zpool btrfs nft ufw tailscale qm pct pvesm virsh supervisorctl wg rpm dpkg " +
	"sudo doas sh read sysctl env eval xargs timeout time nice command stdbuf nohup dnf yum apt apk zypper pacman brew")

// readerWords are the only first words that these may have.
var readerWords = map[string][]string{
	"resolvectl": {"status", "query", "statistics"}, "hostnamectl": {"status"}, "timedatectl": {"status", "show", "timesync-status"}, "loginctl": {"list-sessions", "list-users"},
	"nmcli":           {"general", "con show", "connection show", "c show", "device show", "device status", "dev show", "dev status", "d show", "d status"},
	"fail2ban-client": {"status", "ping", "version", "banned"}, "openssl": {"x509", "version"}, "aa-status": nil, "testparm": nil, "capinfos": nil, "tshark": {}, "tcpdump": {}, "ethtool": {}, "mount": {},
	"smartctl": {}, "firewall-cmd": {}, "sshd": {}, "cloud-init": {"status", "query", "analyze"}, "lvs": nil, "vgs": nil, "pvs": nil,
}

var systemBin = regexp.MustCompile(`^(/usr(/local)?)?/s?bin/[\w.+-]+$`)

// withinLimit asks about a program that may change something as root or on another machine.
func (p *call) withinLimit(command string) bool {
	ok := readers[p.name]
	if words, listed := readerWords[p.name]; listed {
		o := p.parse("-f -t -g -m -i -d -n --type --fields")
		ok = words == nil || (len(o.rest) == 0 && len(words) > 0) || slices.ContainsFunc(words, o.starts)
		ok = ok && !(p.name == "nmcli" && o.has("-s --show-secrets"))
		switch p.name {
		case "openssl":
			ok = ok && !slices.ContainsFunc(p.args, func(a arg) bool { return in("-out -writerand -signkey -key -CA -CAcreateserial -CAserial", a.s) })
		case "mount":
			ok = len(o.rest) == 0 && !p.parse("-t").has("-a --all") // it lists what is mounted
		case "tshark", "tcpdump": // only for a capture that exists. A live one can hold what other people send
			valued := "-r -Y -R -T -e -E -z -c -o -d -a -b -f -i -w -s -O -J -j -K -X -W -F -G -N -t -U"
			if p.name == "tcpdump" {
				valued = "-r -c -C -E -F -G -i -M -s -T -w -W -y -z -Z -B -j"
			}
			o := p.parse(valued)
			ok = o.has("-r --read-file") && !o.has("-w -i -X -G -W -F -o -C -Z --write --interface --export-objects --export-tls-session-keys") && (p.name == "tshark" || !o.has("-z"))
		case "ethtool":
			ok = !slices.ContainsFunc(p.args, func(a arg) bool {
				return strings.HasPrefix(a.s, "-") && !in("-i -k -S -a -g -c -l -m -T -P -n -x --driver --show-features --statistics --show-pause --show-ring --show-coalesce --show-channels --module-info --show-time-stamping --show-permaddr", a.s)
			})
		case "sshd":
			ok = p.parse("-C -f -o").has("-T -t -G") // these show or check its settings, and start nothing
		case "smartctl":
			ok = !o.has("-s -t -X -o -S --set --test --abort --offlineauto --saveauto")
		case "firewall-cmd":
			ok = len(o.options) > 0 && !slices.ContainsFunc(o.options, func(x option) bool {
				return x.name != "--state" && x.name != "--zone" && !strings.HasPrefix(x.name, "--list-") && !strings.HasPrefix(x.name, "--get-") && !strings.HasPrefix(x.name, "--info-")
			})
		}
	}
	if strings.Contains(command, "/") && !systemBin.MatchString(command) {
		ok = false
	}
	first := ""
	if len(p.args) > 0 {
		first = p.args[0].s
	}
	switch p.name {
	case "sh": // a shell without a text to judge, or a script
		text := shellText.MatchString(first)
		ok = ok && (text || (p.in.known && (first == "" || first == "-s" || first == "-")))
	case "docker", "kubectl":
		o := p.parse(rules[p.name].valued)
		ok = ok && !o.starts("build") && !o.starts("buildx") && !o.starts("image build") && !o.starts("compose build")
	case "sysctl":
		ok = ok && !p.parse("").has("-w -p -f --write --load --system") && !slices.ContainsFunc(p.args, func(a arg) bool { return strings.Contains(a.s, "=") })
	case "date":
		o := p.parse("-d --date -r --reference")
		ok = ok && !o.has("-s --set") && !slices.ContainsFunc(o.rest, func(s string) bool { return s[:min(1, len(s))] != "+" })
	case "hostname":
		o := p.parse("-F --file")
		ok = ok && !o.has("-b --boot -F --file") && len(o.rest) == 0
	case "dmesg":
		ok = ok && !p.parse("-l -f").has("-c -C -D -E -n --clear --read-clear --console-off --console-on --console-level")
	case "ip":
		words := p.parse("-f -family").rest
		ok = ok && (len(words) < 2 || in("show list ls lst get", words[1]))
	case "ss":
		ok = ok && !p.parse("-f -A -F -D").has("-K --kill -D --diag")
	case "getent":
		ok = ok && first != "shadow" && first != "gshadow"
	case "dmidecode":
		ok = ok && !p.parse("-t -s").has("--dump-bin")
	case "wg":
		ok = ok && !slices.ContainsFunc(p.args, func(a arg) bool { return in("private-key dump", a.s) || strings.HasPrefix(a.s, "preshared") })
	case "rpm":
		ok = ok && p.parse("").has("-q -V --query --verify")
	case "dpkg":
		ok = ok && in("-l -L -s -S -p -c -I -V --list --listfiles --status --search --print-avail --contents --info --verify --print-architecture", first)
	case "awk":
		ok = ok && !slices.ContainsFunc(p.args, func(a arg) bool { return awkPrints.MatchString(a.s) })
	}
	return ok
}

var (
	serviceName = regexp.MustCompile(`^[\w@.:-]+$`)
	otherUnit   = regexp.MustCompile(`\.(target|mount|automount|swap|slice|scope|device)$`)

	// access are services that a person may need to get back in.
	access = regexp.MustCompile(`(?i)^(sshd?|dropbear|networkmanager|networking|network|systemd-(networkd|logind|journald|udevd)|dbus(-broker)?|tailscaled?|wg-quick@.*|wireguard.*|firewalld|nftables|iptables|ufw|dhcpcd|wpa_supplicant|iwd|polkit|getty@.*)(\.(service|socket))?$`)

	dnsSetting = regexp.MustCompile(`^[+-]?(ipv[46]\.(dns(-search|-options|-priority)?|ignore-auto-dns)|connection\.(dns-over-tls|mdns|llmnr|dnssec))$`)
)

// changesService reports whether a program changes a service or the DNS of this computer, which can be changed back.
func (p *call) changesService(command string) bool {
	if p.st.limit == elsewhere || (strings.Contains(command, "/") && !systemBin.MatchString(command)) || slices.ContainsFunc(p.args, func(a arg) bool { return !isKnown(a.s) || a.glob }) {
		return false
	}
	switch p.name {
	case "systemctl":
		o := p.parse("-t --type -p --property --state -s --signal -H --host -M --machine --root --image")
		if len(o.rest) == 0 || o.has("-H --host -M --machine --root --image -f --force") {
			return false
		}
		return p.unit(o.rest[0], o.rest[1:])
	case "service":
		return len(p.args) == 2 && p.unit(p.args[1].s, []string{p.args[0].s})
	case "resolvectl":
		o := p.parse("-i --interface")
		return len(o.rest) > 0 && in("dns domain dnsovertls dnssec default-route llmnr mdns nta revert flush-caches reset-statistics reset-server-features", o.rest[0])
	case "nmcli":
		words := p.args.texts()
		if len(words) == 3 && in("device dev d", words[0]) && words[1] == "reapply" {
			return true
		}
		if len(words) < 5 || !in("connection con c", words[0]) || !in("modify mod", words[1]) || len(words)%2 == 0 {
			return false
		}
		for i := 3; i < len(words); i += 2 {
			if !dnsSetting.MatchString(words[i]) {
				return false
			}
		}
		return true
	}
	return false
}

func (p *call) unit(action string, names []string) bool {
	if in("daemon-reload reset-failed", action) {
		return true
	}
	if !in("start stop restart try-restart reload reload-or-restart enable disable", action) || len(names) == 0 {
		return false
	}
	for _, n := range names {
		if !serviceName.MatchString(n) || otherUnit.MatchString(n) || (in("stop disable", action) && access.MatchString(n)) {
			return false
		}
	}
	return true
}

var awkPrints = regexp.MustCompile(`print[^;}\n]*>\s*[^"\s=\d]`)

var shellText = regexp.MustCompile(`^-[a-z]*c[a-z]*$`)

// leading splits the options before the first plain word from the rest.
func leading(args arglist, valued string) (parsed, arglist) {
	i := 0
	for i < len(args) && len(args[i].s) > 1 && args[i].s[0] == '-' {
		a := args[i].s
		i++
		if a == "--" {
			break
		}
		takes := in(valued, a)
		if !takes && a[1] != '-' { // such as -it, or -nu with a value
			for j := 1; j < len(a); j++ {
				if in(valued, "-"+a[j:j+1]) {
					takes = j == len(a)-1
					break
				}
			}
		}
		if takes && i < len(args) {
			i++
		}
	}
	return parse(args[:i].texts(), valued), args[i:]
}

func (p *call) asRoot() bool {
	o, args := leading(p.args, "-u -g -h -p -C -r -t -T -D -R -U --user --group --host --prompt --chdir --role --type --chroot --other-user")
	for len(args) > 0 {
		name, value, ok := strings.Cut(args[0].s, "=")
		if !ok || strings.Contains(name, "/") {
			break
		}
		if loads(name, value) || !isKnown(name) {
			p.why(root)
		}
		args = args[1:]
	}
	if o.has("-e --edit -R --chroot -h --host") || (len(args) == 0 && !o.has("-v -k -K -l --validate --reset-timestamp --remove-timestamp --list --version")) {
		p.why(root)
		return true
	}
	st := p.st.copy()
	st.limit = max(st.limit, asRoot)
	p.program(st, args, p.in)
	return true
}

var sshSafe = regexp.MustCompile(`(?i)^(ConnectTimeout|ConnectionAttempts|BatchMode|StrictHostKeyChecking|ServerAlive\w+|IdentitiesOnly|IdentityFile|LogLevel|User|Port|HostName|Control(Master|Persist)|PreferredAuthentications|PasswordAuthentication|RequestTTY|AddressFamily|ForwardAgent=no|ForwardX11=no|ClearAllForwardings)[= ]`)

func (p *call) ssh() bool {
	const valued = "-b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -P -Q -R -S -W -w -B"
	o, args := leading(p.args, valued)
	if o.has("-V -Q -G") {
		return true
	}
	if len(args) == 0 || o.has("-D -E -F -I -L -O -R -S -W -w -A -X -Y -M") || slices.ContainsFunc(o.values("-o"), func(s string) bool { return !sshSafe.MatchString(s + " ") }) || !isKnown(args[0].s) || p.st.limit != free {
		p.why(remote)
		return true
	}
	host := args[0].s
	after, rest := leading(args[1:], valued) // options may also follow the machine
	if len(after.options) > 0 {
		p.why(remote)
		return true
	}
	st := &state{cwds: []string{""}, vars: map[string]variable{}, funcs: map[string]*function{}, limit: elsewhere}
	inner := &call{p.checker, st, p.name, nil, p.in}
	switch {
	case len(rest) > 0:
		st.piped, st.farInput, st.text, st.textKnown = p.in.piped, true, p.in.text, p.in.known
		inner.text(strings.Join(rest.texts(), " "))
	case p.in.known:
		inner.text(p.in.text)
	case strings.HasPrefix(host, "git@") && o.has("-T"): // it only greets
	default:
		p.why(remote)
	}
	return true
}

var (
	packageName  = regexp.MustCompile(`^[\w][\w.+:@=~*-]*$`)
	packageFile  = regexp.MustCompile(`\.(rpm|deb|apk|zst|xz|gz|rb)$`)
	packageReads = map[string]string{"dnf": "history repoquery check-update provides makecache group", "yum": "history provides makecache", "apt": "update", "apk": "update", "zypper": "search se info refresh ref lr", "brew": "update"}
)

// countsOnly reports whether grep shows no line of the files that it reads.
func (p *call) countsOnly() bool {
	return (p.name == "grep" || p.name == "rg") && p.parse(patternOptions[p.name]).has("-c -l -q --count --files-with-matches --quiet")
}

// packages lets a named package be installed from the repositories that this computer already uses.
func (p *call) packages() bool {
	o := p.parse("-c --config --repo --enablerepo --releasever -t --target-release")
	if o.has("-c --config --repo --repofrompath --repository -X --nogpgcheck --no-gpg-checks --allow-untrusted --allow-unauthenticated --force-yes --allowerasing --installroot --root --allow-downgrades --allow-remove-essential --purge -o --overwrite --HEAD") {
		return false
	}
	names := o.rest
	if p.name == "pacman" {
		if p.st.limit == elsewhere || !o.has("-S --sync") || o.has("-R -U -u -c -d --sysupgrade --clean --nodeps") {
			return false
		}
	} else {
		if len(names) == 0 {
			return false
		}
		if in(packageReads[p.name], names[0]) {
			if p.st.limit == elsewhere && !in("history repoquery check-update provides search", names[0]) {
				return false
			}
			if names[0] == "history" {
				return len(names) == 1 || in("list info", names[1])
			}
			return names[0] != "group" || (len(names) > 1 && in("list info", names[1]))
		}
		if p.st.limit == elsewhere || !in("install add in", names[0]) || (names[0] == "add" && p.name != "apk") {
			return false
		}
		names = names[1:]
	}
	for _, n := range names {
		if !packageName.MatchString(n) || packageFile.MatchString(n) || strings.HasSuffix(n, "-") {
			return false
		}
	}
	return len(names) > 0
}

// ---- Deleting

var (
	built = regexp.MustCompile(`(?i)^(dist|build|out|target|node_modules|coverage|htmlcov|tmp|temp|__pycache__|\.venv|venv|\.next|\.nuxt|\.svelte-kit|\.turbo|\.parcel-cache|\.vite|\.cache|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.gradle|\.nyc_output|cmake-build-[\w-]+|[\w.-]+\.egg-info|[\w*-]*\.(log|tmp|bak|orig|rej|swp|pyc|pyo|o|obj|out|tsbuildinfo))$`)
	stars = regexp.MustCompile(`^[*?.]*$`)
)

func (p *call) remove() bool {
	o := p.parse("")
	if o.has("--no-preserve-root") {
		return false
	}
	recursive := o.has("-r -R --recursive") || p.name == "rimraf" || p.name == "trash"
	for _, a := range p.args {
		if (len(a.s) < 2 || a.s[0] != '-' || slices.Contains(o.rest, a.s)) && !p.deletable(a, recursive) {
			return false
		}
	}
	return true
}

// deletable reports whether losing this path is harmless: scratch files, build output, or one named file of the project.
func (p *call) deletable(a arg, recursive bool) bool {
	target := a.s
	if target == "" || strings.Contains(target, unknown) || len(p.st.cwds) == 0 || p.judge(p.st, target) != "" {
		return false
	}
	target, _, cut := strings.Cut(target, listed)
	for _, at := range append(slices.Clone(p.st.cwds), p.st.stayed...) {
		if at == "" && !path.IsAbs(target) {
			return false
		}
		full := target
		if !path.IsAbs(full) {
			full = at + "/" + full
		}
		if full = p.clean(full); (cut && !strings.HasSuffix(target, "/")) || stars.MatchString(path.Base(full)) {
			full = path.Dir(full) // a pattern that may match all of the folder
			recursive = true
		}
		if within(full, p.dir) || within(full, p.home) {
			return false
		}
		if slices.ContainsFunc(p.scratch, func(w string) bool { return within(w, full) && w != full }) && !within(p.dir, full) {
			continue
		}
		inside, ok := strings.CutPrefix(full, p.dir+"/")
		if !ok {
			return false
		}
		if slices.ContainsFunc(strings.Split(inside, "/"), built.MatchString) {
			continue
		}
		if a.glob || cut || (recursive && !p.plainFile(full)) {
			return false
		}
	}
	return true
}

var setsExit = regexp.MustCompile(`^-[a-z]*e[a-z]*$`)

// arrives reports whether a cd to these folders works: they exist, or this command makes them.
func (c *checker) arrives(folders []string) bool {
	return !slices.ContainsFunc(folders, func(f string) bool {
		f, _, partly := strings.Cut(f, listed)
		info, err := os.Stat(f)
		made := slices.ContainsFunc(c.made, func(m string) bool { return within(f, m) })
		return f == "" || partly || !(made || strings.Contains(f, "/mktemp") || (err == nil && info.IsDir()))
	})
}

// mkdir remembers the folders that the command makes, and leaves the rest to the careful rule.
func (p *call) mkdir() bool {
	for _, f := range p.parse("-m --mode").rest {
		for _, at := range p.st.cwds {
			full := f
			if !path.IsAbs(full) {
				full = at + "/" + full
			}
			if isKnown(full) && path.IsAbs(full) {
				p.made = append(p.made, p.clean(full))
			}
		}
	}
	return false
}

// leaves reports whether a statement ends the script, as in "cd x || exit 1".
func leaves(s *syntax.Stmt) bool {
	switch cmd := s.Cmd.(type) {
	case *syntax.CallExpr:
		return len(cmd.Args) > 0 && in("exit return", cmd.Args[0].Lit())
	case *syntax.Block:
		return len(cmd.Stmts) > 0 && leaves(cmd.Stmts[len(cmd.Stmts)-1])
	}
	return false
}

func (c *checker) plainFile(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode().IsRegular()
}

// clears reports whether find -delete only reaches such files.
func (p *call) clears() bool {
	roots, junk := 0, false
	for i, a := range p.args {
		if a.s == "-name" && i+1 < len(p.args) && built.MatchString(p.args[i+1].s) {
			junk = true
		}
		if in("-o -or ! -not , (", a.s) {
			return false
		}
	}
	for _, a := range p.args {
		if strings.HasPrefix(a.s, "-") {
			break
		}
		roots++
		if !p.deletable(arg{s: a.s + "/x", glob: true}, true) && !(junk && p.judge(p.st, a.s) == "" && a.s != "" && !strings.Contains(a.s, listed)) {
			return false
		}
	}
	return roots > 0
}

// ---- The web

const (
	curlLoose = curlReads + " -A -e -o -O -J -R -Z -D -z -r -# -G -H -X -d --user-agent --referer --output --remote-name --remote-name-all --remote-header-name --remote-time --output-dir --create-dirs --dump-header --range --continue-at -C --parallel " +
		"--progress-bar --get --header --request --data --data-raw --data-binary --data-urlencode --http1.0 --http3 --tlsv1.2 --tlsv1.3 --proto --proto-redir --resolve --cacert --ipv4 --ipv6 --retry-connrefused --retry-max-time --speed-limit --speed-time --limit-rate --fail-early --no-buffer --path-as-is --url-query -n_"
	curlValued = "-A -e -o -D -z -r -H -X -d -w -m -C -u -b -c -F -T -K -x -U -E -y -Y -Q -t -P --user-agent --referer --output --output-dir --dump-header --range --continue-at --header --request --data --data-raw --data-binary --data-urlencode --json --proto --proto-redir " +
		"--resolve --cacert --write-out --max-time --connect-timeout --retry --retry-delay --retry-max-time --max-redirs --speed-limit --speed-time --limit-rate --url --url-query --user --cookie --cookie-jar --form --form-string --upload-file --config --proxy --cert --key --unix-socket"
	wgetLoose  = wgetReads + " -n -v -d -O -P -U -N -c -nc -nv -np -nd -nH -r -l -k -p -E -x -H_ --output-document --directory-prefix --user-agent --header --timestamping --continue --no-clobber --no-parent --no-directories --recursive --level --show-progress --no-check-certificate --content-disposition --https-only --waitretry --wait"
	wgetValued = "-O -P -U -T -t -l -o -a -i -e -A -R -D -w --output-document --directory-prefix --user-agent --header --timeout --tries --max-redirect --level --waitretry --wait --post-data --post-file --body-data --body-file --method --input-file --user --password --execute"
)

// openHeader matches headers that hold no password.
var openHeader = regexp.MustCompile(`(?i)^(accept[\w-]*|user-agent|content-type|range|if-[\w-]+|cache-control|pragma|referer|origin|x-github-api-version|x-requested-with|connection|dnt|sec-[\w-]+|upgrade-insecure-requests):`)

func (p *call) download() bool {
	loose, valued := curlLoose, curlValued
	if p.name == "wget" {
		loose, valued = wgetLoose, wgetValued
	}
	o := p.parse(valued)
	urls := append(slices.Clone(o.rest), o.values("--url")...)
	if len(urls) == 0 || !slices.ContainsFunc(urls, func(u string) bool { return !localURL.MatchString(u) }) {
		return false // the careful rule lets a local server receive anything
	}
	for _, u := range urls {
		if u = dropDull.Replace(u); !localURL.MatchString(u) && !p.fixed(u) {
			return false
		}
	}
	saved := len(urls) == 0
	query := o.has("-G --get")
	for _, x := range o.options {
		if !strings.HasPrefix(x.name, "--") && len(x.name) > 2 && !in(loose, x.name) {
			continue // its letters follow
		}
		if !in(loose, x.name) || !isDull(x.value) {
			if !(in("-o --output -O -P --output-dir --output-document --directory-prefix -D --dump-header", x.name) && in(loose, x.name)) { // the path is judged below
				return false
			}
		}
		switch x.name {
		case "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--url-query":
			if (!query && x.name != "--url-query") || strings.HasPrefix(x.value, "@") || (x.name == "--data-urlencode" || x.name == "--url-query") && urlencodesFile.MatchString(x.value) {
				return false
			}
		case "-X", "--request":
			if x.value != "GET" && x.value != "HEAD" {
				return false
			}
		case "-H", "--header":
			if p.name == "curl" || x.name == "--header" {
				if !openHeader.MatchString(x.value) {
					return false
				}
			}
		case "-w", "--write-out":
			if p.name == "curl" && (strings.Contains(x.value, "%output") || strings.HasPrefix(x.value, "@")) {
				return false
			}
		}
	}
	folder := "."
	for _, d := range o.values("--output-dir -P --directory-prefix") {
		folder = d
	}
	files := o.values("-D --dump-header -o --output")
	if p.name == "wget" {
		files = o.values("-O --output-document")
		saved = len(files) == 0 && !o.has("--spider")
	}
	saved = saved || (p.name == "curl" && o.has("-O --remote-name --remote-name-all"))
	for _, f := range files {
		if f == "-" {
			continue
		}
		if !path.IsAbs(f) && p.name == "curl" && folder != "." {
			f = folder + "/" + f
		}
		p.writes(f)
		p.keep(p.st, f)
	}
	if saved {
		p.folder(folder)
		for _, u := range urls {
			u, _, _ = strings.Cut(u, "?")
			p.keep(p.st, folder+"/"+path.Base(u))
		}
	}
	p.fetches++
	return true
}

var urlencodesFile = regexp.MustCompile(`^[^=]*@`)

// keep remembers a file that comes from the web, so that running it asks.
func (c *checker) keep(st *state, file string) {
	for _, at := range st.cwds {
		full := file
		if !path.IsAbs(full) {
			full = at + "/" + full
		}
		if full = c.clean(full); !device.MatchString(full) && !slices.Contains(c.downloads, full) {
			c.downloads = append(c.downloads, full)
		}
	}
}

func (c *checker) downloaded(st *state, file string) bool {
	return file != "" && slices.ContainsFunc(st.cwds, func(at string) bool {
		full := file
		if !path.IsAbs(full) {
			full = at + "/" + full
		}
		return slices.Contains(c.downloads, c.clean(full))
	})
}

// link judges ln -sfn, which replaces a link and leaves alone what it leads to.
func (p *call) link() bool {
	o := p.parse("-t -S --target-directory --suffix")
	if !o.has("-s --symbolic") || !o.has("-n -T -h --no-dereference --no-target-directory") || o.has("-t --target-directory") || len(o.rest) != 2 {
		return false
	}
	for _, at := range p.st.cwds {
		to := o.rest[1]
		if !path.IsAbs(to) {
			to = at + "/" + to
		}
		to = p.clean(to)
		if info, err := os.Lstat(to); (err == nil && info.Mode()&os.ModeSymlink == 0) || !isKnown(to) || !p.own(path.Dir(to)) || !p.own(p.real(path.Dir(to))) || protected.MatchString(to) {
			return false
		}
	}
	return len(p.st.cwds) > 0
}

// own reports whether a full path is in the project or in a temporary folder.
func (c *checker) own(full string) bool {
	return within(c.dir, full) && !within(c.dir, c.home) || slices.ContainsFunc(c.scratch, func(w string) bool { return within(w, full) || within(c.real(w), full) })
}

// keepCopy follows a file from the web to its new name.
func (p *call) keepCopy() {
	files := p.parse("-S -m -o -g --suffix --mode --owner --group").rest
	if len(files) < 2 {
		return
	}
	to := files[len(files)-1]
	for _, f := range files[:len(files)-1] {
		if p.downloaded(p.st, f) {
			p.keep(p.st, to)
			p.keep(p.st, to+"/"+path.Base(f))
		}
	}
}

// runsDownload asks about a program, or a script for one of these, that this command took from the web.
func (p *call) runsDownload(command string) {
	found := strings.Contains(command, "/") && p.downloaded(p.st, command)
	if scripted[p.name] {
		for _, a := range p.args {
			if !strings.HasPrefix(a.s, "-") {
				found = found || p.downloaded(p.st, a.s)
				break
			}
		}
	}
	if p.name == "." && len(p.args) > 0 && p.args[0].s == "/dev/fd/63" && p.fetches > 0 {
		p.why("runs text from the web")
	}
	if found {
		p.why("runs a file that it just downloaded")
	}
}

var scripted = set("sh . python node ruby perl php lua deno bun installer")

// handshake lets openssl s_client run if it has nothing to send.
func (p *call) handshake() bool {
	if len(p.args) == 0 || p.args[0].s != "s_client" || !p.in.empty {
		return false
	}
	p.args, p.in.piped = p.args[1:], false
	p.lookup()
	return true
}

var codeSends = regexp.MustCompile(`(?i)\.(post|put|patch|delete|request)\(|\bmethod['"]?\s*[:=]\s*['"]?(post|put|patch|delete)|\bbody\s*[:=]|\b(data|files|json|headers)\s*=|authorization|\b(smtplib|ftplib|telnetlib|paramiko)\b|\.send(all|to|file|message)?\(|\bsendBeacon\b|Net::HTTP::(Post|Put)|\bPOST\b|\bcurl_init\b|\bfsockopen\b|\bIO::Socket|/inet/|\bopen\([^)]*\)\.read|\bread_(text|bytes)\(|\breadFile|\bFile\.read|\bgetenv\b|\benviron\b|\bprocess\.env\b|\bnew (WebSocket|EventSource)\b`)

// ---- Projects

var (
	registryName = regexp.MustCompile(`^(@[\w.-]+/)?[\w][\w.-]*(\[[\w,.-]+\])?((@|[=<>~!]=?=?)[\w.^~*<>=!,-]*)?$`)
	installHere  = "install i ci add remove rm uninstall un update up upgrade dedupe prune rebuild install-test it clean-install"
)

// fromRegistry reports whether each word names a package or a folder of the project, not an address.
func (p *call) fromRegistry(names []string) bool {
	for _, n := range names {
		if !registryName.MatchString(n) && !(strings.HasPrefix(n, ".") && p.judge(p.st, n) == "") {
			return false
		}
	}
	return true
}

// here asks if the program would install outside the project.
func (p *call) here(folders []string) bool {
	if len(folders) == 0 {
		folders = []string{"."}
	}
	for _, f := range folders {
		p.folder(f)
	}
	return true
}

func (p *call) uvx() bool {
	const valued = "--from --with --with-requirements --with-editable -p --python --directory --env-file --index-url --index --default-index --extra-index-url -c --constraints --spec"
	o, args := leading(p.args, valued)
	if len(args) > 0 && args[0].s == "run" { // pipx
		o, args = leading(args[1:], valued)
	}
	if len(args) == 0 {
		return o.has("--version --help")
	}
	if in("install uninstall upgrade upgrade-all reinstall reinstall-all inject ensurepath", args[0].s) || o.has("--index-url --index --default-index --extra-index-url") {
		return false
	}
	return p.tool(args, o.values("--from --with --spec"))
}

// tool judges a program that is downloaded from a registry, as the program that it is.
func (p *call) tool(args arglist, sources []string) bool {
	for _, s := range sources {
		if !p.fromRegistry(strings.Split(s, ",")) {
			return false
		}
	}
	name := args[0].s
	if !registryName.MatchString(name) {
		return false
	}
	if i := strings.LastIndex(name, "@"); i > 0 {
		name = name[:i]
	}
	p.run(append(arglist{{s: path.Base(name)}}, args[1:]...))
	return true
}

func (p *call) npxTool(args arglist) bool {
	o, rest := leading(args, "-p --package -c --call")
	if !p.fromRegistry(o.values("-p --package")) || o.has("--registry") {
		return false
	}
	if scripts := o.values("-c --call"); len(scripts) > 0 {
		for _, s := range scripts {
			p.text(s)
		}
		return true
	}
	return len(rest) > 0 && p.tool(rest, nil)
}

func (p *call) packageManager() bool {
	o := p.parse("-C --prefix --dir --filter -F -w --workspace --cwd")
	if o.has("-g --global --location --registry") {
		return false
	}
	folders := o.values("-C --prefix --dir --cwd")
	switch {
	case len(o.rest) == 0:
		return p.name == "yarn" && p.here(folders)
	case in(installHere, o.rest[0]):
		return p.fromRegistry(o.rest[1:]) && p.here(folders)
	case o.starts("audit fix"):
		return p.here(folders)
	case in("dlx exec x", o.rest[0]):
		for i, a := range p.args {
			if a.s == o.rest[0] {
				return p.npxTool(p.args[i+1:])
			}
		}
	case in("create init", o.rest[0]) && len(o.rest) > 1:
		return p.fromRegistry(o.rest[1:2]) && p.here(folders)
	}
	return false
}

func (p *call) pip() bool {
	o := p.parse("-r --requirement -c --constraint -e --editable -t --target --python --prefix --root -i --index-url --extra-index-url -f --find-links")
	if !o.starts("install") || o.has("--break-system-packages --root --prefix -t --target -i --index-url --extra-index-url -f --find-links --user") || p.st.limit != free {
		return false
	}
	return p.localFiles(o.values("-r --requirement -c --constraint")) && p.fromRegistry(append(o.rest[1:], o.values("-e --editable")...)) && p.here(nil)
}

func (p *call) localFiles(files []string) bool {
	return !slices.ContainsFunc(files, func(f string) bool { return !isKnown(f) || strings.Contains(f, "://") })
}

func (p *call) uvProject() bool {
	o := p.parse("-p --python --with --directory --project --package --extra --group --env-file --with-requirements --index-url -r --requirement --index --default-index --extra-index-url")
	if len(o.rest) == 0 || o.has("--index-url --index --default-index --extra-index-url --system --break-system-packages --target --prefix") {
		return false
	}
	if !p.localFiles(o.values("-r --requirement --with-requirements")) {
		return false
	}
	switch o.rest[0] {
	case "tool":
		if o.starts("tool run") {
			for i, a := range p.args {
				if a.s == "run" {
					inner := *p
					inner.args = p.args[i+1:]
					return inner.uvx()
				}
			}
		}
		return false
	case "pip":
		if !o.starts("pip install") && !o.starts("pip uninstall") && !o.starts("pip sync") {
			return false
		}
		if o.starts("pip sync") {
			return p.here(nil)
		}
		return p.fromRegistry(o.rest[2:]) && p.here(nil)
	case "sync", "add", "remove":
		return p.fromRegistry(o.rest[1:]) && p.here(o.values("--directory --project"))
	}
	return false
}

// dependencies are the commands that change what a project uses, and nothing else.
var dependencies = map[string]string{
	"cargo": "add remove rm update fetch", "go": "get", "bundle": "install update add clean", "composer": "install update require remove",
	"poetry": "install add remove update sync lock", "pipenv": "install uninstall update sync clean", "dotnet": "add remove restore", "pod": "install update",
}

func (p *call) dependencies() bool {
	o := p.parse("-C --directory -P --project --git --path --registry -r --requirements --source")
	if o.has("-g --global --git --registry --source --system") {
		return false
	}
	if len(o.rest) == 0 {
		return p.name == "bundle" && p.here(nil)
	}
	return in(dependencies[p.name], o.rest[0]) && !slices.ContainsFunc(o.rest, func(s string) bool { return strings.Contains(s, "://") || !isKnown(s) }) && p.here(o.values("-C --directory --project"))
}

// ---- Containers

const (
	runValued  = "-e --env --env-file -v --volume --mount -w --workdir -u --user -p --publish --name --network --net --entrypoint -l --label -h --hostname -m --memory --cpus --platform --pull --restart --tmpfs --ulimit --shm-size --add-host --dns --gpus --log-driver --log-opt --cap-add --cap-drop --device --security-opt --pid --ipc --userns --volumes-from --index --detach-keys --stop-timeout --expose --init-path --cidfile"
	runAsks    = "--privileged --cap-add --device --security-opt --pid --ipc --userns --volumes-from --cidfile"
	composeRun = "up down start stop restart pull create pause unpause watch"
)

// daemons are variables that make docker use another machine.
var daemons = set("DOCKER_HOST DOCKER_CONTEXT CONTAINER_HOST")

func (p *call) containers() bool {
	o, args := leading(p.args, "-H --host --context -c --config -l --log-level --url --connection")
	if len(args) == 0 || o.has("-H --host --context -c --url --connection -r --remote --config") || p.st.limit != free {
		return false
	}
	sub, rest := args[0].s, args[1:]
	if sub == "container" && len(rest) > 0 {
		sub, rest = rest[0].s, rest[1:]
	}
	switch sub {
	case "compose":
		inner := *p
		inner.name, inner.args = "compose", rest
		return inner.compose()
	case "start", "stop", "restart", "pull", "pause", "unpause", "wait", "tag":
		return true
	case "run", "create":
		return p.container(rest, sub == "run")
	case "exec":
		return p.container(rest, false)
	}
	return false
}

// container judges docker run and docker exec: what the container can reach, and what runs in it.
func (p *call) container(args arglist, throwaway bool) bool {
	o, rest := leading(args, runValued)
	if len(rest) == 0 || o.has(runAsks) || !isKnown(rest[0].s) {
		return false
	}
	mounts := o.values("-v --volume")
	for _, m := range o.values("--mount") {
		for _, part := range strings.Split(m, ",") {
			if name, value, _ := strings.Cut(part, "="); in("source src", name) {
				mounts = append(mounts, value+":")
			}
		}
	}
	for _, m := range mounts {
		from, _, both := strings.Cut(m, ":")
		if both && (strings.ContainsAny(from, "/~"+unknown+listed) || from == ".") && p.judge(p.st, from) != "" {
			return false
		}
	}
	if throwaway && o.has("--rm") && len(mounts) == 0 {
		return true
	}
	st := p.st.copy()
	st.cwds = []string{""}
	inner := rest[1:]
	if entry := o.values("--entrypoint"); len(entry) > 0 {
		inner = append(arglist{{s: entry[0]}}, inner...)
	}
	p.program(st, inner, p.in)
	return true
}

func (p *call) compose() bool {
	o, args := leading(p.args, "-f --file -p --project-name --profile --env-file --project-directory --parallel --progress --ansi")
	if len(args) == 0 || p.st.limit != free {
		return false
	}
	for _, f := range o.values("-f --file --project-directory") {
		if p.outside(p.st, f) {
			return false
		}
	}
	if len(o.values("-f --file --project-directory")) == 0 && p.outside(p.st, ".") {
		return false
	}
	sub := parse(args[1:].texts(), "-t --timeout --scale --wait-timeout --pull")
	switch name := args[0].s; {
	case in(composeRun, name):
		return !sub.has("-v --volumes --rmi --renew-anon-volumes -V")
	case name == "run", name == "exec":
		return p.container(args[1:], false)
	}
	return false
}

// ---- Ansible

const ansibleValued = "-i --inventory -e --extra-vars -l --limit -t --tags --skip-tags -c --connection -u --user -f --forks -M --module-path --start-at-task --vault-password-file --vault-id --private-key --key-file -T --timeout -m --module-name -a --args --become-user --become-method"

var becomes = regexp.MustCompile(`(?m)^\s*-?\s*(ansible_)?become:\s*['"]?(?i:true|yes|on|1|\{)`)

func (p *call) dryRun() bool {
	o := p.parse(ansibleValued)
	for _, a := range p.args {
		if strings.HasPrefix(a.s, unknown) && !slices.ContainsFunc(o.options, func(x option) bool { return x.value == a.s }) && !strings.Contains(a.s, "/") {
			return false // it could be an option
		}
	}
	if o.has("-C --check") {
		return !o.has("-e --extra-vars") // a variable could turn the dry run off
	}

	// A playbook of the project that only runs on this machine is like a script.
	here := slices.Contains(o.values("-c --connection"), "local")
	for _, i := range o.values("-i --inventory") {
		here = here || i == "localhost," || i == "127.0.0.1,"
	}
	if !here || o.has("-b --become -K --ask-become-pass") || len(o.rest) == 0 || p.st.limit != free {
		return false
	}
	for _, f := range o.rest {
		if p.outside(p.st, f) || p.downloaded(p.st, f) {
			return false
		}
		for _, at := range p.st.cwds {
			full := f
			if !path.IsAbs(f) {
				full = at + "/" + f
			}
			if text, err := os.ReadFile(full); err == nil && becomes.Match(text) {
				return false
			}
		}
	}
	return true
}

func (p *call) adHoc() bool {
	o := p.parse(ansibleValued)
	module := "command"
	for _, m := range o.values("-m --module-name") {
		module = strings.TrimPrefix(strings.TrimPrefix(m, "ansible.builtin."), "ansible.legacy.")
	}
	switch module {
	case "ping", "setup", "debug", "stat", "service_facts", "package_facts", "win_ping":
		return !o.has("-e --extra-vars")
	case "command", "shell":
		text := strings.Join(o.values("-a --args"), " ")
		if text == "" || strings.Contains(text, "{{") || o.has("-e --extra-vars") {
			return o.has("--version --list-hosts")
		}
		st := &state{cwds: []string{""}, vars: map[string]variable{}, funcs: map[string]*function{}, limit: elsewhere}
		(&call{p.checker, st, p.name, nil, input{}}).text(text)
		return true
	}
	return false
}

// ---- Other programs

func (p *call) filteredEnv() bool {
	return p.filtered && (p.name == "printenv" || len(p.args) == 0)
}

var secretWord = regexp.MustCompile(`(?i)secret|token|passw|pwd|key|auth|cred|cookie|session`)

// filters reports whether a program only lets through lines that name no secret.
func (c *checker) filters(st *state, s *syntax.Stmt) bool {
	cmd, ok := s.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	args := c.words(st.copy(), cmd.Args).texts()
	if len(args) == 0 || programName(args[0]) != "grep" {
		return false
	}
	o := parse(args[1:], patternOptions["grep"])
	patterns := o.values("-e --regexp")
	if len(patterns) == 0 && len(o.rest) == 1 {
		patterns = o.rest
	}
	if o.has("-v --invert-match -f --file -A -B -C --context") || len(patterns) == 0 {
		return false
	}
	for _, all := range patterns {
		for _, one := range strings.FieldsFunc(all, func(r rune) bool { return r == '|' || r == '(' || r == ')' || r == '\n' }) {
			if one = strings.Trim(one, `^$\=`); len(one) < 3 || !plainWord.MatchString(one) || secretWord.MatchString(one) {
				return false
			}
		}
	}
	return true
}

var plainWord = regexp.MustCompile(`^\w+$`)

// ownPrograms lets the user's own programs be stopped, if they are named closely.
func (p *call) ownPrograms() bool {
	o := p.parse("-s -n --signal")
	if p.name == "kill" {
		for _, a := range o.rest {
			if a == "0" || a == "1" {
				p.why(stops)
				return true
			}
		}
		if n := len(p.args); n > 1 && p.args[n-1].s != "" && p.args[n-1].s[0] == '-' { // such as kill -9 -1
			p.why(stops)
			return true
		}
		return len(o.rest) > 0
	}
	if o.has("-u -U -g -G -t -v -P --uid --euid --inverse --user") || len(o.rest) == 0 {
		return false
	}
	for _, name := range o.rest {
		if !isKnown(name) || len(strings.Trim(name, ".*^$ ")) < 4 {
			return false
		}
	}
	return true
}

func (p *call) ghDownload() bool {
	o := p.parse("-R --repo -D --dir -n --name -p --pattern -b --branch -O --output")
	if !(o.starts("pr checkout") && !o.has("-f --force") || o.starts("repo clone") || o.starts("run download") || o.starts("release download")) {
		return false
	}
	folders := append(o.values("-D --dir"), o.values("-O --output")...)
	if o.starts("repo clone") && len(o.rest) > 3 {
		folders = o.rest[3:4]
	}
	return p.here(folders)
}

// ownLibraries reports whether a search path for libraries only names folders of the project.
func (c *checker) ownLibraries(st *state, name, value string) bool {
	if !c.permissive || name != "LD_LIBRARY_PATH" && name != "DYLD_LIBRARY_PATH" {
		return false
	}
	for _, folder := range strings.Split(value, ":") {
		if folder == "" {
			continue
		}
		if c.judge(st, folder) != "" {
			return false
		}
		for _, at := range st.cwds {
			full := folder
			if !path.IsAbs(full) {
				full = at + "/" + full
			}
			full, _, _ = strings.Cut(c.clean(full), listed)
			if !c.own(full) {
				return false
			}
		}
	}
	return true
}

// ---- Git

var sharedBranch = regexp.MustCompile(`(?i)^(main|master|trunk|default|develop|development|dev|stag(e|ing)|prod|production|live|stable|gh-pages|pages|deploy|next|releases?([/_.-].*)?|v?\d+(\.[\dx]+)*)$`)

// repository finds the folder of a repository, and where its HEAD and its branches are.
func repository(at string) (root, head, common string) {
	for ; path.IsAbs(at); at = path.Dir(at) {
		git := at + "/.git"
		if info, err := os.Stat(git); err == nil {
			if info.IsDir() {
				return at, git, git
			}
			text, _ := os.ReadFile(git)
			to, ok := strings.CutPrefix(strings.TrimSpace(string(text)), "gitdir: ")
			if !ok {
				return at, "", ""
			}
			if !path.IsAbs(to) {
				to = path.Join(at, to)
			}
			common = to
			if text, err := os.ReadFile(to + "/commondir"); err == nil {
				if common = strings.TrimSpace(string(text)); !path.IsAbs(common) {
					common = path.Join(to, common)
				}
			}
			return at, to, common
		}
		if at == "/" {
			break
		}
	}
	return "", "", ""
}

// branches returns every branch that may be checked out, with unknown if it cannot tell.
func (c *checker) branchesAt(st *state) (out []string) {
	for _, at := range st.cwds {
		root, head, _ := repository(at)
		if at == "" {
			return []string{unknown}
		}
		names, ok := st.branches[root]
		if !ok {
			names = []string{""}
		}
		for _, name := range names {
			if name == "" {
				text, _ := os.ReadFile(head + "/HEAD")
				ref, found := strings.CutPrefix(strings.TrimSpace(string(text)), "ref: refs/heads/")
				if name = ref; !found || head == "" {
					name = unknown
				}
			}
			out = append(out, name)
		}
	}
	return out
}

func (c *checker) switched(st *state, at []string, name string) {
	for _, folder := range at {
		root, _, _ := repository(folder)
		if st.branches == nil {
			st.branches = map[string][]string{}
		}
		st.branches[root] = []string{name}
	}
}

func (st *state) mergeBranches(o *state) {
	for root := range o.branches {
		if _, ok := st.branches[root]; !ok {
			if st.branches == nil {
				st.branches = map[string][]string{}
			}
			st.branches[root] = []string{""}
		}
	}
	for root, names := range st.branches {
		others, ok := o.branches[root]
		if !ok {
			others = []string{""}
		}
		st.branches[root] = union(names, others)
	}
}

// shared reports whether other people or a release may depend on a branch.
func (c *checker) shared(st *state, name string) bool {
	if !isKnown(name) || name == "" || sharedBranch.MatchString(name) {
		return true
	}
	for _, at := range st.cwds {
		if _, _, common := repository(at); common != "" {
			text, _ := os.ReadFile(common + "/refs/remotes/origin/HEAD")
			if strings.TrimSpace(string(text)) == "ref: refs/remotes/origin/"+name {
				return true
			}
		}
	}
	return false
}

// gitRelaxed reports whether a git command can run in the permissive mode. If not, the careful rules decide.
func (p *call) gitRelaxed(st *state, args arglist, o parsed) bool {
	sub := o.rest
	switch sub[0] {
	case "push":
		if p.pushes(st, args) {
			return true
		}
	case "pull", "rebase":
		return !o.has("-x --exec -f --force") && !slices.ContainsFunc(args.texts(), func(s string) bool {
			return strings.Contains(s, "::") || strings.HasPrefix(s, "--upload-pack") || strings.HasPrefix(s, "+")
		})
	case "clone":
		o = parse(args.texts(), "-b --branch --depth -o --origin -c --config -u --upload-pack --reference --filter --template -j --jobs --separate-git-dir")
		if o.has("-c --config -u --upload-pack --template --separate-git-dir") || len(o.rest) < 2 || strings.Contains(o.rest[1], "::") || !isDull(o.rest[1]) || !(address.MatchString(o.rest[1]) || strings.HasPrefix(o.rest[1], "/") || strings.HasPrefix(o.rest[1], ".")) {
			return false
		}
		into := strings.TrimSuffix(path.Base(dropDull.Replace(o.rest[1])), ".git")
		if len(o.rest) > 2 {
			into = o.rest[2]
		}
		p.write(st, p.name, into)
		return true
	case "submodule":
		return o.starts("submodule update") && !o.has("-f --force")
	case "rm":
		return !o.has("-f --force") // git keeps what is not committed
	case "branch":
		return o.has("-d --delete") && !o.has("-D -f -M -C --force") && !slices.ContainsFunc(sub[1:], func(s string) bool { return p.shared(st, s) })
	case "worktree":
		return o.starts("worktree prune") || (o.starts("worktree remove") && !o.has("-f --force"))
	case "remote":
		return o.starts("remote prune")
	case "switch", "checkout":
		names := o.rest[1:]
		created := parse(args.texts(), "-c -C -b -B --create --orphan").values("-c -C -b -B --create --orphan")
		switch {
		case len(created) > 0:
			p.switched(p.st, st.cwds, created[0])
		case len(names) == 1 && isKnown(names[0]) && names[0] != "-" && !p.exists(st, names[0]) && !o.has("--detach -d"):
			p.switched(p.st, st.cwds, names[0])
		case len(names) > 0 && !slices.Contains(args.texts(), "--"):
			p.switched(p.st, st.cwds, unknown)
		}
	}
	return false
}

// pushes reports whether a push only adds to branches that nobody else depends on, or replaces the user's own.
func (p *call) pushes(st *state, args arglist) bool {
	o := parse(args.texts(), "-o --push-option --receive-pack --exec --repo")
	if o.has("-n --dry-run") {
		return true
	}
	if o.has("-f --force --mirror --all --branches --prune -d --delete --tags --follow-tags --receive-pack --exec --repo -o --push-option --no-verify") {
		return false
	}
	names := o.rest[1:]
	if len(names) > 0 {
		if to := names[0]; !remoteName.MatchString(to) && !(path.IsAbs(to) && p.judge(st, to) == "") {
			return false
		}
		names = names[1:]
	}
	if len(names) == 0 {
		names = []string{"HEAD"}
	}
	for _, name := range names {
		if strings.HasPrefix(name, "+") || strings.HasPrefix(name, ":") || name == "tag" {
			return false
		}
		if _, to, ok := strings.Cut(name, ":"); ok {
			name = to
		}
		if name = strings.TrimPrefix(name, "refs/heads/"); strings.HasPrefix(name, "refs/") {
			return false
		}
		targets := []string{name}
		if name == "HEAD" || name == "@" {
			targets = p.branchesAt(st)
		}
		forced := slices.ContainsFunc(o.options, func(x option) bool { return strings.HasPrefix(x.name, "--force") })
		if len(targets) == 0 || slices.ContainsFunc(targets, func(b string) bool { return (b != "develop" || forced) && p.shared(st, b) }) {
			return false
		}
	}
	return true
}

var remoteName = regexp.MustCompile(`^[\w-]+$`)

// ---- What $(...) prints

var (
	dullSources = set("date uname nproc uuidgen seq curl wget")
	dullGit     = set("rev-parse describe ls-remote merge-base rev-list branch tag")
	mineSources = set("cat sed grep awk head tail cut tr sort uniq")
	shellHooks  = regexp.MustCompile(`^(ssh-agent( -s)?|brew shellenv|/\S+/brew shellenv|(direnv|zoxide|starship|mise|fnm|pyenv|rbenv|nodenv) (hook|init|activate|env)( [\w -]+)?)$`)
)

// origin returns the mark for the text that these commands print, if there is one.
func (c *checker) origin(st *state, sub *syntax.CmdSubst) string {
	if c.depth++; c.depth > maxDepth {
		return ""
	}
	defer func() { c.depth-- }()
	isAllDull, isAllMine, local := true, true, false
	st = st.copy()
	syntax.Walk(&syntax.Block{Stmts: sub.Stmts}, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Redirect:
			if n.Op == syntax.RdrIn {
				file := c.one(st, n.Word)
				isAllDull = isAllDull && file == "/dev/null"
				isAllMine = isAllMine && isKnown(file) && !c.downloaded(st, file)
			}
		case *syntax.CmdSubst:
			if n != sub { // the words around it already hold its mark
				return false
			}
		case *syntax.CallExpr:
			words := c.words(st, n.Args)
			args := words.texts()
			if len(args) == 0 {
				return true
			}
			if f := st.funcs[args[0]]; f != nil {
				inner := st.copy()
				for i := range 9 {
					value := ""
					if i+1 < len(args) {
						value = args[i+1]
					}
					inner.vars[strconv.Itoa(i+1)] = variable{values: []string{value}}
				}
				inner.vars["@"] = variable{args[1:], true}
				delete(inner.funcs, args[0])
				from := c.origin(inner, &syntax.CmdSubst{Stmts: []*syntax.Stmt{f.body}})
				isAllDull, isAllMine, local = isAllDull && from == dull, isAllMine && from == mine, local || from == mine
				return isAllDull || isAllMine
			}
			name := programName(args[0])
			valued, pattern := patternOptions[name]
			if !pattern {
				valued = "-c -n -d -f -k -t"
			}
			o := parse(args[1:], valued)
			files := o.rest
			if pattern || name == "jq" {
				if !o.has("-e --regexp --expression") && len(files) > 0 {
					files = files[1:]
				}
			} else if name == "tr" || name == "echo" || name == "printf" {
				files = nil
			}
			named := files
			if len(files) > 0 && !slices.ContainsFunc(files, func(f string) bool { return !c.downloaded(st, f) }) {
				files = nil // what it reads came from the web
			}
			known := !slices.ContainsFunc(args, func(s string) bool { return !isDull(s) })
			filter := (mineSources[name] || name == "jq" || name == "wc" || name == "base64" || name == "xargs" && len(args) == 1 || name == "echo" || name == "printf") && len(files) == 0 && !o.has("--file --from-file --rawfile --slurpfile") && !(o.has("-f") && in("grep sed awk jq", name))
			git := name == "git" && len(args) > 1 && dullGit[args[1]]
			isAllDull = isAllDull && known && (dullSources[name] || git || filter)

			hook := shellHooks.MatchString(strings.Join(args, " "))
			plain := isKnown(strings.Join(args, " ")) && len(files) == len(named) && !slices.ContainsFunc(files, func(f string) bool { return c.downloaded(st, f) })
			isAllMine = isAllMine && plain && (mineSources[name] || hook)
			local = local || hook || len(files) > 0
		}
		return isAllDull || isAllMine
	})
	switch {
	case isAllDull:
		return dull
	case isAllMine && local:
		return mine
	}
	return ""
}

// printedMore knows the output of a few more programs.
func (c *checker) printedMore(st *state, args []string) []string {
	switch text := strings.Join(args, " "); {
	case text == "git branch --show-current", text == "git rev-parse --abbrev-ref HEAD":
		if names := c.branchesAt(st); !slices.Contains(names, unknown) {
			return names
		}
	case args[0] == "seq" && len(args) > 1 && len(args) < 5 && !slices.ContainsFunc(args[1:], func(s string) bool { return !number.MatchString(s) }):
		if len(args) == 2 {
			return []string{"1", args[1]}
		}
		return []string{args[1], args[len(args)-1]}
	case args[0] == "mktemp":
		o := parse(args[1:], "-p --suffix")
		folder := "/tmp"
		if at := o.values("-p --tmpdir"); len(at) > 0 {
			folder = at[0]
		} else if len(o.rest) > 0 && !o.has("-t --tmpdir") {
			folder = path.Dir(o.rest[0])
		}
		if isKnown(folder) {
			return []string{folder + "/mktemp"}
		}
	}
	return nil
}

var number = regexp.MustCompile(`^\d{1,9}$`)

// shifted does shift for a function whose arguments are known.
func (p *call) shifted() bool {
	n, args := 1, p.st.vars["@"].values
	if len(p.args) > 0 {
		if !number.MatchString(p.args[0].s) {
			return false
		}
		n, _ = strconv.Atoi(p.args[0].s)
	}
	if n > len(args) {
		return false
	}
	args = args[n:]
	p.st.vars["@"] = variable{args, true}
	for i := range 9 {
		value := ""
		if i < len(args) {
			value = args[i]
		}
		p.st.vars[strconv.Itoa(i+1)] = variable{values: []string{value}}
	}
	return true
}

// translated does "echo text | tr a b" for known text and plain characters.
func (c *checker) translated(st *state, stmt *syntax.Stmt) []string {
	pipe, ok := stmt.Cmd.(*syntax.BinaryCmd)
	if !ok || pipe.Op != syntax.Pipe || len(stmt.Redirs)+len(pipe.X.Redirs)+len(pipe.Y.Redirs) > 0 {
		return nil
	}
	left, ok1 := pipe.X.Cmd.(*syntax.CallExpr)
	right, ok2 := pipe.Y.Cmd.(*syntax.CallExpr)
	if !ok1 || !ok2 {
		return nil
	}
	text, tr := c.words(st, left.Args).texts(), c.words(st, right.Args).texts()
	if len(text) < 2 || text[0] != "echo" || strings.HasPrefix(text[1], "-") || len(tr) != 3 || tr[0] != "tr" {
		return nil
	}
	all, from, to := strings.Join(text[1:], " "), tr[1], tr[2]
	if from == "-d" {
		from, to = to, ""
	}
	if !isKnown(all+from+to) || strings.ContainsAny(from+to, `\[-`) || from == "" || (to != "" && len(from) != len(to)) {
		return nil
	}
	var out strings.Builder
	for i := range len(all) {
		if at := strings.IndexByte(from, all[i]); at < 0 {
			out.WriteByte(all[i])
		} else if to != "" {
			out.WriteByte(to[at])
		}
	}
	return []string{out.String()}
}

// writesText returns the file and the text of "cat > file <<EOF", if both are known.
func (c *checker) writesText(st *state, s *syntax.Stmt) (file, text string) {
	cmd, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(cmd.Args) != 1 || cmd.Args[0].Lit() != "cat" || len(s.Redirs) != 2 {
		return "", ""
	}
	for _, r := range s.Redirs {
		switch r.Op {
		case syntax.RdrOut:
			file = c.one(st, r.Word)
		case syntax.Hdoc:
			text = c.one(st, r.Hdoc)
		default:
			return "", ""
		}
	}
	if len(st.cwds) != 1 || len(st.stayed) > 0 || !isKnown(file+text) || file == "" {
		return "", ""
	}
	return c.fullPath(st, file), text
}

func (c *checker) fullPath(st *state, file string) string {
	if !path.IsAbs(file) {
		file = st.cwds[0] + "/" + file
	}
	return c.clean(file)
}

// bare reports whether a statement sends nothing, such as in "echo > /dev/tcp/host/22", which only looks for an open port.
func bare(cmd syntax.Command) bool {
	call, ok := cmd.(*syntax.CallExpr)
	if cmd == nil || (ok && len(call.Args) == 0) {
		return true
	}
	return ok && len(call.Args) == 1 && in("echo : true exec", call.Args[0].Lit())
}

var (
	// notes are what an agent keeps for itself.
	notes = regexp.MustCompile(`^/\.claude/(projects/[^/]+/memory|plans)(/|$)|^/\.codex/memories(/|$)`)

	// openFiles look like secrets to the careful mode, but hold none.
	openFiles = regexp.MustCompile(`(^|/)\.ssh/(config(\.d(/[\w.-]*)?)?|authorized_keys|known_hosts[\w.]*|allowed_signers)$|(^|/)etc/sudoers(\.d(/[\w.-]*)?)?$`)

	// rootSecrets are files that mostly root can read.
	rootSecrets = regexp.MustCompile(`(^|/)etc/(NetworkManager/system-connections|wireguard|openvpn|ipsec\.secrets|krb5\.keytab|gshadow|pki/.*/private|ssl/private|letsencrypt/(archive|live|accounts))(/|$)|ssh_host_\w+_key$|(^|/)proc/(kcore|[^/]+/mem)$`)
)

var hidden = regexp.MustCompile(`(?i)/(\.|bin/|library/|go/|snap/|appdata/|startup)`)

// elsewhereAtHome reports whether a write next to the project can be undone: a new file, or one of another repository.
// Hidden folders and those with programs do not count, since what is in them may run by itself.
func (c *checker) elsewhereAtHome(p string) bool {
	rest, ok := strings.CutPrefix(p, c.home+"/")
	if !ok || c.home == "" || hidden.MatchString("/"+rest) || within(p, c.dir) || holdsSecrets(p) {
		return false
	}
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return true
	}
	root, _, _ := repository(p)
	return root != "" && root != p && !within(root, c.home)
}

// keepOutput remembers the files that a statement saves from the web.
func (c *checker) keepOutput(st *state, redirects []*syntax.Redirect) {
	for _, r := range redirects {
		if in("> >> &> &>> >|", r.Op.String()) {
			for _, a := range c.word(st.copy(), r.Word) {
				c.keep(st, a.s)
			}
		}
	}
}
