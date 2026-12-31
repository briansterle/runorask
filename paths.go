package runorask

import (
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
)

var (
	drive     = regexp.MustCompile(`^[A-Za-z]:([\\/]|$)`)
	device    = regexp.MustCompile(`^/dev/(null|zero|stdin|stdout|stderr|tty|fd/\d+)$`)
	protected = regexp.MustCompile(`(?i)/(\.git|\.pi|\.ssh|\.gnupg|\.aws|LaunchAgents|LaunchDaemons|Startup)(/|$)|/\.claude/settings[^/]*\.json$`)
)

// clean gives a path one spelling. On Windows that is /c/Users/me, in lower case.
func (c *checker) clean(p string) string {
	if p == "" {
		return ""
	}
	if c.windows {
		p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
		if drive.MatchString(p + "/") {
			p = "/" + p[:1] + p[2:]
		}
	}
	return path.Clean(p)
}

func within(folder, file string) bool {
	return folder != "" && (file == folder || strings.HasPrefix(file, strings.TrimSuffix(folder, "/")+"/"))
}

// place is where a path leads after all links.
type place struct {
	path   string
	exists bool
}

const maxLinks = 40

// real follows symbolic links in the part of a path that exists. One check looks at each folder once.
func (c *checker) real(p string) string {
	if p == "" || runtime.GOOS == "windows" {
		return p
	}
	return c.follow(p, 0).path
}

func (c *checker) follow(p string, links int) place {
	if p == "/" || p == "." {
		return place{p, true}
	}
	if known, ok := c.places[p]; ok {
		return known
	}
	if links > maxLinks {
		panic(errComplex)
	}
	parent := c.follow(path.Dir(p), links)
	at := place{path: path.Join(parent.path, path.Base(p))}
	if parent.exists {
		if info, err := os.Lstat(at.path); err == nil {
			at.exists = true
			if info.Mode()&os.ModeSymlink != 0 {
				if to, err := os.Readlink(at.path); err == nil {
					if !path.IsAbs(to) {
						to = parent.path + "/" + to
					}
					at = c.target(to, links+1)
				}
			}
		}
	}
	if c.places == nil {
		c.places = map[string]place{}
	}
	c.places[p] = at
	return at
}

// target follows what a link holds. There, .. means the parent of where the path before it leads.
func (c *checker) target(to string, links int) place {
	at := place{"/", true}
	for _, part := range strings.Split(to, "/") {
		switch part {
		case "", ".":
		case "..":
			at = place{path.Dir(at.path), at.exists}
		default:
			at = c.follow(path.Join(at.path, part), links)
		}
	}
	return at
}

// judge says why writing to a path should ask. An empty answer means that it need not.
func (c *checker) judge(st *state, p string) string {
	switch i := strings.Index(p, listed); {
	case p == "":
		return ""
	case len(p) > 4096:
		return "writes to a path that is too long to check"
	case strings.Contains(p, unknown), i >= 0 && strings.Contains(p[i:], ".."):
		return "writes to a path that is only known when it runs"
	case i == 0:
		p = "."
	case i > 0:
		p = p[:i]
	}
	if c.windows {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	if device.MatchString(p) {
		return ""
	}
	if path.IsAbs(p) || (c.windows && drive.MatchString(p)) {
		return c.judgeFull(c.clean(p))
	}
	for _, at := range st.cwds {
		if at == "" {
			return "writes in a folder that is only known when it runs"
		}
		if why := c.judgeFull(c.clean(at + "/" + p)); why != "" {
			return why
		}
	}
	return ""
}

func (c *checker) judgeFull(p string) string {
	real := c.real(p)
	if c.permissive {
		for home, full := range map[string]string{c.home: p, c.real(c.home): real} {
			rest, ok := strings.CutPrefix(full, home)
			if !ok || !notes.MatchString(rest) {
				break
			}
			if full == real {
				return ""
			}
		}
	}
	if protected.MatchString(strings.TrimPrefix(p, c.dir)) || protected.MatchString(strings.TrimPrefix(real, c.real(c.dir))) {
		return "writes to the protected path " + p
	}
	for _, w := range c.writable {
		if within(w, p) && (within(w, real) || within(c.real(w), real)) {
			return ""
		}
	}
	project := c.dir != "" && !within(c.dir, c.home) && !within(c.real(c.dir), c.real(c.home))
	if project && within(c.dir, p) && within(c.real(c.dir), real) {
		return ""
	}
	if c.permissive && !c.windows && c.elsewhereAtHome(p) && c.elsewhereAtHome(real) {
		return ""
	}
	return "writes outside the project, to " + p
}

func (c *checker) outside(st *state, p string) bool {
	return !device.MatchString(p) && c.judge(st, p) != ""
}

func (c *checker) write(st *state, program, p string) {
	c.wrote = c.wrote || !device.MatchString(p)
	if st.limit != free && !device.MatchString(p) {
		c.ask(program, st.limit.why())
		return
	}
	if len(c.texts) > 0 && !device.MatchString(p) { // it may be one of these
		clear(c.texts)
	}
	if st.web {
		c.keep(st, p)
	}
	if why := c.judge(st, p); why != "" {
		c.ask(program, why)
	} else if isKnown(p) && holdsSecrets(p) && c.exists(st, p) {
		c.ask(program, "overwrites a file that can hold secrets, "+p)
	}
}

func (c *checker) exists(st *state, p string) bool {
	for _, at := range st.cwds {
		full := p
		if !path.IsAbs(p) {
			full = path.Join(at, p)
		}
		if _, err := os.Lstat(full); err == nil && (at != "" || path.IsAbs(p)) {
			return true
		}
	}
	return false
}

func (c *checker) enter(st *state, p string) {
	from := st.cwds
	next := []string{}
	for _, at := range from {
		to := ""
		switch {
		case strings.Contains(p, unknown):
		case path.IsAbs(p) || (c.windows && drive.MatchString(p)):
			to = c.clean(p)
		case at != "":
			to = c.clean(at + "/" + p)
		}
		if i := strings.Index(to, listed); i >= 0 {
			if strings.Contains(p[strings.Index(p, listed):], "..") {
				to = ""
			} else {
				to = c.clean(to[:i])
			}
		}
		next = union(next, []string{to})
	}
	if p == "-" {
		next = st.prev
	}
	if len(next) == 0 {
		next = []string{""}
	}
	if c.permissive && !st.strict && !c.arrives(next) {
		st.stayed = union(st.stayed, from)
	}
	st.cwds, st.prev = next, from
}

var (
	secretName = regexp.MustCompile(`(?i)^(\.env(\..+)?|[\w-]+\.env|\.envrc|\.netrc|_netrc|\.npmrc|\.pypirc|\.pgpass|\.my\.cnf|\.git-credentials|\.vault[_-]pass\w*|id_(rsa|dsa|ecdsa|ed25519)\w*|auth\.json|[\w.-]+\.(pem|key|p12|pfx|kdbx|keystore|jks|ppk)|\.(secrets?|credentials?|passwords?)|(secrets?|credentials?|passwords?)\.(json|ya?ml|toml|txt|env|ini|cfg|csv|enc))$`)
	secretPath = regexp.MustCompile(`(?i)(^|/)(\.ssh(/.+)?|\.gnupg(/.+)?|\.aws(/(credentials|config))?|\.kube/config|\.docker/config\.json|gh/hosts\.yml|\.config/gcloud/.+|proc/[^/]+/environ|etc/(shadow|sudoers)|run/secrets/.+)$`)
	harmless   = regexp.MustCompile(`(?i)(\.(example|sample|template|dist|defaults?|pub)|/known_hosts|(^|/)(ca|cacert|cert|certificate|chain|fullchain)[\w-]*\.pem)$`)

	// A pattern such as .e* could match one of these.
	secretFiles = []string{".env", ".envrc", ".netrc", ".npmrc", "id_rsa", "id_ed25519", "server.key", "server.pem", "secrets.yml", "credentials"}
)

func holdsSecrets(p string) bool {
	return (secretName.MatchString(path.Base(p)) || secretPath.MatchString(p)) && !harmless.MatchString(p)
}

// secret asks if a word names a file that holds secrets.
func (c *checker) secret(program string, a arg) {
	s := a.s
	if !a.glob && !strings.ContainsAny(s, `._/\`) {
		return // every such name has one of these
	}
	if c.windows {
		s = strings.ReplaceAll(s, `\`, "/")
	}
	for _, p := range append(strings.FieldsFunc(s, func(r rune) bool { return r == '=' || r == ':' || r == '@' }), s) {
		p = strings.TrimRight(p, "/")
		base := path.Base(p)
		found := holdsSecrets(p)
		if a.glob && len(strings.Trim(base, "*?[]")) > 1 {
			for _, name := range secretFiles {
				if ok, _ := path.Match(base, name); ok {
					found = true
				}
			}
		}
		if c.permissive {
			found = found && !openFiles.MatchString(p) || rootSecrets.MatchString(p)
		}
		if found {
			c.ask(program, "names a file that can hold secrets, "+p)
			return
		}
	}
}
