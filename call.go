package runorask

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// call is one program with its arguments.
type call struct {
	*checker
	st   *state
	name string
	args arglist
	in   input
}

func (p *call) why(message string)  { p.ask(p.name, message) }
func (p *call) writes(file string)  { p.write(p.st, p.name, file) }
func (p *call) run(args arglist)    { p.program(p.st, args, p.in) }
func (p *call) shell(script string) { p.script(p.st, script) }

var versioned = regexp.MustCompile(`^(python|pip|node|ruby|perl|php|lua|bash)[\d.]+$`)

func programName(s string) string {
	name := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(s, `\`, "/"))), ".exe")
	if m := versioned.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if strings.HasPrefix(name, "mkfs") || strings.HasPrefix(name, "newfs") {
		return "mkfs"
	}
	if other, ok := aliases[name]; ok {
		return other
	}
	return name
}

// program judges one program. The first word is its name.
func (c *checker) program(st *state, args arglist, in input) {
	if len(args) == 0 {
		return
	}
	if c.depth++; c.depth > maxDepth {
		c.ask("", "the command is nested too deeply to check")
		return
	}
	defer func() { c.depth-- }()

	name := programName(args[0].s)
	if !isKnown(name) || name == "" {
		c.ask("", "the program is only known when it runs")
		return
	}
	p := &call{c, st, name, args[1:], in}
	if c.permissive {
		if p.changesService(args[0].s) {
			return
		}
		if st.limit != free && !p.withinLimit(args[0].s) {
			p.why(st.limit.why())
			return
		}
		p.runsDownload(args[0].s)
		if _, listed := readerWords[name]; listed && st.limit != free { // the careful rule would ask about any use
			p.secrets()
			return
		}
	}
	if !namesOnly[name] && !(c.permissive && (judgesInner[name] || p.countsOnly())) {
		p.secrets()
	}
	p.sends()
	if c.permissive {
		if check, ok := relaxed[name]; ok && (st.limit == free || relaxedForRoot[name]) && check(p) {
			return
		}
		if judgesInner[name] {
			p.secrets()
		}
	}
	if check, ok := special[name]; ok {
		check(p)
		return
	}
	if !namesOnly[name] && patternOptions[name] == "" {
		p.addresses()
	}
	if r, ok := rules[name]; ok {
		p.apply(r)
	}
}

// patternOptions are the options with a value of programs that take a pattern before their files.
var patternOptions = map[string]string{
	"grep": "-A -B -C -m -e -f -d -D --include --exclude --exclude-dir --regexp --file --max-count --context --color",
	"rg":   "-A -B -C -m -g -t -T -e -f -j -M -r -E --glob --iglob --type --type-not --regexp --file --max-count --context --max-depth --sort --replace",
	"ag":   "-A -B -C -G -m", "ack": "-A -B -C -m", "zgrep": "-A -B -C -m -e -f",
	"sed": "-e -f -l --expression --file", "awk": "-F -v -f --file --assign", "perl": "-e -E -I -M", "yq": "-o -p --output-format",
}

// secrets looks for secret files among the arguments, but not in text such as a search pattern.
func (p *call) secrets() {
	args := p.args
	name := p.name
	if name == "git" {
		i := 0
		for i < len(args) && strings.HasPrefix(args[i].s, "-") {
			if args[i].s == "-C" || args[i].s == "-c" {
				i++
			}
			i++
		}
		if i >= len(args) || !gitShows[args[i].s] {
			return
		}
		if args = args[i+1:]; p.args[i].s == "grep" {
			name = "grep"
		}
	}
	if valued, ok := patternOptions[name]; ok {
		o := parse(args.texts(), valued)
		files := o.rest
		if !o.has("-e -f -E --regexp --file --expression") && len(files) > 0 {
			files = files[1:]
		}
		for _, a := range args { // keeps what is known about patterns such as .e*
			if slices.Contains(files, a.s) {
				p.secret(p.name, a)
			}
		}
		return
	}
	for _, a := range args {
		p.secret(p.name, a)
	}
}

// gitShows are the parts of git that show or store what is in a file.
var gitShows = set("show diff grep cat-file blame add log archive")

type option struct{ name, value string }

// parsed splits arguments into options and the rest. valued names the options that take the next word.
type parsed struct {
	options []option
	rest    []string
}

func (p *call) parse(valued string) parsed { return parse(p.args.texts(), valued) }

func parse(args []string, valued string) (out parsed) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "--":
			out.rest = append(out.rest, args[i+1:]...)
			return
		case len(a) < 2 || a[0] != '-':
			out.rest = append(out.rest, a)
		case in(valued, a):
			out.options = append(out.options, option{a, next()})
		case strings.HasPrefix(a, "--"):
			name, value, _ := strings.Cut(a, "=")
			out.options = append(out.options, option{name, value})
		default:
			out.options = append(out.options, option{a, ""})
			if attached := a[:2]; in(valued, attached) { // such as -C/etc
				out.options = append(out.options, option{attached, a[2:]})
				continue
			}
			for j := 1; j < len(a); j++ {
				one := "-" + a[j:j+1]
				if !in(valued, one) {
					if len(a) > 2 {
						out.options = append(out.options, option{one, ""})
					}
					continue
				}
				value := a[j+1:]
				if value == "" {
					value = next()
				}
				out.options = append(out.options, option{one, value})
				break
			}
		}
	}
	return
}

// in reports whether a list such as "-a -b" has this word.
func in(list, word string) bool {
	for w := range strings.FieldsSeq(list) {
		if w == word {
			return true
		}
	}
	return false
}

func set(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// has reports whether one of the options is there. Programs accept the start of a long option, so --del counts as --delete.
func (o parsed) has(names string) bool {
	for n := range strings.FieldsSeq(names) {
		for _, x := range o.options {
			if x.name == n || (len(x.name) > 3 && strings.HasPrefix(x.name, "--") && strings.HasPrefix(n, x.name)) {
				return true
			}
		}
	}
	return false
}

func (o parsed) values(names string) (out []string) {
	for _, x := range o.options {
		if in(names, x.name) && x.value != "" {
			out = append(out, x.value)
		}
	}
	return
}

// starts reports whether the first plain words are these.
func (o parsed) starts(phrase string) bool {
	i := 0
	for w := range strings.FieldsSeq(phrase) {
		if i >= len(o.rest) || o.rest[i] != w {
			return false
		}
		i++
	}
	return true
}

func (p *call) apply(r rule) {
	o := p.parse(r.valued)
	if n := len(p.args); n > 0 && (p.args[n-1].s == "--help" || (n == 1 && (p.args[0].s == "--version" || p.args[0].s == "-v" || p.args[0].s == "-V"))) {
		return
	}
	for _, d := range r.asks {
		if o.starts(d.words) && (d.options == "" || o.has(d.options)) {
			p.why(d.why)
			return
		}
	}
	for _, f := range o.values(r.output) {
		p.writes(f)
	}
	if r.writes {
		for _, f := range o.rest {
			p.writes(f)
		}
	}
	if r.ask == "" {
		return
	}
	for _, phrase := range r.runs {
		if o.starts(phrase) || (strings.HasPrefix(phrase, "-") && (len(o.rest) == 0 || p.name == "brew") && o.has(phrase)) {
			return
		}
	}
	p.why(r.ask)
}
