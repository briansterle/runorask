package runorask

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Two characters stand for text that is only known when the command runs.
const (
	unknown = "\x00" // could be anything
	listed  = "\x01" // printed by a program that names no path outside the project
)

const maxValues = 64

var (
	fd      = regexp.MustCompile(`^(\d+-?|-)$`)
	loaders = regexp.MustCompile(`^(LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|BASH_ENV|PROMPT_COMMAND|PYTHONSTARTUP|PERL5OPT|RUBYOPT|GIT_\w*(COMMAND|DIFF|ASKPASS|PAGER|EDITOR)|GIT_CONFIG\w*)$`)
	escapes = regexp.MustCompile(`\\[0-7xuUcabefv]`)

	nodeLoads = regexp.MustCompile(`(^|\s)(-r|--require|--import|--(experimental-)?loader)\b`)
)

// loads reports whether a variable of the environment makes other programs run code.
func loads(name, value string) bool {
	return (loaders.MatchString(name) && !quietPrograms[value]) || (name == "NODE_OPTIONS" && nodeLoads.MatchString(value))
}

// quietPrograms are often set as a pager or an editor, to have none.
var quietPrograms = map[string]bool{"": true, "cat": true, "true": true, ":": true, "/dev/null": true}

// arg is one word of a command, as the program would receive it.
type arg struct {
	s    string
	glob bool
}

type arglist []arg

func (l arglist) texts() []string {
	out := make([]string, len(l))
	for i, a := range l {
		out[i] = a.s
	}
	return out
}

func isKnown(s string) bool { return !strings.ContainsAny(s, unknown+listed) }

func (c *checker) words(st *state, words []*syntax.Word) arglist {
	out := make(arglist, 0, len(words))
	for _, w := range words {
		out = append(out, c.word(st, w)...)
	}
	return out
}

// word returns every value that a word may have. A word with several values counts as several words.
func (c *checker) word(st *state, w *syntax.Word) arglist {
	if w == nil {
		return nil
	}
	if c.looked++; c.looked > maxWords {
		panic(errComplex)
	}
	if len(w.Parts) == 1 { // most words are plain text
		if lit, ok := w.Parts[0].(*syntax.Lit); ok && !strings.ContainsAny(lit.Value, "\\*?[{~") {
			return arglist{{s: lit.Value}}
		}
	}
	syntax.SplitBraces(w)
	values := c.parts(st, w.Parts, false)
	if len(values) > 0 && strings.HasPrefix(values[0].s, "~") {
		if lit, ok := w.Parts[0].(*syntax.Lit); ok && strings.HasPrefix(lit.Value, "~") {
			for i := range values {
				values[i].s = c.tilde(values[i].s)
			}
		}
	}

	// An unquoted variable splits into words.
	if len(w.Parts) == 1 {
		if _, ok := w.Parts[0].(*syntax.ParamExp); ok {
			var split arglist
			for _, v := range values {
				for _, f := range strings.Fields(v.s) {
					split = append(split, arg{f, v.glob})
				}
			}
			return split
		}
	}
	return values
}

func (c *checker) tilde(s string) string {
	user, rest, _ := strings.Cut(s, "/")
	if user == "~" {
		return strings.TrimSuffix(c.home+"/"+rest, "/")
	}
	return "/home/" + strings.TrimPrefix(user, "~") + "/" + rest
}

func (c *checker) parts(st *state, parts []syntax.WordPart, quoted bool) arglist {
	out := arglist{{}}
	for _, p := range parts {
		out = join(out, c.part(st, p, quoted))
	}
	return out
}

func join(left, right arglist) arglist {
	if len(right) == 0 {
		return left
	}
	if len(left)*len(right) > maxValues {
		return arglist{{s: unknown}}
	}
	out := make(arglist, 0, len(left)*len(right))
	for _, l := range left {
		for _, r := range right {
			if len(l.s)+len(r.s) > maxLength {
				panic(errComplex)
			}
			out = append(out, arg{l.s + r.s, l.glob || r.glob})
		}
	}
	return out
}

func values(list ...string) arglist {
	out := make(arglist, len(list))
	for i, s := range list {
		out[i].s = s
	}
	return out
}

func (c *checker) part(st *state, p syntax.WordPart, quoted bool) arglist {
	switch p := p.(type) {
	case *syntax.Lit:
		s, glob := unescape(p.Value, quoted)
		return arglist{{s, glob}}
	case *syntax.SglQuoted:
		if p.Dollar && strings.Contains(p.Value, `\`) {
			return values(ansi(p.Value))
		}
		return values(p.Value)
	case *syntax.DblQuoted:
		return c.parts(st, p.Parts, true)
	case *syntax.ParamExp:
		return values(c.param(st, p)...)
	case *syntax.CmdSubst:
		return values(c.output(st, p)...)
	case *syntax.ProcSubst:
		c.stmts(st.copy(), p.Stmts)
		return values("/dev/fd/63")
	case *syntax.ArithmExp:
		return values("1")
	case *syntax.BraceExp:
		if p.Sequence {
			return values("1")
		}
		var out arglist
		for _, e := range p.Elems {
			if len(e.Parts) == 0 {
				out = append(out, arg{})
				continue
			}
			items := c.parts(st, e.Parts, false)
			if lit, ok := e.Parts[0].(*syntax.Lit); ok && strings.HasPrefix(lit.Value, "~") {
				for i := range items {
					items[i].s = c.tilde(items[i].s)
				}
			}
			out = append(out, items...)
		}
		if len(out) > maxValues {
			return values(unknown)
		}
		return out
	case *syntax.ExtGlob:
		return arglist{{"*", true}}
	}
	return values(unknown)
}

func unescape(s string, quoted bool) (string, bool) {
	if !strings.ContainsAny(s, `\*?[`) {
		return s, false
	}
	var b strings.Builder
	glob := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\n' {
				i++
				continue
			}
			if !quoted || strings.IndexByte("\"\\$`", next) >= 0 {
				b.WriteByte(next)
				i++
				continue
			}
		}
		if !quoted && strings.IndexByte("*?[", s[i]) >= 0 {
			glob = true
		}
		b.WriteByte(s[i])
	}
	return b.String(), glob
}

var ansiPlain = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r", `\'`, "'", `\"`, `"`, `\\`, `\`)

func ansi(s string) string {
	out := ansiPlain.Replace(s)
	if escapes.MatchString(s) {
		return unknown
	}
	return out
}

func (c *checker) param(st *state, p *syntax.ParamExp) []string {
	if p.Param == nil || p.Excl {
		return []string{unknown}
	}
	if p.Length {
		return []string{"1"}
	}
	v, ok := st.vars[p.Param.Value]
	known := v.values
	if !ok {
		known = []string{unknown}
		switch p.Param.Value {
		case "HOME":
			known = []string{c.home}
		case "PWD":
			known = st.cwds
		case "OLDPWD":
			known = st.prev
		case "TMPDIR", "TMP", "TEMP":
			known = []string{"/tmp"}
		case "!":
			known = []string{"%1"} // a program that this script started
		case "?", "#", "$", "RANDOM", "SECONDS", "UID", "EPOCHSECONDS", "USER", "LOGNAME", "HOSTNAME", "LINENO":
			known = []string{"1"}
		}
		known = slices.Clone(known)
		for i := range known {
			if known[i] == "" {
				known[i] = unknown
			}
		}
	}
	switch {
	case p.Repl != nil:
		orig, with := c.one(st, p.Repl.Orig), c.one(st, p.Repl.With)
		return each(known, func(s string) string { return replace(s, orig, with, p.Repl.All) })
	case p.Slice != nil:
		if v.array {
			return known
		}
		return each(known, unsure)
	case p.Exp == nil:
		return known
	}

	word := c.word(st, p.Exp.Word).texts()
	pattern := strings.Join(word, "")
	switch p.Exp.Op {
	case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
		if !ok && (p.Exp.Op == syntax.AssignUnset || p.Exp.Op == syntax.AssignUnsetOrNull) {
			st.vars[p.Param.Value] = variable{values: word}
		}
		if len(known) == 0 || known[0] == "" || (!ok && known[0] == unknown) {
			return word
		}
		return known
	case syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
		return append([]string{""}, word...)
	case syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
		return known
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
		op := p.Exp.Op
		return each(known, func(s string) string {
			return trim(s, pattern, op == syntax.RemSmallPrefix || op == syntax.RemLargePrefix, op == syntax.RemLargePrefix || op == syntax.RemLargeSuffix)
		})
	case syntax.UpperFirst, syntax.UpperAll, syntax.LowerFirst, syntax.LowerAll:
		return each(known, strings.ToLower) // programName and the path rules ignore case
	}
	return []string{unknown}
}

func (c *checker) one(st *state, w *syntax.Word) string {
	return strings.Join(c.word(st, w).texts(), "")
}

func each(list []string, f func(string) string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = f(s)
	}
	return out
}

// glob turns a shell pattern into a regular expression.
func glob(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '*':
			b.WriteString(`(?s:.*)`)
		case '?':
			b.WriteString(`(?s:.)`)
		case '[':
			if end := strings.IndexByte(pattern[i+1:], ']'); end > 0 {
				set := pattern[i+1 : i+1+end]
				b.WriteString("[" + strings.Replace(strings.ReplaceAll(set, `\`, `\\`), "!", "^", 1) + "]")
				i += end + 1
				continue
			}
			b.WriteString(`\[`)
		default:
			b.WriteString(regexp.QuoteMeta(string(rune(c))))
		}
	}
	return b.String()
}

// trim does ${s#pattern}, ${s##pattern}, ${s%pattern} and ${s%%pattern}.
func trim(s, pattern string, prefix, longest bool) string {
	if strings.Contains(s, unknown) || !isKnown(pattern) {
		return unsure(s)
	}
	re, err := regexp.Compile("^(?:" + glob(pattern) + ")$")
	if err != nil || len(s) > 4096 {
		return unknown
	}
	best := s
	for i := 0; i <= len(s); i++ {
		rest, gone := s[:i], s[i:]
		if prefix {
			rest, gone = s[i:], s[:i]
		}
		if !re.MatchString(gone) {
			continue
		}
		if best = rest; prefix != longest { // the first match is the shortest prefix or the longest suffix
			break
		}
	}
	return best
}

func replace(s, pattern, with string, all bool) string {
	if strings.Contains(s, unknown) || !isKnown(pattern) || strings.Contains(with, unknown) {
		return unsure(s)
	}
	anchor := ""
	if strings.HasPrefix(pattern, "#") {
		anchor, pattern = "^", pattern[1:]
	}
	re, err := regexp.Compile(anchor + "(?:" + glob(pattern) + ")")
	if err != nil {
		return unknown
	}
	if strings.Contains(s, listed) && strings.Contains(with, "/") {
		return unknown
	}
	done := false
	return re.ReplaceAllStringFunc(s, func(old string) string {
		if done && !all {
			return old
		}
		done = true
		return with
	})
}

// These print text or names from the project, unless their arguments lead out of it.
var listers = set("ls find fd rg grep basename date cat sort uniq head tail sed awk cut tr seq jq yq wc uname whoami id hostname echo printf shasum sha256sum md5 md5sum uuidgen expr node python comm diff openssl nproc xargs paste rev tac column")
var gitLists = set("ls-files diff status show log grep merge-base rev-list describe branch tag diff-tree name-rev config for-each-ref ls-tree")

// output returns what $(...) may print.
func (c *checker) output(st *state, sub *syntax.CmdSubst) []string {
	if c.shallow {
		return []string{listed}
	}
	c.stmts(st.copy(), sub.Stmts)
	if len(sub.Stmts) == 1 {
		if c.permissive {
			if out := c.translated(st, sub.Stmts[0]); out != nil {
				return out
			}
		}
		if call, ok := sub.Stmts[0].Cmd.(*syntax.CallExpr); ok {
			if out := c.printed(st, c.words(st, call.Args).texts(), sub.Stmts[0].Redirs); out != nil {
				return out
			}
		}
	}
	safe := !c.far(st, &syntax.Block{Stmts: sub.Stmts})
	syntax.Walk(&syntax.Block{Stmts: sub.Stmts}, func(n syntax.Node) bool {
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			args := c.words(st, call.Args).texts()
			if len(args) == 0 || !(listers[programName(args[0])] || (args[0] == "git" && len(args) > 1 && (gitLists[args[1]] || (args[1] == "rev-parse" && !strings.HasPrefix(args[len(args)-1], "--git"))))) {
				safe = false
			}
		}
		return safe
	})
	mark := ""
	if c.permissive {
		mark = c.origin(st, sub)
	}
	if safe {
		return []string{listed + mark}
	}
	return []string{unknown + mark}
}

// printed knows the exact output of a few programs.
func (c *checker) printed(st *state, args []string, redirects []*syntax.Redirect) []string {
	if len(args) == 0 {
		return nil
	}
	if c.permissive {
		if out := c.printedMore(st, args); out != nil {
			return out
		}
	}
	switch path.Base(args[0]) {
	case "pwd":
		return c.param(st, &syntax.ParamExp{Param: &syntax.Lit{Value: "PWD"}})
	case "mktemp":
		if len(args) == 1 || (len(args) == 2 && args[1] == "-d") {
			return []string{"/tmp/mktemp"}
		}
	case "git":
		if len(args) == 3 && args[1] == "rev-parse" && args[2] == "--show-toplevel" {
			for _, at := range st.cwds {
				if at == "" || !within(c.dir, at) {
					return []string{unknown}
				}
			}
			return []string{c.dir}
		}
	case "dirname":
		if len(args) == 2 && !strings.Contains(args[1], unknown) {
			return []string{path.Dir(args[1])}
		}
	case "basename":
		if len(args) == 2 && isKnown(args[1]) {
			return []string{path.Base(args[1])}
		}
	case "echo":
		if text := strings.Join(args[1:], " "); isKnown(text) && !strings.HasPrefix(text, "-") {
			return []string{text}
		}
	case "cat":
		if len(args) == 1 && len(redirects) == 1 && redirects[0].Hdoc != nil {
			return c.word(st, redirects[0].Hdoc).texts()
		}
	}
	return nil
}
