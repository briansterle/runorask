// Package runorask decides whether a bash command can run by itself or should ask a person first.
//
// It parses the command, finds every program in it, and applies rules to each one. It never runs anything.
// It is a seat belt against mistakes. It is not a sandbox, and it does not stop an attacker.
package runorask

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// Options describe where the command would run.
type Options struct {
	// Dir is the project folder, where the command starts. Writes inside it do not ask.
	// Without it, or if it is the home folder or a parent of it, every write asks.
	// Check looks at the disk, to follow links and to see whether a word names a file.
	Dir string

	// Home is the user's home folder. The default is that of this process.
	Home string

	// Writable lists more folders where writes do not ask. Temporary folders are always included.
	Writable []string

	// AllowWebReads lets commands read from the web without asking, such as curl with a fixed address and nothing to send.
	// Commands that send data out still ask. The agent can still write data into an address itself,
	// so leave this off if it sees private data and also text from strangers.
	AllowWebReads bool

	// Mode is Careful by default. Permissive is for agents that work on their own, and always allows web reads.
	// An unknown mode asks about every command.
	Mode Mode
}

// Reason says why a command should ask.
type Reason struct {
	Program string `json:"program,omitempty"`
	Message string `json:"message"`
}

func (r Reason) String() string {
	if r.Program == "" {
		return r.Message
	}
	return r.Program + ": " + r.Message
}

// Result is the answer for one command.
type Result struct {
	Ask     bool     `json:"ask"`
	Reasons []Reason `json:"reasons"` // never empty if Ask is true

	// Asked lists the commands behind the reasons, so that an agent can remember an approval and not ask twice.
	// It is empty unless each of them is certain: every word and the folder are known, no variable is set,
	// and no input comes from a pipe or a file. What a command does can still change, such as after an edit of a script it runs.
	Asked []Command `json:"asked,omitempty"`
}

// Command is one simple command, as the shell would run it.
type Command struct {
	Dir  string   `json:"dir"`
	Args []string `json:"args"`
}

const (
	maxLength = 100_000
	maxDepth  = 20
	maxWords  = 20_000 // that one check looks at
	maxTurns  = 32     // of a loop, or ways to fill in the variables of a command
	moreTurns = 256    // in the permissive mode
)

// Check judges a bash command. A command that it cannot parse asks.
func Check(command string, o Options) (result Result) {
	c := newChecker(o)
	defer func() {
		r := recover()
		if r != nil {
			c.current = nil
		}
		if r == errComplex {
			c.ask("", "the command is too complex to check")
		} else if r != nil {
			c.ask("", fmt.Sprintf("the check failed: %v", r))
		}
		result = Result{Ask: len(c.reasons) > 0, Reasons: c.reasons}
		if !c.uncertain {
			result.Asked = c.asked
		}
	}()
	if o.Mode != Careful && o.Mode != Permissive {
		c.ask("", fmt.Sprintf("the mode %q is unknown", o.Mode))
		return
	}
	if len(command) > maxLength {
		c.ask("", "the command is too long to check")
		return
	}
	if strings.Contains(command, "$\\\n") {
		c.ask("", "splits an expansion over two lines")
	}
	st := &state{cwds: []string{c.start}, vars: map[string]variable{}, funcs: map[string]*function{}}
	c.script(st, command)
	for _, f := range c.functions {
		if !f.called {
			inner := st.copy()
			if c.permissive { // what it would receive is not private, but it could still be any path
				for _, name := range strings.Fields("@ 1 2 3 4 5 6 7 8 9") {
					inner.vars[name] = variable{[]string{unknown + dull}, name == "@"}
				}
			}
			c.stmt(inner, f.body)
		}
	}

	// A page that is saved could be run later.
	if c.fetched && c.wrote && !c.permissive {
		c.ask("", "reads from the web and writes a file")
	}
	return
}

var errComplex = errors.New("too complex")

type checker struct {
	dir, home string
	start     string
	places    map[string]place // where each path leads
	writable  []string
	windows   bool
	webReads  bool

	permissive bool
	turns      int
	scratch    []string          // temporary folders
	texts      map[string]string // files that this command wrote with a known text
	made       []string          // folders that this command makes
	downloads  []string          // files that this command saves from the web
	fetches    int               // programs so far that read from the web
	filtered   bool              // only harmless lines of the output are shown

	reasons   []Reason
	depth     int
	looked    int // words so far
	visited   map[*syntax.Stmt]bool
	functions []*function
	shallow   bool // do not look inside $(...)
	fetched   bool // a program shows a web page
	wrote     bool // a program writes a file

	current   *Command // that is being judged, if it is certain
	asked     []Command
	uncertain bool // something else asked too
}

// state is what the shell knows at one point of the script.
type state struct {
	cwds  []string // every folder that it may be in, with "" for an unknown one
	prev  []string
	vars  map[string]variable
	funcs map[string]*function

	piped    bool // the input comes from another program
	farInput bool // that program names paths outside the project

	text      string // of that input, for a command on another machine
	textKnown bool
	noInput   bool // that program prints at most an empty line
	limit     limit
	web       bool                // the input comes from the web
	branches  map[string][]string // that each repository may be on, if the command switched, with "" for the one before
	stayed    []string            // the folders before a cd that may have failed
	strict    bool                // set -e
	succeeded struct {            // the same and the folder, if the last a && b worked
		branches map[string][]string
		cwds     []string
	}
}

// variable holds every value that a variable may have, or the elements of an array.
type variable struct {
	values []string
	array  bool
}

type function struct {
	body           *syntax.Stmt
	called, active bool
}

func (s *state) copy() *state {
	next := *s
	next.vars, next.funcs, next.branches = maps.Clone(s.vars), maps.Clone(s.funcs), maps.Clone(s.branches)
	return &next
}

// merge is for when only one of these states will be the real one.
func (s *state) merge(others ...*state) {
	for _, o := range others {
		s.cwds, s.prev, s.stayed = union(s.cwds, o.cwds), union(s.prev, o.prev), union(s.stayed, o.stayed)
		for name, v := range o.vars {
			mine := s.vars[name]
			s.vars[name] = variable{union(mine.values, v.values), mine.array || v.array}
		}
		for name, f := range o.funcs {
			s.funcs[name] = f
		}
		s.mergeBranches(o)
	}
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > maxValues {
		panic(errComplex)
	}
	return out
}

func newChecker(o Options) *checker {
	c := &checker{visited: map[*syntax.Stmt]bool{}, webReads: o.AllowWebReads || o.Mode == Permissive, permissive: o.Mode == Permissive, turns: maxTurns, texts: map[string]string{}}
	if c.permissive {
		c.turns = moreTurns
	}
	home := o.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	c.windows = drive.MatchString(o.Dir) || drive.MatchString(home)
	if o.Dir != "" && !c.windows {
		if abs, err := filepath.Abs(o.Dir); err == nil {
			o.Dir = abs
		}
	}
	c.dir, c.home = c.clean(o.Dir), c.clean(home)
	c.start = c.dir
	for _, w := range []string{"/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders", c.clean(os.TempDir())} {
		if !within(w, c.home) { // or the whole home folder would be a temporary one
			c.writable = append(c.writable, w)
		}
	}
	c.scratch = slices.Clone(c.writable)
	if c.permissive && !c.windows && c.dir != "" { // the whole repository is the project, even from a folder inside it
		if top, _, _ := repository(c.dir); top != "" && !within(top, c.home) {
			c.dir = top
		}
	}
	for _, w := range o.Writable {
		c.writable = append(c.writable, c.clean(w))
	}
	return c
}

func (c *checker) ask(program, message string) {
	if c.current == nil {
		c.uncertain = true
	} else if !slices.ContainsFunc(c.asked, c.current.equal) {
		c.asked = append(c.asked, *c.current)
	}
	r := Reason{program, message}
	for _, old := range c.reasons {
		if old == r {
			return
		}
	}
	c.reasons = append(c.reasons, r)
}

func (a *Command) equal(b Command) bool { return a.Dir == b.Dir && slices.Equal(a.Args, b.Args) }

// certain returns the command if nothing about it can differ the next time.
func (c *checker) certain(st *state, cmd *syntax.CallExpr, args arglist, in input) *Command {
	if in.piped || len(st.vars) > 0 || len(st.funcs) > 0 || len(cmd.Assigns) > 0 || len(st.cwds) != 1 || st.cwds[0] == "" {
		return nil
	}
	for _, a := range args {
		if a.glob || !isKnown(a.s) {
			return nil
		}
	}
	return &Command{st.cwds[0], args.texts()}
}

func (c *checker) script(st *state, text string) {
	if c.depth++; c.depth > maxDepth {
		c.ask("", "the command is nested too deeply to check")
		return
	}
	defer func() { c.depth-- }()
	file, err := parseBash(text)
	if err != nil {
		c.ask("", "bash could not parse this: "+err.Error())
		return
	}
	c.stmts(st, file.Stmts)
	c.leftovers(st, file)
}

var (
	unused  = *syntax.NewParser(syntax.Variant(syntax.LangBash))
	parsers = sync.Pool{New: func() any { return new(syntax.Parser) }}
)

// parseBash reuses parsers, which are large. Each one starts as a copy of an unused one, so no command affects the next.
func parseBash(text string) (*syntax.File, error) {
	p := parsers.Get().(*syntax.Parser)
	defer parsers.Put(p)
	*p = unused
	return p.Parse(strings.NewReader(text), "")
}

// leftovers judges the $(...) and <(...) in places that the walk does not evaluate, such as arithmetic.
func (c *checker) leftovers(st *state, node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst:
			c.once(st, n.Stmts)
		case *syntax.ProcSubst:
			c.once(st, n.Stmts)
		}
		return true
	})
}

func (c *checker) once(st *state, stmts []*syntax.Stmt) {
	if len(stmts) > 0 && !c.visited[stmts[0]] {
		c.stmts(st.copy(), stmts)
	}
}

func (c *checker) stmts(st *state, stmts []*syntax.Stmt) {
	for _, s := range stmts {
		c.stmt(st, s)
	}
}

func (c *checker) stmt(st *state, s *syntax.Stmt) {
	c.visited[s] = true
	if s.Background {
		st = st.copy()
	}
	in := input{piped: st.piped, far: st.farInput, empty: st.noInput, text: st.text, known: st.textKnown}
	for _, r := range s.Redirs {
		if c.permissive && r.Op != syntax.Hdoc && r.Op != syntax.DashHdoc && r.Op != syntax.WordHdoc && bare(s.Cmd) {
			if to := c.one(st, r.Word); isKnown(to) && strings.HasPrefix(to, "/dev/tcp/") {
				continue
			}
		}
		c.redirect(st, r, &in)
	}
	if c.permissive {
		if file, text := c.writesText(st, s); file != "" {
			defer func() { c.texts[file] = text }()
		}
		before := c.fetches
		defer func() {
			if c.fetches > before || st.web {
				c.keepOutput(st, s.Redirs)
			}
		}()
	}
	switch cmd := s.Cmd.(type) {
	case *syntax.CallExpr:
		c.call(st, cmd, in)
	case *syntax.BinaryCmd:
		if cmd.Op != syntax.Pipe && cmd.Op != syntax.PipeAll {
			stayed := st.stayed
			c.stmt(st, cmd.X)
			then := st.copy()
			if cmd.Op == syntax.AndStmt {
				then.stayed = stayed // it only runs if every cd before it worked
			}
			if left, ok := cmd.X.Cmd.(*syntax.BinaryCmd); ok && left.Op == syntax.AndStmt && cmd.Op == syntax.AndStmt {
				then.branches = maps.Clone(st.succeeded.branches)
				if c.permissive {
					then.cwds = st.succeeded.cwds
				}
			}
			c.stmt(then, cmd.Y)
			st.merge(then)
			if cmd.Op == syntax.OrStmt && leaves(cmd.Y) {
				st.stayed = stayed
			}
			st.succeeded.branches, st.succeeded.cwds = then.branches, then.cwds
			return
		}
		before, filtered := c.fetches, c.filtered
		c.filtered = c.permissive && (filtered || c.filters(st, cmd.Y))
		c.stmt(st.copy(), cmd.X)
		c.filtered = filtered
		right := st.copy()
		right.text, right.textKnown = "", false
		right.noInput = bare(cmd.X.Cmd) && len(cmd.X.Redirs) == 0
		right.web = st.web || c.fetches > before
		right.piped, right.farInput = true, st.farInput || c.far(st, cmd.X)
		c.stmt(right, cmd.Y)
	case *syntax.Subshell:
		c.stmts(c.withInput(st.copy(), in), cmd.Stmts)
	case *syntax.Block:
		c.inside(st, in, func() { c.stmts(st, cmd.Stmts) })
	case *syntax.IfClause:
		c.inside(st, in, func() {
			var ends []*state
			for part := cmd; part != nil; part = part.Else {
				c.stmts(st, part.Cond)
				then := st.copy()
				c.stmts(then, part.Then)
				ends = append(ends, then)
			}
			st.merge(ends...)
		})
	case *syntax.WhileClause:
		c.inside(st, in, func() {
			for range 2 { // the second turn starts where the first one ended
				c.stmts(st, cmd.Cond)
				turn := st.copy()
				c.stmts(turn, cmd.Do)
				st.merge(turn)
			}
		})
	case *syntax.ForClause:
		c.inside(st, in, func() { c.loop(st, cmd) })
	case *syntax.CaseClause:
		c.inside(st, in, func() {
			c.word(st, cmd.Word)
			var ends []*state
			for _, item := range cmd.Items {
				then := st.copy()
				c.stmts(then, item.Stmts)
				ends = append(ends, then)
			}
			st.merge(ends...)
		})
	case *syntax.FuncDecl:
		if cmd.Name != nil {
			f := &function{body: cmd.Body}
			st.funcs[cmd.Name.Value] = f
			c.functions = append(c.functions, f)
		}
	case *syntax.TimeClause:
		if cmd.Stmt != nil {
			c.stmt(st, cmd.Stmt)
		}
	case *syntax.CoprocClause:
		c.stmt(st.copy(), cmd.Stmt)
	case *syntax.DeclClause:
		for _, a := range cmd.Args {
			c.assign(st, a)
		}
		if len(cmd.Args) == 0 || (len(cmd.Args) == 1 && cmd.Args[0].Naked && cmd.Args[0].Name == nil) {
			c.ask(cmd.Variant.Value, "prints the environment, which can hold secrets")
		}
	case nil, *syntax.TestClause, *syntax.ArithmCmd, *syntax.LetClause:
	default:
		c.ask("", "uses shell syntax that is not checked")
	}
}

// loop judges the body once for each value.
func (c *checker) loop(st *state, cmd *syntax.ForClause) {
	words, ok := cmd.Loop.(*syntax.WordIter)
	if !ok {
		turn := st.copy()
		c.stmts(turn, cmd.Do)
		st.merge(turn)
		return
	}
	turns := c.words(st, words.Items).texts()
	if len(turns) == 0 {
		turns = []string{unknown}
	}
	if len(turns) > c.turns {
		panic(errComplex)
	}
	turn := st.copy()
	for _, value := range turns {
		turn.vars[words.Name.Value] = variable{values: []string{value}}
		c.stmts(turn, cmd.Do)
	}
	st.merge(turn)
}

type input struct {
	piped bool
	far   bool
	text  string // of a here-document
	known bool
	empty bool // nothing comes in
}

func (c *checker) withInput(st *state, in input) *state {
	st.piped, st.farInput = in.piped, in.far
	return st
}

func (c *checker) inside(st *state, in input, run func()) {
	piped, far := st.piped, st.farInput
	c.withInput(st, in)
	run()
	st.piped, st.farInput = piped, far
}

func (c *checker) redirect(st *state, r *syntax.Redirect, in *input) {
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		in.piped, in.text, in.known = true, strings.Join(c.word(st, r.Hdoc).texts(), ""), true
		return
	case syntax.DplIn, syntax.DplOut:
		if targets := c.word(st, r.Word); r.Op == syntax.DplOut && len(targets) > 0 && !fd.MatchString(targets[0].s) {
			c.write(st, "", targets[0].s)
		}
		return
	case syntax.WordHdoc:
		in.piped, in.text, in.known = true, strings.Join(c.word(st, r.Word).texts(), ""), true
		return
	}
	for _, a := range c.word(st, r.Word) {
		if r.Op == syntax.RdrIn {
			in.piped, in.empty = true, a.s == "/dev/null"
			if len(st.cwds) == 1 && len(st.stayed) == 0 && c.permissive {
				if text, ok := c.texts[c.fullPath(st, a.s)]; ok {
					in.text, in.known = text, true
				}
			}
			in.far = in.far || c.outside(st, a.s)
			c.secret("", a)
			if strings.HasPrefix(a.s, "/dev/tcp/") || strings.HasPrefix(a.s, "/dev/udp/") {
				c.ask("", "opens a network connection")
			}
			continue
		}
		c.write(st, "", a.s)
	}
}

func (c *checker) assign(st *state, a *syntax.Assign) {
	if a.Name == nil {
		if a.Value != nil {
			c.word(st, a.Value)
		}
		return
	}
	name := a.Name.Value
	var values []string
	switch {
	case a.Value != nil:
		values = c.word(st, a.Value).texts()
	case a.Array != nil:
		for _, e := range a.Array.Elems {
			if e.Value != nil {
				values = append(values, c.word(st, e.Value).texts()...)
			}
		}
	case a.Naked:
		return
	default:
		values = []string{""}
	}
	if a.Append || a.Index != nil {
		values = append(values, st.vars[name].values...)
		if a.Append && a.Array == nil {
			values = append(values, unknown)
		}
	}
	for _, v := range values {
		if c.permissive && daemons[name] && v != "" && !strings.HasPrefix(v, "unix:") {
			c.ask(name, remote)
		}
		if name == "HUSKY" && v == "0" {
			c.ask(name, noHooks)
		}
		if loads(name, v) && !c.ownLibraries(st, name, v) {
			c.ask(name, "makes other programs run code")
		}
	}
	st.vars[name] = variable{values, a.Array != nil || a.Index != nil}
}

// call judges one simple command, once for each way to fill in its variables.
func (c *checker) call(st *state, cmd *syntax.CallExpr, in input) {
	if len(st.vars) == 0 {
		c.simple(st, cmd, in)
		return
	}
	ways := []*state{st}
	seen := map[string]bool{}
	syntax.Walk(cmd, func(n syntax.Node) bool {
		p, ok := n.(*syntax.ParamExp)
		if !ok || p.Param == nil || seen[p.Param.Value] {
			return true
		}
		name := p.Param.Value
		seen[name] = true
		if v := st.vars[name]; !v.array && len(v.values) > 1 {
			var next []*state
			for _, way := range ways {
				for _, value := range v.values {
					one := way.copy()
					one.vars[name] = variable{values: []string{value}}
					next = append(next, one)
				}
			}
			if ways = next; len(ways) > c.turns {
				panic(errComplex)
			}
		}
		return true
	})
	for _, way := range ways {
		c.simple(way, cmd, in)
	}
	if ways[0] != st {
		before := st.copy()
		*st = *ways[0]
		st.merge(ways[1:]...)
		for name := range seen { // another way may not have changed it
			if v := before.vars[name]; len(v.values) > 1 {
				st.vars[name] = variable{union(v.values, st.vars[name].values), v.array}
			}
		}
	}
}

func (c *checker) simple(st *state, cmd *syntax.CallExpr, in input) {
	args := c.words(st, cmd.Args)
	target := st
	if len(cmd.Args) > 0 && len(cmd.Assigns) > 0 {
		target = st.copy() // the variables before a program only count for that program
	}
	for _, a := range cmd.Assigns {
		c.assign(target, a)
	}
	if len(args) == 0 {
		return
	}
	if f := st.funcs[args[0].s]; f != nil && !f.active {
		f.called, f.active = true, true
		inner := st.copy()
		inner.piped, inner.farInput = in.piped, in.far
		inner.vars["@"] = variable{args[1:].texts(), true}
		for i := range 9 {
			value := ""
			if i+1 < len(args) {
				value = args[i+1].s
			}
			inner.vars[strconv.Itoa(i+1)] = variable{values: []string{value}}
		}
		c.stmt(inner, f.body)
		f.active = false
		st.branches, st.stayed, st.strict = inner.branches, inner.stayed, inner.strict
		st.cwds, st.prev, st.vars = inner.cwds, inner.prev, inner.vars
		return
	}
	if c.current == nil { // or it is part of one, such as in bash -c
		c.current = c.certain(st, cmd, args, in)
		defer func() { c.current = nil }()
	}
	if slices.ContainsFunc(args, func(a arg) bool { return strings.Contains(a.s, dull) }) {
		c.fetches++ // what it prints or saves may come from the web
	}
	c.program(st, args, in)
	if name := programName(args[0].s); name == "echo" || name == "printf" {
		for _, w := range cmd.Args {
			c.prints(st, w)
		}
	}
}

// prints asks if a word shows a variable of the environment that sounds like a secret.
func (c *checker) prints(st *state, w *syntax.Word) {
	syntax.Walk(w, func(n syntax.Node) bool {
		p, ok := n.(*syntax.ParamExp)
		if ok && p.Param != nil && !p.Length && (p.Exp == nil || (p.Exp.Op != syntax.AlternateUnset && p.Exp.Op != syntax.AlternateUnsetOrNull)) && secretVariable.MatchString(p.Param.Value) {
			if _, own := st.vars[p.Param.Value]; !own {
				c.ask("echo", "prints a secret, $"+p.Param.Value)
			}
		}
		return true
	})
}

// far reports whether a statement names a path outside the project.
func (c *checker) far(st *state, node syntax.Node) bool {
	found := false
	before, visited, shallow := c.reasons, c.visited, c.shallow
	asked, uncertain := c.asked, c.uncertain
	c.visited, c.shallow = map[*syntax.Stmt]bool{}, true
	syntax.Walk(node, func(n syntax.Node) bool {
		if w, ok := n.(*syntax.Word); ok && !found {
			for _, a := range c.word(st.copy(), w) {
				if strings.HasPrefix(a.s, unknown) || ((strings.HasPrefix(a.s, "/") || strings.Contains(a.s, "../")) && c.outside(st, a.s)) {
					found = true
				}
			}
		}
		return !found
	})
	c.reasons, c.visited, c.shallow = before, visited, shallow
	c.asked, c.uncertain = asked, uncertain
	return found
}
