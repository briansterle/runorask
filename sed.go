package runorask

import "strings"

func (p *call) sed() {
	var scripts, files []string
	inPlace, given := false, false
	args := p.args.texts()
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
			files = append(files, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "--in-place"):
			inPlace = true
		case strings.HasPrefix(a, "--expression="):
			scripts, given = append(scripts, a[len("--expression="):]), true
		case a == "--expression":
			scripts, given = append(scripts, next()), true
		case strings.HasPrefix(a, "--file"):
			if given = true; a == "--file" {
				next()
			}
		case strings.HasPrefix(a, "--") || a == "-" || !strings.HasPrefix(a, "-"):
			if !strings.HasPrefix(a, "--") {
				files = append(files, a)
			}
		default:
			for j := 1; j < len(a); j++ {
				switch rest := a[j+1:]; a[j] {
				case 'e':
					if given = true; rest == "" {
						rest = next()
					}
					scripts = append(scripts, rest)
					j = len(a)
				case 'f':
					if given = true; rest == "" {
						next()
					}
					j = len(a)
				case 'l':
					j = len(a)
				case 'i', 'I':
					inPlace = true
					// BSD sed takes the suffix from the next word. GNU sed does not.
					if rest == "" && i+1 < len(args) && (args[i+1] == "" || (strings.HasPrefix(args[i+1], ".") && !strings.ContainsAny(args[i+1], " /"))) {
						i++
					}
					j = len(a)
				}
			}
		}
	}
	if !given && len(files) > 0 {
		scripts, files = append(scripts, files[0]), files[1:]
	}
	for _, s := range scripts {
		// Versions of sed differ on [/], so both ways to read it count.
		s = strings.NewReplacer(unknown, "1", listed, "1").Replace(s)
		written, shown, runs, ok := scanSed(s, true)
		if written2, shown2, runs2, ok2 := scanSed(s, false); ok2 {
			written, shown, runs, ok = append(written, written2...), append(shown, shown2...), (runs && ok) || runs2, true
		}
		for _, f := range shown {
			p.secret(p.name, arg{s: f})
		}
		if runs {
			p.why("runs other programs")
		}
		if !ok {
			p.why("has a script that this check cannot read")
		}
		for _, f := range written {
			p.writes(f)
		}
	}
	if inPlace {
		for _, f := range files {
			p.writes(f)
		}
	}
}

// scanSed finds the files that a sed script writes, and whether it starts programs.
// shown are the files that it reads. With sets, a [...] can hold the character that ends an expression.
func scanSed(s string, sets bool) (files, shown []string, runs, ok bool) {
	i := 0
	skip := func(set string) {
		for i < len(s) && strings.IndexByte(set, s[i]) >= 0 {
			i++
		}
	}
	line := func() string {
		from := i
		for i < len(s) && s[i] != '\n' {
			i++
		}
		return strings.TrimSpace(s[from:i])
	}
	until := func(end byte) bool { // moves past the next end that is not escaped
		for ; i < len(s); i++ {
			if s[i] == '\\' {
				i++
			} else if s[i] == '[' && sets {
				if close := strings.IndexByte(s[min(i+2, len(s)):], ']'); close >= 0 {
					i += 2 + close
				}
			} else if s[i] == end {
				i++
				return true
			}
		}
		return false
	}
	address := func() bool {
		switch {
		case i >= len(s):
		case s[i] == '/':
			i++
			if !until('/') {
				return false
			}
			skip("IM")
		case s[i] == '\\' && i+1 < len(s):
			end := s[i+1]
			i += 2
			if !until(end) {
				return false
			}
			skip("IM")
		default:
			skip("0123456789$~+")
		}
		return true
	}
	for {
		skip(" \t\n;}")
		if i >= len(s) {
			return files, shown, runs, true
		}
		if s[i] == '#' {
			line()
			continue
		}
		if !address() {
			return files, shown, runs, false
		}
		skip(" \t")
		if i < len(s) && s[i] == ',' {
			i++
			skip(" \t")
			if !address() {
				return files, shown, runs, false
			}
		}
		skip(" \t!")
		if i >= len(s) {
			return files, shown, runs, false
		}
		cmd := s[i]
		i++
		switch cmd {
		case '{', '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
		case 'q', 'Q', 'l', 'L':
			skip(" 0123456789")
		case 'a', 'i', 'c':
			for {
				text := line()
				if !strings.HasSuffix(text, `\`) || i >= len(s) {
					break
				}
				i++
			}
		case ':', 'b', 't', 'T':
			for i < len(s) && s[i] != '\n' && s[i] != ';' && s[i] != '}' {
				i++
			}
		case 'r', 'R':
			shown = append(shown, line())
		case 'w', 'W':
			files = append(files, line())
		case 'e':
			return files, shown, true, true
		case 's', 'y':
			if i >= len(s) {
				return files, shown, runs, false
			}
			end := s[i]
			i++
			if !until(end) || !until(end) {
				return files, shown, runs, false
			}
		flags:
			for i < len(s) {
				switch s[i] {
				case 'e':
					runs = true
				case 'w':
					i++
					files = append(files, line())
					break flags
				case 'g', 'p', 'i', 'I', 'm', 'M', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				default:
					break flags
				}
				i++
			}
		default:
			return files, shown, runs, false
		}
	}
}
