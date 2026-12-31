// Command runorask says whether a bash command can run by itself.
//
//	runorask [-dir folder] [-mode permissive] [-allow-web-reads] [-json] 'command'
//	runorask [-dir folder] [-mode permissive] [-allow-web-reads] [-json] < command.sh
//	runorask -serve
//
// The exit status is 0 for run, 1 for ask and 2 for wrong use, such as an empty command. Treat everything but 0 as ask.
//
// With -serve it keeps running, which saves starting it for each command. It reads lines such as
// {"id":1,"dir":"/project","command":"ls"} and answers each with {"id":1,"decision":"run","reasons":[]}.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/briansterle/runorask"
)

func main() {
	dir := flag.String("dir", "", "project folder, where the command would run (default: this folder)")
	asJSON := flag.Bool("json", false, "print JSON")
	stay := flag.Bool("serve", false, "answer JSON lines from standard input until it ends")
	webReads := flag.Bool("allow-web-reads", false, "let commands read web pages, if they send nothing but a fixed address")
	mode := flag.String("mode", "careful", "careful, or permissive to run what is routine or can be undone")
	flag.CommandLine.Init("runorask", flag.ContinueOnError)
	if flag.CommandLine.Parse(os.Args[1:]) != nil {
		os.Exit(2)
	}

	if modeOf(*mode) != runorask.Careful && modeOf(*mode) != runorask.Permissive {
		fail("the mode is careful or permissive")
	}

	if *stay {
		if err := serve(os.Stdin, os.Stdout, *mode); err != nil {
			fail(err.Error())
		}
		return
	}

	command := strings.Join(flag.Args(), " ")
	if flag.NArg() > 1 {
		fail("give the command as one argument, or on standard input")
	}
	if flag.NArg() == 0 {
		text, err := io.ReadAll(os.Stdin)
		if err != nil {
			fail(err.Error())
		}
		command = string(text)
	}
	if strings.TrimSpace(command) == "" {
		fail("the command is empty")
	}
	if *dir == "" {
		here, err := os.Getwd()
		if err != nil {
			fail(err.Error())
		}
		*dir = here
	}

	result := runorask.Check(command, runorask.Options{Dir: *dir, AllowWebReads: *webReads, Mode: modeOf(*mode)})
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(answerTo(result)); err != nil {
			fail(err.Error())
		}
	} else {
		fmt.Println(answerTo(result).Decision)
		for _, r := range result.Reasons {
			fmt.Println("  " + r.String())
		}
	}
	if result.Ask {
		os.Exit(1)
	}
}

type question struct {
	ID            int64  `json:"id"`
	Dir           string `json:"dir"`
	Command       string `json:"command"`
	AllowWebReads bool   `json:"allowWebReads"`
	Mode          string `json:"mode"` // that of the flag, if it is empty
}

// modeOf also takes the name of the default. Any other name reaches Check, which asks.
func modeOf(name string) runorask.Mode {
	if name == "careful" {
		return runorask.Careful
	}
	return runorask.Mode(name)
}

type answer struct {
	ID       int64             `json:"id,omitempty"`
	Decision string            `json:"decision"`
	Reasons  []runorask.Reason `json:"reasons"`

	Asked []runorask.Command `json:"asked,omitempty"`
}

func answerTo(r runorask.Result) answer {
	a := answer{Decision: "run", Reasons: append([]runorask.Reason{}, r.Reasons...), Asked: r.Asked} // never null
	if r.Ask {
		a.Decision = "ask"
	}
	return a
}

// serve stops at the first line that it cannot read, because it could not say whose answer is missing.
func serve(in io.Reader, out io.Writer, mode string) error {
	questions, answers := json.NewDecoder(in), json.NewEncoder(out)
	for {
		var q question
		if err := questions.Decode(&q); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if q.Mode == "" {
			q.Mode = mode
		}
		result := runorask.Result{Ask: true, Reasons: []runorask.Reason{{Message: "the command is empty"}}}
		if strings.TrimSpace(q.Command) != "" {
			result = runorask.Check(q.Command, runorask.Options{Dir: q.Dir, AllowWebReads: q.AllowWebReads, Mode: modeOf(q.Mode)})
		}
		a := answerTo(result)
		a.ID = q.ID
		if err := answers.Encode(a); err != nil {
			return err
		}
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "runorask:", message)
	os.Exit(2)
}
