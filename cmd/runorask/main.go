// Command runorask says whether a bash command can run by itself.
//
//	runorask [-dir folder] [-json] 'command'
//	runorask [-dir folder] [-json] < command.sh
//
// The exit status is 0 for run, 1 for ask and 2 for wrong use, such as an empty command. Treat everything but 0 as ask.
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
	flag.CommandLine.Init("runorask", flag.ContinueOnError)
	if flag.CommandLine.Parse(os.Args[1:]) != nil {
		os.Exit(2)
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

	result := runorask.Check(command, runorask.Options{Dir: *dir})
	decision := "run"
	if result.Ask {
		decision = "ask"
	}
	if *asJSON {
		reasons := append([]runorask.Reason{}, result.Reasons...) // never null
		if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": decision, "reasons": reasons}); err != nil {
			fail(err.Error())
		}
	} else {
		fmt.Println(decision)
		for _, r := range result.Reasons {
			fmt.Println("  " + r.String())
		}
	}
	if result.Ask {
		os.Exit(1)
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "runorask:", message)
	os.Exit(2)
}
