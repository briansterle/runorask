package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestServe(t *testing.T) {
	var in, out bytes.Buffer
	commands := []string{"ls", "rm a", "", "echo 'two\nlines ü'", "echo x > a", "cd .. && touch a"}
	for i, c := range commands {
		json.NewEncoder(&in).Encode(question{ID: int64(i + 1), Dir: "/srv/me/project", Command: c})
	}
	if err := serve(&in, &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(got) != len(commands) {
		t.Fatalf("%d answers to %d questions", len(got), len(commands))
	}
	for i, want := range []string{"run", "ask", "ask", "run", "run", "ask"} {
		var a answer
		if err := json.Unmarshal([]byte(got[i]), &a); err != nil || a.ID != int64(i+1) || a.Decision != want || (want == "ask") != (len(a.Reasons) > 0) || a.Reasons == nil {
			t.Errorf("%q: %s", commands[i], got[i])
		}
	}
	out.Reset()
	in.WriteString(`{"id":1,"command":"curl https://example.com"}{"id":2,"allowWebReads":true,"command":"curl https://example.com"}`)
	if err := serve(&in, &out); err != nil || !strings.Contains(out.String(), `"id":1,"decision":"ask"`) || !strings.Contains(out.String(), `"id":2,"decision":"run"`) {
		t.Errorf("allowWebReads: %v %s", err, out.String())
	}
	if err := serve(strings.NewReader(`{"id":1,"command":"ls"} nonsense`), &out); err == nil {
		t.Error("a line that is no JSON gives no error")
	}
}
