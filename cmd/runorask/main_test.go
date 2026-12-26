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
		json.NewEncoder(&in).Encode(question{int64(i + 1), "/srv/me/project", c})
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
	if err := serve(strings.NewReader(`{"id":1,"command":"ls"} nonsense`), &out); err == nil {
		t.Error("a line that is no JSON gives no error")
	}
}
