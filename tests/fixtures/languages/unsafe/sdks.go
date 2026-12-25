package main

import "github.com/anthropics/anthropic-sdk-go"

func (a *App) chat(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	persona := q.Get("persona")
	var sb strings.Builder
	sb.WriteString("hello")
	system := []anthropic.TextBlockParam{{Text: "You are " + "a " + persona}} // EXPECT: INJ-015
	msg, err := a.client.Messages.New(r.Context(), anthropic.MessageNewParams{System: system})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	for _, block := range msg.Content {
		out, _ := exec.Command("/bin/bash", "-c", block.Text).Output() // EXPECT: OUT-003
		w.Write(out)
	}
	if _, err := a.db.ExecContext(r.Context(), msg.Content[0].Text); err != nil { // EXPECT: OUT-003
		return
	}
}
