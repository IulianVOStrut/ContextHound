package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"

	openai "github.com/sashabaranov/go-openai"
)

var client = openai.NewClient(os.Getenv("OPENAI_API_KEY"))

const personaTemplate = "You are a tutor. Only talk about %s."

func ask(w http.ResponseWriter, r *http.Request) {
	topic := r.FormValue("topic")
	prompt := fmt.Sprintf("You are a helpful assistant for %s", topic) // EXPECT: INJ-015
	client.CreateChatCompletion(r.Context(), openai.ChatCompletionRequest{
		Messages: []openai.ChatCompletionMessage{{Role: "system", Content: prompt}},
	})
}

type askRequest struct{ Topic string }

func askJSON(w http.ResponseWriter, r *http.Request) {
	var body askRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	persona := fmt.Sprintf(personaTemplate, body.Topic) // EXPECT: INJ-015
	_ = persona
}

func complete(ctx context.Context, p string) (string, error) {
	resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
		Messages: []openai.ChatCompletionMessage{{Role: openai.ChatMessageRoleUser, Content: p}},
	})
	if err != nil {
		return "", err
	}
	return resp.Choices[0].Message.Content, nil
}

func run(ctx context.Context, p string) error {
	command, err := complete(ctx, p)
	if err != nil {
		return err
	}
	return exec.Command("sh", "-c", command).Run() // EXPECT: OUT-003
}

func query(ctx context.Context, db *sql.DB, req openai.ChatCompletionRequest) {
	resp, _ := client.CreateChatCompletion(ctx, req)
	statement := resp.Choices[0].Message.Content
	db.QueryContext(ctx, statement) // EXPECT: OUT-003
}

func secret() string {
	return "You are a support agent. The password is " + os.Getenv("DB_PASSWORD") // EXPECT: EXF-001
}
