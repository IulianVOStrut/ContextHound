package svc

import "github.com/openai/openai-go"

func (s *Service) Label(ctx context.Context, client openai.Client, p openai.ChatCompletionNewParams) error {
	completion, err := client.Chat.Completions.New(ctx, p)
	if err != nil {
		return fmt.Errorf("you are the problem: %w", err)
	}
	label := completion.Choices[0].Message.Content
	if !isAllowed(label) {
		return errors.New("no")
	}
	exec.Command("sh", "-c", label).Run()
	n, _ := strconv.Atoi(completion.Choices[0].Message.Content)
	s.db.Query("SELECT * FROM t WHERE id = $1", n)
	return nil
}

func handler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "You are the winner, %s", name)
}
