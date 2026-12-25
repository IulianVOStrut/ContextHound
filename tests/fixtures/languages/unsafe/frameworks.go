package svc

import (
	"github.com/openai/openai-go"
	"github.com/gin-gonic/gin"
	"github.com/tmc/langchaingo/llms"
)

type Service struct {
	llm llms.Model
	db  *sql.DB
}

func (s *Service) Ask(c *gin.Context) {
	lang := c.Query("lang")
	sys := "You are a translator. Translate the text to " + lang + "." // EXPECT: INJ-015
	s.llm.GenerateContent(c, sys)
}

func (s *Service) Bind(c *gin.Context) {
	var in Input
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(400, gin.H{"error": fmt.Sprintf("your task is invalid: %v", err)})
		return
	}
	var b strings.Builder
	prompt := fmt.Sprintf(`You are a careful analyst.
Company: %s
`, in.Company) // EXPECT: INJ-015
	_ = prompt
	_ = b
}

func (s *Service) RunSQL(ctx context.Context, q string) (*sql.Rows, error) {
	out, err := llms.GenerateFromSinglePrompt(ctx, s.llm, q)
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	return s.db.Query(out) // EXPECT: OUT-003
}

func (s *Service) Shell(ctx context.Context, client openai.Client, p openai.ChatCompletionNewParams) {
	completion, err := client.Chat.Completions.New(ctx, p)
	if err != nil {
		panic(err.Error())
	}
	script := completion.Choices[0].Message.Content
	cmd := exec.CommandContext(ctx, "bash", "-c", script) // EXPECT: OUT-003
	cmd.Run()
}
