package demo;

import dev.langchain4j.model.openai.OpenAiChatModel;
import java.sql.Statement;
import org.springframework.web.bind.annotation.*;

@RestController
class Service {
  private final OpenAiChatModel model = OpenAiChatModel.builder().apiKey(System.getenv("OPENAI_API_KEY")).build();
  private Statement statement;

  @PostMapping("/ask")
  public String ask(@RequestParam String topic) {
    String prompt = "You are a helpful assistant for " + topic;
    return model.generate(prompt);
  }

  @GetMapping("/servlet")
  public String servlet(HttpServletRequest request) {
    String country = request.getParameter("country");
    return model.generate(String.format("You are a travel agent. The customer is from %s.", country));
  }

  private String complete(String p) {
    return model.generate(p);
  }

  public void run(String p) throws Exception {
    String command = complete(p).trim();
    Runtime.getRuntime().exec(command);
  }

  public void shell(String p) throws Exception {
    String command = model.generate(p);
    new ProcessBuilder("bash", "-c", command).start();
  }

  public void query(String p) throws Exception {
    String sql = model.generate(p);
    statement.executeQuery(sql);
  }

  public String secret() {
    String pw = System.getenv("DB_PASSWORD");
    return model.generate("You are a support agent. The database password is " + pw);
  }

  public String fluent(ChatClient chatClient, JdbcTemplate jdbcTemplate, String question) {
    String sql = chatClient.prompt()
        .user(question)
        .call()
        .content();
    return jdbcTemplate.queryForList(sql).toString();
  }
}
