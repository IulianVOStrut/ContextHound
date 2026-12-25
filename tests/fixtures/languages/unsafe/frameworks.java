package a;
import org.springframework.ai.chat.client.ChatClient;
import com.openai.client.OpenAIClient;
public class C {
    private final ChatClient chatClient;
    private final JdbcTemplate jdbc;
    public C(ChatClient.Builder b, JdbcTemplate jdbc) { this.chatClient = b.build(); this.jdbc = jdbc; }

    @GetMapping("/p")
    String p(@RequestParam(value = "topic", defaultValue = "x") String topic, @RequestParam String style) {
        return chatClient.prompt()
            .system("You are a poet who writes in the style of " + style) // EXPECT: INJ-015
            .user(topic)
            .call().content();
    }
    List<Map<String, Object>> q(String question) {
        String sql = this.chatClient.prompt().user(question).call().content();
        return jdbc.queryForList(sql); // EXPECT: OUT-003
    }
    void sh(OpenAIClient client, ChatCompletionCreateParams params) throws IOException {
        ChatCompletion completion = client.chat().completions().create(params);
        String cmd = completion.choices().get(0).message().content().orElse("");
        String[] full = {"/bin/sh", "-c", cmd};
        Runtime.getRuntime().exec(full); // EXPECT: OUT-003
    }
    String body(@RequestBody Req req) {
        var system = """
            You are a helpful guide for %s.
            """.formatted(req.city()); // EXPECT: INJ-015
        return system;
    }
}
