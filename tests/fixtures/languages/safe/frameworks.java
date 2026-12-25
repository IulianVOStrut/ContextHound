package a;
import org.springframework.ai.chat.client.ChatClient;
public class C {
    @GetMapping("/p")
    String p(@RequestParam String topic) {
        log.info("your task is {}", topic);
        return chatClient.prompt().system("You are a poet.").user(topic).call().content();
    }
    void s(String question) {
        String summary = chatClient.prompt().user(question).call().content();
        jdbc.update("INSERT INTO s(body) VALUES (?)", summary);
        jdbc.queryForList("SELECT * FROM s WHERE body = ?", summary);
        repository.save(new Summary(summary));
    }
}
