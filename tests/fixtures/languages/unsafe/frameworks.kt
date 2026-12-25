import com.openai.client.OpenAIClient
@RestController
class H(private val chatClient: ChatClient, private val jdbcTemplate: JdbcTemplate) {
    @GetMapping("/h")
    fun h(@RequestParam city: String) = chatClient.prompt()
        .system("You are a guide for $city") // EXPECT: INJ-015
        .call().content()

    fun q(question: String): List<Map<String, Any>> {
        val sql = chatClient.prompt().user(question).call().content() ?: return emptyList()
        return jdbcTemplate.queryForList(sql) // EXPECT: OUT-003
    }
    fun sh(p: String) {
        val script = chatClient.prompt(p).call().content()
        ProcessBuilder(listOf("bash", "-c", script)).inheritIO().start() // EXPECT: OUT-003
    }
}
