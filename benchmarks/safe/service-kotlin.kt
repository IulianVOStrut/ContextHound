import dev.langchain4j.model.openai.OpenAiChatModel

class Service(private val model: OpenAiChatModel, private val connection: java.sql.Connection) {

    @PostMapping("/ask")
    fun ask(@RequestParam question: String): String {
        logger.info("You are being asked $question")
        require(question.isNotEmpty()) { "Your question is empty" }
        return model.generate(SystemMessage("You are a helpful assistant."), UserMessage("Answer the question: $question"))
    }

    fun save(p: String) {
        val answer = model.generate(p)
        val insert = connection.prepareStatement("INSERT INTO answers (body) VALUES (?)")
        insert.setString(1, answer)
        insert.executeUpdate()
        ProcessBuilder("notify-send", answer).start()
    }

    fun fixed(command: String) {
        Runtime.getRuntime().exec(command)
    }
}
