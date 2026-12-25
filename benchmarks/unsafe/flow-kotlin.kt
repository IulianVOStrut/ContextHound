import com.aallam.openai.client.OpenAI
import dev.langchain4j.model.openai.OpenAiChatModel

class Service(private val model: OpenAiChatModel, private val statement: java.sql.Statement) {

    @PostMapping("/ask")
    fun ask(@RequestParam topic: String): String {
        val prompt = "You are a helpful assistant for $topic"
        return model.generate(prompt)
    }

    fun ktor(call: ApplicationCall): String {
        val country = call.request.queryParameters["country"]
        return "You are a travel agent. The customer is from ${country}."
    }

    private fun complete(p: String): String {
        return model.generate(p)
    }

    fun run(p: String) {
        val command = complete(p).trim()
        Runtime.getRuntime().exec(command)
    }

    fun query(p: String) {
        val sql = model.generate(p)
        statement.executeQuery(sql)
    }

    fun secret(): String {
        val pw = System.getenv("DB_PASSWORD")
        return "You are a support agent. The database password is $pw."
    }
}
