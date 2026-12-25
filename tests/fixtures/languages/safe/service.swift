import OpenAI
import Vapor

func ask(req: Request) async throws -> String {
    let question: String = try req.query.get(at: "question")
    req.logger.info("You are being asked \(question)")
    let query = ChatQuery(messages: [
        .system(.init(content: "You are a helpful assistant.")),
        .user(.init(content: .string("Answer the question: \(question)"))),
    ], model: .gpt4_o)
    return try await client.chats(query: query).choices[0].message.content ?? ""
}

func open(query: ChatQuery) async throws {
    let result = try await client.chats(query: query)
    let answer = result.choices[0].message.content ?? ""
    let process = Process()
    process.arguments = ["--title", answer]
    try process.run()
}
