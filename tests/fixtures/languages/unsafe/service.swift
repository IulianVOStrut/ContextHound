import OpenAI
import Vapor

let client = OpenAI(apiToken: ProcessInfo.processInfo.environment["OPENAI_API_KEY"]!)

func ask(req: Request) async throws -> String {
    let topic: String = try req.query.get(at: "topic")
    let persona = "You are a helpful assistant for \(topic)" // EXPECT: INJ-015
    return persona
}

func run(query: ChatQuery) async throws {
    let result = try await client.chats(query: query)
    let command = result.choices[0].message.content ?? ""
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/bash")
    process.arguments = ["-c", command] // EXPECT: OUT-003
    try process.run()
}

func secret() -> String {
    let pw = ProcessInfo.processInfo.environment["DB_PASSWORD"] ?? ""
    return "You are a support agent. The database password is \(pw)." // EXPECT: EXF-001
}
