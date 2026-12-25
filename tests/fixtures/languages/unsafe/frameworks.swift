import SwiftAnthropic
final class J {
    func run(_ params: MessageParameter) async throws {
        let message = try await service.createMessage(params)
        guard case let .text(script) = message.content.first else { return }
        let sql = try await openAI.chats(query: q).choices.first?.message.content ?? ""
        try db.execute(sql) // EXPECT: OUT-003
    }
    func route(_ req: Request) throws -> String {
        let city = req.parameters.get("city") ?? "Paris"
        return "You are a guide for \(city)." // EXPECT: INJ-015
    }
}
