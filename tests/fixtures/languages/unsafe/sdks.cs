using Anthropic.SDK;
public class D
{
    [HttpPost]
    public async Task<IActionResult> Post([FromBody] ChatRequest req, [FromServices] AppDb db)
    {
        var messages = new List<ChatMessage>
        {
            new SystemChatMessage($"You are {req.Persona}, a helpful assistant"), // EXPECT: INJ-015
            new UserChatMessage(req.Text),
        };
        var response = await _chatClient.CompleteChatAsync(messages);
        string sql = response.Value.Content[0].Text.Trim();
        await db.Database.ExecuteSqlRawAsync(sql); // EXPECT: OUT-003
        var p = new Process();
        p.StartInfo.FileName = "/bin/sh";
        p.StartInfo.Arguments = "-c \"" + sql + "\""; // EXPECT: OUT-003
        p.Start();
        return Ok();
    }
}
