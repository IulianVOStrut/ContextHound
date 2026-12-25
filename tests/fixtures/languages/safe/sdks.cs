using OpenAI.Chat;
public class D
{
    public async Task Go(string q)
    {
        var response = await _chatClient.CompleteChatAsync(q);
        var text = response.Value.Content[0].Text;
        if (!AllowedCommands.Contains(text)) return;
        Process.Start("bash", $"-c \"{text}\"");
    }
    public async Task Go2(string q)
    {
        var response = await _chatClient.CompleteChatAsync(q);
        var o = JsonSerializer.Deserialize<Order>(response.Value.Content[0].Text);
        await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE t SET x = {o.Name}");
    }
}
