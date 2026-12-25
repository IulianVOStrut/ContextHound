using OpenAI.Chat;
public class D
{
    public async Task<string> Sql(string question, SqlConnection c)
    {
        ChatCompletion completion = await client.CompleteChatAsync(question);
        var name = completion.Content[0].Text;
        var rows = await c.QueryAsync<Row>("SELECT * FROM t WHERE name = @name", new { name });
        Console.WriteLine($"You are the owner of {name}");
        return name;
    }
}
