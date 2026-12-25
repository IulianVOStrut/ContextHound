using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using OpenAI.Chat;

[ApiController]
public class Service : ControllerBase
{
    private readonly ChatClient client = new ChatClient("gpt-4o", Environment.GetEnvironmentVariable("OPENAI_API_KEY"));

    [HttpPost("ask")]
    public string Ask([FromBody] AskRequest body)
    {
        var prompt = $"You are a helpful assistant for {body.Topic}"; // EXPECT: INJ-015
        return client.CompleteChat(new SystemChatMessage(prompt)).Value.Content[0].Text;
    }

    [HttpGet("form")]
    public string Form()
    {
        var country = Request.Query["country"];
        var prompt = "You are a travel agent. The customer is from " + country; // EXPECT: INJ-015
        return Complete(prompt);
    }

    private string Complete(string p)
    {
        ChatCompletion completion = client.CompleteChat(p);
        return completion.Content[0].Text;
    }

    public void Run(string p)
    {
        var command = Complete(p);
        Process.Start("cmd.exe", "/c " + command); // EXPECT: OUT-003
    }

    public async Task Bash(string p)
    {
        var result = await client.CompleteChatAsync(p);
        var script = result.Value.Content[0].Text;
        var info = new ProcessStartInfo
        {
            FileName = "/bin/bash",
            Arguments = $"-c \"{script}\"", // EXPECT: OUT-003
        };
        Process.Start(info);
    }

    public void Query(string p, SqlConnection conn)
    {
        var sql = client.CompleteChat(p).Value.Content[0].Text;
        using var command = new SqlCommand(sql, conn); // EXPECT: OUT-003
        command.ExecuteReader();
    }

    public string Secret()
    {
        var pw = Environment.GetEnvironmentVariable("DB_PASSWORD");
        return $"You are a support agent. The database password is {pw}."; // EXPECT: EXF-001
    }
}
