using Microsoft.SemanticKernel;
using Azure.AI.OpenAI;
namespace App;
public class D(Kernel kernel, AppDb db)
{
    app.MapPost("/ask", async (HttpRequest request) =>
    {
        var form = await request.ReadFormAsync();
        var city = form["city"];
        var system = $"""
            You are a guide for {city}. // EXPECT: INJ-015
            """;
        return system;
    });
    public async Task<string> Sql(string question)
    {
        var result = await kernel.InvokePromptAsync($"Write SQL for {question}");
        var sql = result.GetValue<string>()!;
        return db.Orders.FromSqlRaw(sql).ToString(); // EXPECT: OUT-003
    }
    public async Task Run(IChatCompletionService chat, ChatHistory h)
    {
        var msg = await chat.GetChatMessageContentAsync(h);
        var psi = new ProcessStartInfo("powershell.exe", $"-Command {msg.Content}"); // EXPECT: OUT-003
        Process.Start(psi);
    }
    [HttpGet]
    public string Get([FromQuery] string mood) => Prompt("You are a " + mood + " assistant."); // EXPECT: INJ-015
}
