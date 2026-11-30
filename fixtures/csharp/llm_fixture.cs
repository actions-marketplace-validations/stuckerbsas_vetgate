// FIXTURE-RULES: LLM_OUTPUT_TO_SINK
using System.Diagnostics;
using Microsoft.AspNetCore.Html;
using Microsoft.EntityFrameworkCore;
using OpenAI.Chat;

namespace Fixtures.Llm
{
    public class Assistant
    {
        private readonly ChatClient _chat;
        private readonly AppDb _db;

        public async Task<int> RunReport(string question)
        {
            ChatCompletion completion = await _chat.CompleteChatAsync($"SQL for: {question}");
            var sql = completion.Content[0].Text;
            return await _db.Database.ExecuteSqlRawAsync(sql); // EXPECT: LLM_OUTPUT_TO_SINK
        }

        public async Task<HtmlString> Render(string prompt)
        {
            var reply = await _chat.CompleteChatAsync(prompt);
            var html = reply.Value.Content[0].Text;
            return new HtmlString(html); // EXPECT: LLM_OUTPUT_TO_SINK
        }

        public async Task Fix(string issue)
        {
            var answer = await _kernel.InvokePromptAsync($"Shell command to fix {issue}");
            Process.Start("bash", "-c " + answer); // EXPECT: LLM_OUTPUT_TO_SINK
        }

        // ---- safe
        public async Task<string> Summarize(string text)
        {
            var reply = await _chat.CompleteChatAsync(text);
            var summary = reply.Value.Content[0].Text;
            await _db.Database.ExecuteSqlInterpolatedAsync($"INSERT INTO Notes(Text) VALUES ({summary})");
            await _conn.ExecuteAsync("INSERT INTO Notes(Text) VALUES (@Text)", new { Text = summary });
            return summary;
        }
    }
}
