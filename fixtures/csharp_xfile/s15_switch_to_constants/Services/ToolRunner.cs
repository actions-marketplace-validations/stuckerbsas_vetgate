using System.Diagnostics;

namespace Shop.Services;

public interface IToolRunner
{
    void Run(string kind);
}

public class ToolRunner : IToolRunner
{
    public void Run(string kind)
    {
        var command = kind switch
        {
            "cleanup" => "/usr/local/bin/cleanup.sh",
            "reindex" => "/usr/local/bin/reindex.sh",
            _ => throw new ArgumentException("unknown tool")
        };
        Process.Start(command);
    }
}
