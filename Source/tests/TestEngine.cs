using System;
using System.IO;
using System.Linq;
using System.Threading;
using StringExtractor;

public static class TestEngine
{
    public static int Main(string[] args)
    {
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        if (args.Length != 1) return 2;
        if (args[0] == "--cancel")
        {
            CancellationTokenSource cancellation = new CancellationTokenSource();
            cancellation.Cancel();
            try { Analyzer.Analyze(typeof(TestEngine).Assembly.Location, cancellation.Token, null); return 1; }
            catch (OperationCanceledException) { Console.WriteLine("CANCELLED"); return 0; }
        }
        AnalysisResult result = Analyzer.Analyze(args[0], CancellationToken.None, null);
        Console.WriteLine("NAME=" + result.Name);
        Console.WriteLine("SIZE=" + result.Size);
        Console.WriteLine("MD5=" + result.Md5);
        Console.WriteLine("SHA1=" + result.Sha1);
        Console.WriteLine("SHA256=" + result.Sha256);
        Console.WriteLine("DPS=" + result.Pe.Dps);
        Console.WriteLine("PCASVC=" + result.Pe.PcaSvc);
        Console.WriteLine("VALID=" + result.Pe.Valid);
        Console.WriteLine("NOTE=" + result.Pe.Note);
        Console.WriteLine("LIMIT=" + result.HintsLimited);
        foreach (FileHint hint in result.Hints) Console.WriteLine("HINT=" + hint.Offset + "\t" + hint.Encoding + "\t" + hint.Value);
        foreach (FileHint hint in result.Hints) Console.WriteLine("REL=" + hint.Value + "\t" + hint.Relation + "\t" + hint.Functions);
        string[] lines = result.Export().Split(new string[] { Environment.NewLine }, StringSplitOptions.None);
        string[] labels = { "Name:", "Size:", "MD5:", "DPS:", "PCASVC:", "Sha1:", "Sha256:" };
        for (int i = 0; i < labels.Length; i++) if (!lines[i].StartsWith(labels[i])) throw new Exception("Incorrect export order.");
        return 0;
    }
}
