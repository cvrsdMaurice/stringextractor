using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using StringExtractor;

public static class ValidateUi
{
    [STAThread]
    public static int Main(string[] args)
    {
        Application app = new Application();
        Window window;
        using (FileStream stream = File.OpenRead(args[0])) window = (Window)XamlReader.Load(stream);
        new MainUi(window, null);
        Grid rows = (Grid)window.FindName("ValueRows");
        if (rows.Children.Count != 7) throw new Exception("Expected seven result rows");
        string[] labels = { "Name", "Size", "MD5", "DPS", "PCASVC", "Sha1", "Sha256" };
        for (int i = 0; i < labels.Length; i++)
        {
            Grid row = (Grid)((Border)rows.Children[i]).Child;
            if (((TextBlock)row.Children[0]).Text != labels[i]) throw new Exception("Incorrect order");
            if (((Button)row.Children[2]).IsEnabled) throw new Exception("Empty values must not be copied");
        }
        Grid root = (Grid)window.Content;
        root.Measure(new Size(1080, 800));
        root.Arrange(new Rect(0, 0, 1080, 800));
        root.UpdateLayout();
        string[] fullFunctions = Enumerable.Range(1, 120).Select(i => "ImportedFunction" + i.ToString("D3")).ToArray();
        FileHint normal = new FileHint { Value = "example-library.dll", Encoding = "PE import", Offset = 1234, Relation = "DLL import", Functions = "ImportedFunction001, ImportedFunction002, ImportedFunction003 +117", Details = "Imported functions:\n" + String.Join("\n", fullFunctions) };
        FileHint delayed = new FileHint { Value = "example-library.dll", Encoding = "PE import", Offset = 4321, Relation = "Delay-loaded DLL import", Functions = "LoadLater", Details = "Imported functions:\nLoadLater" };
        ReferenceDetailsWindow details = new ReferenceDetailsWindow(window, "test-program.exe", normal, new[] { normal, delayed });
        if (details.ReferenceCount != 2 || !details.FullReport.Contains("Delay-loaded DLL import") || !details.FullReport.Contains("LoadLater")) throw new Exception("Missing related reference");
        if (!details.FullReport.Contains("test-program.exe") || !details.FullReport.Contains("example-library.dll")) throw new Exception("Missing file context");
        foreach (string function in fullFunctions) if (!details.DetailText.Text.Contains(function)) throw new Exception("Truncated function: " + function);
        if (!details.DetailText.IsReadOnly || details.DetailText.VerticalScrollBarVisibility != ScrollBarVisibility.Auto || details.DetailText.TextWrapping != TextWrapping.Wrap) throw new Exception("Details must be readable and scrollable");
        if (details.DetailText.Text != details.FullReport) throw new Exception("Copy report and visible details differ");
        Grid detailsRoot = (Grid)details.Content;
        detailsRoot.Measure(new Size(768, 568));
        detailsRoot.Arrange(new Rect(0, 0, 768, 568));
        detailsRoot.UpdateLayout();
        ListBox list = (ListBox)window.FindName("HintList");
        Grid template = (Grid)list.ItemTemplate.LoadContent();
        template.DataContext = normal;
        template.Measure(new Size(900, 60));
        template.Arrange(new Rect(0, 0, 900, 60));
        template.UpdateLayout();
        Button open = template.Children.OfType<Button>().Single(b => (b.Content as string) == "Open details");
        if (!Object.ReferenceEquals(open.Tag, normal)) throw new Exception("Detail button must refer to the displayed row");
        Button copy = template.Children.OfType<Button>().Single(b => b.Tag is string);
        if ((string)copy.Tag != normal.Value) throw new Exception("Copy button changed its meaning");
        FileHint plain = new FileHint { Value = @"C:\test\" + new string('x', 350) + "\favorites.cfg", Encoding = "UTF-16 LE", Offset = 42 };
        ReferenceDetailsWindow longPath = new ReferenceDetailsWindow(window, "test.exe", plain, new FileHint[0]);
        if (longPath.ReferenceText.Text != plain.Value || longPath.ReferenceCount != 1) throw new Exception("Long/plain references must retain their entire content");
        if (File.ReadAllText(args[0]).Contains("LOKAL &amp; OFFLINE") || !File.ReadAllText(args[0]).Contains("Text=\"local\"")) throw new Exception("Badge text is incorrect");
        if (args.Length > 1)
        {
            Directory.CreateDirectory(args[1]);
            SaveImage(root, 1080, 800, Path.Combine(args[1], "main-window.png"));
            SaveImage(detailsRoot, 768, 568, Path.Combine(args[1], "reference-details.png"));
            SaveImage(template, 900, 60, Path.Combine(args[1], "reference-row.png"));
        }
        Console.WriteLine("PASS: XAML, seven values in order, local badge, detail button binding and unchanged copy action.");
        Console.WriteLine("PASS: 120 functions, multiple relations, file context and long references preserved in scrollable details.");
        return 0;
    }

    private static void SaveImage(FrameworkElement element, int width, int height, string path)
    {
        RenderTargetBitmap bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(element);
        PngBitmapEncoder encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using (FileStream stream = File.Create(path)) encoder.Save(stream);
    }
}
