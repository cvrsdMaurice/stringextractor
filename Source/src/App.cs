using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

[assembly: AssemblyTitle("String Extractor EN")]
[assembly: AssemblyDescription("Local file and PE string extractor")]
[assembly: AssemblyCompany("cvrsd.maurice")]
[assembly: AssemblyProduct("String Extractor EN")]
[assembly: AssemblyCopyright("(c) cvrsd.maurice, all rights reserved")]
[assembly: AssemblyVersion("1.1.1.0")]

namespace StringExtractor
{
    public sealed class MainUi
    {
        private readonly Window window;
        private readonly TextBox[] values = new TextBox[7];
        private readonly Button[] copies = new Button[7];
        private readonly string[] labels = { "Name", "Size", "MD5", "DPS", "PCASVC", "Sha1", "Sha256" };
        private AnalysisResult result;
        private CancellationTokenSource cancellation;
        private int generation;
        private List<FileHint> visibleHints = new List<FileHint>();

        private T Find<T>(string name) where T : class { return window.FindName(name) as T; }
        private static Brush Brush(string hex) { return (Brush)new BrushConverter().ConvertFromString(hex); }

        public MainUi(Window window, string initialFile)
        {
            this.window = window;
            Grid rows = Find<Grid>("ValueRows");
            for (int i = 0; i < labels.Length; i++)
            {
                int index = i;
                rows.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
                Border line = new Border { BorderBrush = Brush("#263141"), BorderThickness = new Thickness(0, 0, 0, i == 6 ? 0 : 1) };
                Grid row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(42) });
                TextBlock label = new TextBlock { Text = labels[i], Foreground = Brush("#A6B6CB"), FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
                row.Children.Add(label);
                TextBox value = new TextBox { Text = "—", IsReadOnly = true, BorderThickness = new Thickness(0), Background = Brushes.Transparent, Foreground = Brush("#E3EDF7"), FontFamily = new FontFamily("Consolas"), FontSize = 14, VerticalContentAlignment = VerticalAlignment.Center, VerticalAlignment = VerticalAlignment.Stretch, TextWrapping = TextWrapping.Wrap, Padding = new Thickness(2, 0, 10, 0), SelectionBrush = Brush("#397965") };
                value.SetValue(AutomationProperties.NameProperty, labels[i]);
                Grid.SetColumn(value, 1);
                row.Children.Add(value);
                Button copy = new Button { Style = (Style)window.Resources["CopyButton"], IsEnabled = false, ToolTip = "Copy " + labels[i] };
                copy.SetValue(AutomationProperties.NameProperty, "Copy " + labels[i]);
                copy.Click += delegate { if (result != null) Copy(result.Values()[index], labels[index]); };
                Grid.SetColumn(copy, 2);
                row.Children.Add(copy);
                line.Child = row;
                Grid.SetRow(line, i);
                rows.Children.Add(line);
                values[i] = value;
                copies[i] = copy;
            }
            Find<Button>("ChooseFile").Click += delegate { Choose(); };
            Find<Button>("CancelAnalysis").Click += delegate { if (cancellation != null) cancellation.Cancel(); };
            Find<Button>("CopyAll").Click += delegate { CopyAll(); };
            Find<Button>("CopyHints").Click += delegate { if (visibleHints.Count > 0) Copy(String.Join(Environment.NewLine, visibleHints.Select(h => h.Value)), "File references"); };
            Find<TextBox>("HintSearch").TextChanged += delegate { FilterHints(); };
            Find<ListBox>("HintList").AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                Button button = e.OriginalSource as Button;
                if (button == null) return;
                if (button.Tag is FileHint) { OpenReference((FileHint)button.Tag); e.Handled = true; }
                else if (button.Tag is string) { Copy((string)button.Tag, "File reference"); e.Handled = true; }
            }));
            Find<ListBox>("HintList").MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject source = e.OriginalSource as DependencyObject;
                if (FindParent<ButtonBase>(source) != null || FindParent<ScrollBar>(source) != null) return;
                ListBoxItem row = ItemsControl.ContainerFromElement(Find<ListBox>("HintList"), source) as ListBoxItem;
                if (row != null && row.DataContext is FileHint) { OpenReference((FileHint)row.DataContext); e.Handled = true; }
            };
            Find<ListBox>("HintList").PreviewKeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.None && FindParent<ButtonBase>(e.OriginalSource as DependencyObject) == null)
                {
                    FileHint selected = Find<ListBox>("HintList").SelectedItem as FileHint;
                    if (selected != null) { OpenReference(selected); e.Handled = true; }
                }
            };
            window.PreviewDragOver += delegate(object sender, DragEventArgs e)
            {
                e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
                e.Handled = true;
                Find<Border>("DropCard").BorderBrush = Brush("#78EDC1");
            };
            window.DragLeave += delegate { Find<Border>("DropCard").BorderBrush = Brush("#2D3A4A"); };
            window.Drop += delegate(object sender, DragEventArgs e)
            {
                Find<Border>("DropCard").BorderBrush = Brush("#2D3A4A");
                if (e.Data.GetDataPresent(DataFormats.FileDrop))
                {
                    string[] paths = e.Data.GetData(DataFormats.FileDrop) as string[];
                    if (paths != null && paths.Length == 1 && File.Exists(paths[0])) Start(paths[0]);
                    else Feedback("Please select exactly one file.", true);
                }
                e.Handled = true;
            };
            window.PreviewKeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.O) { Choose(); e.Handled = true; }
                else if (Keyboard.Modifiers == (ModifierKeys.Control | ModifierKeys.Shift) && e.Key == Key.C) { CopyAll(); e.Handled = true; }
                else if (e.Key == Key.Escape && cancellation != null) { cancellation.Cancel(); e.Handled = true; }
            };
            window.Closing += delegate { generation++; if (cancellation != null) cancellation.Cancel(); };
            window.Loaded += delegate { if (!String.IsNullOrEmpty(initialFile)) Start(initialFile); };
        }

        private void Choose()
        {
            OpenFileDialog picker = new OpenFileDialog { Title = "Select a file for String Extractor", Filter = "Windows files (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All files (*.*)|*.*", CheckFileExists = true, Multiselect = false };
            if (picker.ShowDialog(window) == true) Start(picker.FileName);
        }

        private static T FindParent<T>(DependencyObject source) where T : DependencyObject
        {
            while (source != null)
            {
                T match = source as T;
                if (match != null) return match;
                FrameworkContentElement content = source as FrameworkContentElement;
                source = content != null ? content.Parent : source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
            }
            return null;
        }

        private void OpenReference(FileHint selected)
        {
            if (result == null || selected == null) return;
            List<FileHint> related = result.Hints.Where(h => String.Equals(h.Value, selected.Value, StringComparison.OrdinalIgnoreCase)).ToList();
            new ReferenceDetailsWindow(window, result.Name, selected, related).ShowDialog();
        }

        private void Feedback(string text, bool error)
        {
            TextBlock field = Find<TextBlock>("Feedback");
            field.Text = text;
            field.Foreground = Brush(error ? "#FFAFAF" : "#8FEBC6");
        }

        private void CopyAll() { if (result != null) Copy(result.Export(), "All values and references"); }

        private void Copy(string text, string description)
        {
            if (String.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); Feedback(description + " copied.", false); }
            catch (ExternalException) { Feedback("The clipboard is busy. Please try copying again.", true); }
        }

        private void Busy(bool busy)
        {
            Find<Border>("LoadingOverlay").Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("CancelAnalysis").Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            Find<ProgressBar>("ReadProgress").Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("CopyAll").IsEnabled = !busy && result != null;
            RotateTransform rotate = Find<RotateTransform>("SpinnerRotation");
            if (busy) rotate.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.05)) { RepeatBehavior = RepeatBehavior.Forever });
            else rotate.BeginAnimation(RotateTransform.AngleProperty, null);
        }

        private async void Start(string path)
        {
            if (cancellation != null) cancellation.Cancel();
            int current = ++generation;
            CancellationTokenSource source = new CancellationTokenSource();
            cancellation = source;
            CancellationToken token = source.Token;
            result = null;
            foreach (TextBox value in values) value.Text = "—";
            foreach (Button button in copies) button.IsEnabled = false;
            Find<TextBox>("HintSearch").Text = "";
            FilterHints();
            Find<TextBlock>("FileTitle").Text = Path.GetFileName(path);
            Find<TextBlock>("FileTitle").ToolTip = path;
            Find<TextBlock>("FileDetail").Text = "Reading and analyzing locally.";
            Find<TextBlock>("StatusLabel").Text = "Analyzing …";
            Find<TextBlock>("StatusLabel").Foreground = Brush("#78EDC1");
            Find<TextBlock>("KindLabel").Text = "Analyzing";
            Find<TextBlock>("PeNote").Text = "Reading PE values and file references.";
            Find<TextBlock>("PeNote").Visibility = Visibility.Collapsed;
            Find<ProgressBar>("ReadProgress").Value = 0;
            Find<TextBlock>("LoadingPercent").Text = "0%";
            Find<TextBlock>("LoadingDetail").Text = "Hashes · PE values · File references";
            Feedback("Analysis started. Press Esc to cancel.", false);
            Busy(true);
            Stopwatch watch = Stopwatch.StartNew();
            try
            {
                AnalysisResult analyzed = await Task.Run(delegate
                {
                    return Analyzer.Analyze(path, token, delegate(int percent)
                    {
                        if (window.Dispatcher.HasShutdownStarted) return;
                        window.Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (generation != current || token.IsCancellationRequested) return;
                            Find<ProgressBar>("ReadProgress").Value = percent;
                            Find<TextBlock>("LoadingPercent").Text = percent + "%";
                        }));
                    });
                }, token);
                token.ThrowIfCancellationRequested();
                if (generation != current) return;
                Find<TextBlock>("LoadingDetail").Text = "Analysis complete · Preparing results";
                int remaining = Math.Max(0, 3000 - (int)Math.Min(watch.ElapsedMilliseconds, 3000));
                if (remaining > 0) await Task.Delay(remaining, token);
                token.ThrowIfCancellationRequested();
                if (generation != current) return;
                result = analyzed;
                string[] currentValues = result.Values();
                for (int i = 0; i < currentValues.Length; i++)
                {
                    values[i].Text = currentValues[i] ?? "Not available";
                    values[i].Foreground = Brush(currentValues[i] == null ? "#8596AA" : "#E3EDF7");
                    copies[i].IsEnabled = currentValues[i] != null;
                }
                Find<TextBlock>("FileDetail").Text = result.Size.ToString("N0", System.Globalization.CultureInfo.GetCultureInfo("en-US")) + " Bytes\n" + result.Pe.Kind;
                Find<TextBlock>("StatusLabel").Text = "Analysis complete";
                Find<TextBlock>("KindLabel").Text = result.Pe.Kind;
                Find<TextBlock>("PeNote").Text = result.Pe.Note + (result.HintsLimited ? " Output limited to 20,000 file references." : "") + (result.LongStrings ? " Very long text regions were scanned in sections." : "");
                Find<TextBlock>("PeNote").Visibility = String.IsNullOrEmpty(Find<TextBlock>("PeNote").Text) ? Visibility.Collapsed : Visibility.Visible;
                FilterHints();
                Feedback("Done. Copy individual values or the entire list.", false);
            }
            catch (OperationCanceledException)
            {
                if (generation == current) { Find<TextBlock>("StatusLabel").Text = "Analysis canceled"; Find<TextBlock>("KindLabel").Text = "No results"; Find<TextBlock>("FileDetail").Text = "Select the file again to start."; Feedback("Canceled. No incomplete results were retained.", false); }
            }
            catch (Exception ex)
            {
                if (generation == current)
                {
                    Find<TextBlock>("StatusLabel").Text = "Unable to read the file";
                    Find<TextBlock>("StatusLabel").Foreground = Brush("#FFAFAF");
                    Find<TextBlock>("KindLabel").Text = "No results";
                    Find<TextBlock>("FileDetail").Text = "Check that the file still exists and is accessible.";
                    Feedback(ex.Message, true);
                }
            }
            finally
            {
                if (generation == current) { Busy(false); cancellation = null; }
                source.Dispose();
            }
        }

        private void FilterHints()
        {
            string query = Find<TextBox>("HintSearch").Text.Trim();
            visibleHints = result == null ? new List<FileHint>() : result.Hints.Where(h => h.Value.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 || h.Relation.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 || h.Details.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
            Find<ListBox>("HintList").ItemsSource = visibleHints;
            Find<ListBox>("HintList").Visibility = visibleHints.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            Find<StackPanel>("HintEmpty").Visibility = visibleHints.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("CopyHints").IsEnabled = visibleHints.Count > 0;
            Find<TextBlock>("HintCount").Text = visibleHints.Count.ToString() + (result != null && query.Length > 0 ? " / " + result.Hints.Count : "") + (visibleHints.Count == 1 && query.Length == 0 ? " reference" : " references");
            Find<TextBlock>("EmptyTitle").Text = result == null ? "File references will appear here" : query.Length > 0 ? "No matching results" : "No matching file references found";
            Find<TextBlock>("EmptyDetail").Text = result == null ? "For example, .cfg, .ini, .json or full file paths." : query.Length > 0 ? "Try a different search term." : "Encrypted or runtime-generated paths are not visible here.";
        }
    }

    public static class Program
    {
        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr handle, int attribute, ref int value, int size);

        internal static void UseDarkTitleBar(Window window)
        {
            window.SourceInitialized += delegate
            {
                int enabled = 1;
                try { DwmSetWindowAttribute(new WindowInteropHelper(window).Handle, 20, ref enabled, 4); }
                catch (DllNotFoundException) { }
                catch (EntryPointNotFoundException) { }
            };
        }

        [STAThread]
        public static void Main(string[] args)
        {
            try
            {
                System.Globalization.CultureInfo english = System.Globalization.CultureInfo.GetCultureInfo("en-US");
                Thread.CurrentThread.CurrentCulture = english;
                Thread.CurrentThread.CurrentUICulture = english;
                System.Globalization.CultureInfo.DefaultThreadCurrentCulture = english;
                System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = english;
                Application app = new Application();
                Window window;
                using (Stream xaml = Assembly.GetExecutingAssembly().GetManifestResourceStream("Main.xaml")) window = (Window)XamlReader.Load(xaml);
                using (Stream icon = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico")) window.Icon = BitmapFrame.Create(icon, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
                Rect workArea = SystemParameters.WorkArea;
                window.MinWidth = Math.Min(window.MinWidth, Math.Max(700, workArea.Width - 32));
                window.MinHeight = Math.Min(window.MinHeight, Math.Max(620, workArea.Height - 32));
                window.Width = Math.Min(window.Width, workArea.Width - 32);
                window.Height = Math.Min(window.Height, workArea.Height - 32);
                UseDarkTitleBar(window);
                new MainUi(window, args.Length > 0 ? args[0] : null);
                app.Run(window);
            }
            catch (Exception ex) { MessageBox.Show(ex.Message, "String Extractor", MessageBoxButton.OK, MessageBoxImage.Error); }
        }
    }
}
