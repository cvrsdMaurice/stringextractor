using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace StringExtractor
{
    // Displays extracted text only. Referenced files are never opened or executed.
    public sealed class ReferenceDetailsWindow : Window
    {
        public readonly TextBox DetailText;
        public readonly TextBox ReferenceText;
        public readonly TextBlock CopyStatus;
        public readonly string FullReport;
        public readonly int ReferenceCount;

        private static Brush Color(string value) { return (Brush)new BrushConverter().ConvertFromString(value); }

        public static string Describe(string checkedFile, string reference, IEnumerable<FileHint> related)
        {
            List<FileHint> entries = related.ToList();
            StringBuilder report = new StringBuilder();
            report.AppendLine("Analyzed file: " + checkedFile);
            report.AppendLine("Reference: " + reference);
            report.AppendLine("Relations: " + entries.Count.ToString(CultureInfo.InvariantCulture));
            foreach (FileHint hint in entries)
            {
                report.AppendLine();
                report.AppendLine(hint.Relation);
                report.AppendLine("Source: " + hint.Encoding + " · Offset: " + hint.Position);
                if (!String.IsNullOrEmpty(hint.Details))
                {
                    report.AppendLine();
                    report.AppendLine(hint.Details);
                }
            }
            return report.ToString().TrimEnd();
        }

        public ReferenceDetailsWindow(Window owner, string checkedFile, FileHint selected, IEnumerable<FileHint> related)
        {
            List<FileHint> entries = related.ToList();
            if (entries.Count == 0) entries.Add(selected);
            ReferenceCount = entries.Count;
            FullReport = Describe(checkedFile, selected.Value, entries);
            Title = "Explorer Reference – Details";
            Width = 820;
            Height = 620;
            MinWidth = 540;
            MinHeight = 400;
            Background = Color("#0B0F16");
            Foreground = Color("#EDF2F8");
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 14;
            UseLayoutRounding = true;
            ShowInTaskbar = false;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            if (owner != null)
            {
                Resources.MergedDictionaries.Add(owner.Resources);
                Icon = owner.Icon;
                if (owner.IsVisible) Owner = owner;
            }
            Width = Math.Min(Width, Math.Max(MinWidth, SystemParameters.WorkArea.Width - 48));
            Height = Math.Min(Height, Math.Max(MinHeight, SystemParameters.WorkArea.Height - 48));
            Program.UseDarkTitleBar(this);

            Grid layout = new Grid { Margin = new Thickness(26) };
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            StackPanel heading = new StackPanel();
            heading.Children.Add(new TextBlock { Text = "Explorer Reference", FontSize = 25, FontWeight = FontWeights.SemiBold });
            heading.Children.Add(new TextBlock { Text = entries.Count + (entries.Count == 1 ? " relation" : " relations") + " · " + checkedFile, Foreground = Color("#9CA9BA"), FontSize = 12, Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap });
            layout.Children.Add(heading);

            ReferenceText = ReadableText(selected.Value, 15);
            ReferenceText.Name = "ReferenceValue";
            ReferenceText.SetValue(AutomationProperties.NameProperty, "Full file reference");
            ReferenceText.MaxHeight = 110;
            Border referenceCard = new Border { Background = Color("#142921"), BorderBrush = Color("#2F5547"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 11, 14, 11), Margin = new Thickness(0, 18, 0, 14), Child = ReferenceText };
            ReferenceText.Foreground = Color("#9AF2D0");
            Grid.SetRow(referenceCard, 1);
            layout.Children.Add(referenceCard);

            DetailText = ReadableText(FullReport, 14);
            DetailText.Name = "ReferenceDetailText";
            DetailText.SetValue(AutomationProperties.NameProperty, "All relations and imported functions");
            DetailText.VerticalAlignment = VerticalAlignment.Stretch;
            Border detailCard = new Border { Background = Color("#111924"), BorderBrush = Color("#2D3A4A"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(15), Child = DetailText };
            Grid.SetRow(detailCard, 2);
            layout.Children.Add(detailCard);

            CopyStatus = new TextBlock { Foreground = Color("#8FEBC6"), FontSize = 12, MinHeight = 18, Margin = new Thickness(0, 10, 0, 9), TextWrapping = TextWrapping.Wrap };
            Grid.SetRow(CopyStatus, 3);
            layout.Children.Add(CopyStatus);

            Grid actions = new Grid();
            actions.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            actions.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            actions.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actions.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Button copyReference = ActionButton("Copy reference", false);
            copyReference.Click += delegate { CopyText(selected.Value, "Reference copied."); };
            actions.Children.Add(copyReference);
            Button copyDetails = ActionButton("Copy all details", true);
            copyDetails.Name = "CopyReferenceDetails";
            copyDetails.Margin = new Thickness(10, 0, 0, 0);
            copyDetails.Click += delegate { CopyText(FullReport, "All details copied."); };
            Grid.SetColumn(copyDetails, 1);
            actions.Children.Add(copyDetails);
            Button close = ActionButton("Close", false);
            close.Margin = new Thickness(10, 0, 0, 0);
            close.IsCancel = true;
            close.Click += delegate { Close(); };
            Grid.SetColumn(close, 3);
            actions.Children.Add(close);
            Grid.SetRow(actions, 4);
            layout.Children.Add(actions);
            Content = layout;

            PreviewKeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.Key == Key.Escape) { Close(); e.Handled = true; }
                else if (Keyboard.Modifiers == (ModifierKeys.Control | ModifierKeys.Shift) && e.Key == Key.C)
                { CopyText(FullReport, "All details copied."); e.Handled = true; }
            };
            Loaded += delegate { DetailText.Focus(); DetailText.Select(0, 0); };
        }

        private static TextBox ReadableText(string text, double fontSize)
        {
            return new TextBox {
                Text = text, IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Background = Brushes.Transparent, Foreground = Color("#DBE7F5"), BorderThickness = new Thickness(0),
                FontFamily = new FontFamily("Consolas"), FontSize = fontSize, Padding = new Thickness(1, 0, 8, 0),
                SelectionBrush = Color("#397965"), IsReadOnlyCaretVisible = false
            };
        }

        private Button ActionButton(string caption, bool primary)
        {
            return new Button { Content = caption, Height = 39, Padding = new Thickness(13, 8, 13, 8), FontSize = 12, Style = (Style)FindResource(primary ? "PrimaryButton" : "ButtonBase") };
        }

        private void CopyText(string text, string confirmation)
        {
            try { Clipboard.SetText(text); CopyStatus.Foreground = Color("#8FEBC6"); CopyStatus.Text = confirmation; }
            catch (ExternalException) { CopyStatus.Foreground = Color("#FFAFAF"); CopyStatus.Text = "The clipboard is busy. Please try copying again."; }
        }
    }
}
