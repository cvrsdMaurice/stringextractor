using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace StringExtractor
{
    public sealed class FileHint
    {
        public string Value { get; set; }
        public string Encoding { get; set; }
        public long Offset { get; set; }
        public string Relation { get; set; }
        public string Functions { get; set; }
        public string Details { get; set; }
        public string Position { get { return "0x" + Offset.ToString("x8", CultureInfo.InvariantCulture); } }
        public FileHint() { Relation = "Text reference only"; Functions = "Usage undetermined"; Details = ""; }
    }

    public sealed class PeInfo
    {
        public bool Valid;
        public string Kind = "Other file";
        public string Dps;
        public string PcaSvc;
        public string Note = "DPS and PCASVC require a valid Windows PE file.";
        public List<FileHint> Imports = new List<FileHint>();
        internal int FunctionCount;
    }

    public sealed class AnalysisResult
    {
        public string Name;
        public long Size;
        public string Md5;
        public string Sha1;
        public string Sha256;
        public PeInfo Pe;
        public List<FileHint> Hints;
        public bool HintsLimited;
        public bool LongStrings;

        public string[] Values()
        {
            return new string[] { Name, Size.ToString(CultureInfo.InvariantCulture), Md5, Pe.Dps, Pe.PcaSvc, Sha1, Sha256 };
        }

        public string Export()
        {
            string[] labels = { "Name", "Size", "MD5", "DPS", "PCASVC", "Sha1", "Sha256" };
            string[] values = Values();
            StringBuilder output = new StringBuilder();
            for (int i = 0; i < labels.Length; i++)
                output.AppendLine(labels[i] + ": " + (values[i] ?? "Not available") + (i == 1 ? " bytes" : ""));
            if (Hints.Count > 0)
            {
                output.AppendLine();
                output.AppendLine("Explorer References:");
                foreach (FileHint hint in Hints) output.AppendLine(hint.Value);
            }
            if (HintsLimited) output.AppendLine("Note: output limited to 20,000 unique file references.");
            return output.ToString().TrimEnd();
        }
    }

    public static class Analyzer
    {
        public static AnalysisResult Analyze(string path, CancellationToken cancel, Action<int> progress)
        {
            // Share only reads: hashes, PE fields and strings come from the same immutable read handle.
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1048576, FileOptions.SequentialScan))
            using (MD5 md5 = MD5.Create())
            using (SHA1 sha1 = SHA1.Create())
            using (SHA256 sha256 = SHA256.Create())
            {
                AnalysisResult result = new AnalysisResult();
                result.Name = Path.GetFileName(path);
                result.Size = stream.Length;
                result.Pe = ReadPe(stream, cancel);
                stream.Position = 0;
                HintScanner scanner = new HintScanner();
                byte[] buffer = new byte[1048576];
                long total = 0;
                int lastPercent = -1;
                int read;
                cancel.ThrowIfCancellationRequested();
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    cancel.ThrowIfCancellationRequested();
                    md5.TransformBlock(buffer, 0, read, buffer, 0);
                    sha1.TransformBlock(buffer, 0, read, buffer, 0);
                    sha256.TransformBlock(buffer, 0, read, buffer, 0);
                    scanner.Feed(buffer, read, total, cancel);
                    total += read;
                    int percent = result.Size == 0 ? 100 : (int)(100.0 * total / result.Size);
                    if (percent != lastPercent && progress != null) { progress(percent); lastPercent = percent; }
                }
                cancel.ThrowIfCancellationRequested();
                if (total != result.Size || stream.Length != result.Size) throw new IOException("The file changed during analysis.");
                md5.TransformFinalBlock(new byte[0], 0, 0);
                sha1.TransformFinalBlock(new byte[0], 0, 0);
                sha256.TransformFinalBlock(new byte[0], 0, 0);
                result.Md5 = Hex(md5.Hash);
                result.Sha1 = Hex(sha1.Hash);
                result.Sha256 = Hex(sha256.Hash);
                scanner.Finish();
                result.Hints = scanner.Items.OrderBy(h => h.Offset).ThenBy(h => h.Value, StringComparer.Ordinal).ToList();
                foreach (FileHint import in result.Pe.Imports)
                {
                    result.Hints.RemoveAll(h => String.Equals(h.Value, import.Value, StringComparison.OrdinalIgnoreCase) && h.Relation == "Text reference only");
                    result.Hints.Add(import);
                }
                result.Hints = result.Hints.OrderBy(h => h.Offset).ThenBy(h => h.Value, StringComparer.Ordinal).ToList();
                result.HintsLimited = scanner.Limited;
                result.LongStrings = scanner.LongStrings;
                if (progress != null) progress(100);
                return result;
            }
        }

        private static string Hex(byte[] value)
        {
            return BitConverter.ToString(value).Replace("-", "").ToLowerInvariant();
        }

        private static byte[] ReadAt(Stream s, long offset, int count)
        {
            if (offset < 0 || count < 0 || offset > s.Length - count) throw new InvalidDataException("Incomplete PE header.");
            s.Position = offset;
            byte[] data = new byte[count];
            int position = 0;
            while (position < count)
            {
                int read = s.Read(data, position, count - position);
                if (read == 0) throw new InvalidDataException("Incomplete PE header.");
                position += read;
            }
            return data;
        }

        private static uint U32(byte[] data, int offset) { return BitConverter.ToUInt32(data, offset); }
        private static ushort U16(byte[] data, int offset) { return BitConverter.ToUInt16(data, offset); }

        public static PeInfo ReadPe(Stream stream, CancellationToken cancel = default(CancellationToken))
        {
            PeInfo info = new PeInfo();
            if (stream.Length < 64) return info;
            byte[] dos = ReadAt(stream, 0, 64);
            if (dos[0] != 0x4d || dos[1] != 0x5a) return info;
            try
            {
                uint peOffset = U32(dos, 60);
                if (peOffset < 64) throw new InvalidDataException("Invalid PE offset.");
                byte[] coff = ReadAt(stream, peOffset, 24);
                if (U32(coff, 0) != 0x00004550) throw new InvalidDataException("Missing PE signature.");
                int optionalSize = U16(coff, 20);
                int sections = U16(coff, 6);
                if (sections < 1 || sections > 96 || optionalSize < 96) throw new InvalidDataException("Invalid PE header.");
                long optionalOffset = (long)peOffset + 24;
                byte[] optional = ReadAt(stream, optionalOffset, optionalSize);
                ushort magic = U16(optional, 0);
                if (magic != 0x10b && magic != 0x20b) throw new InvalidDataException("Unknown PE format.");
                int directoryOffset = magic == 0x20b ? 112 : 96;
                if (optionalSize < directoryOffset) throw new InvalidDataException("Incomplete PE header.");
                byte[] sectionTable = ReadAt(stream, optionalOffset + optionalSize, sections * 40);
                uint imageSize = U32(optional, 56);
                if (imageSize == 0) throw new InvalidDataException("SizeOfImage is zero.");
                info.Valid = true;
                ushort machine = U16(coff, 4);
                string architecture = machine == 0x8664 ? "x64" : machine == 0x14c ? "x86" : machine == 0xaa64 ? "ARM64" : "0x" + machine.ToString("x");
                info.Kind = (magic == 0x20b ? "PE32+" : "PE32") + " · " + architecture;
                info.PcaSvc = "0x" + imageSize.ToString("x", CultureInfo.InvariantCulture);
                uint timestamp = U32(coff, 8);
                if (timestamp != 0 && timestamp != UInt32.MaxValue)
                    info.Dps = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(timestamp).ToString("yyyy/MM/dd:HH:mm:ss", CultureInfo.InvariantCulture);
                info.Note = "";
                if (info.Dps == null) info.Note = "DPS unavailable: the PE timestamp is 0 or 0xffffffff.";

                ReadImports(stream, optional, sectionTable, magic, info, false, cancel);
                ReadImports(stream, optional, sectionTable, magic, info, true, cancel);

                // Reproducible builds can store a content-derived value instead of an actual timestamp.
                uint directoryCount = U32(optional, directoryOffset - 4);
                if (directoryCount > 6 && optionalSize >= directoryOffset + 56)
                {
                    uint rva = U32(optional, directoryOffset + 48);
                    uint length = U32(optional, directoryOffset + 52);
                    long raw = -1;
                    if (rva != 0 && length >= 28)
                    {
                        if ((ulong)rva + length <= U32(optional, 60)) raw = rva;
                        for (int i = 0; raw < 0 && i < sections; i++)
                        {
                            int row = i * 40;
                            uint virtualAddress = U32(sectionTable, row + 12);
                            uint rawSize = U32(sectionTable, row + 16);
                            if (rva >= virtualAddress && (ulong)(rva - virtualAddress) + length <= rawSize)
                                raw = (long)U32(sectionTable, row + 20) + rva - virtualAddress;
                        }
                        if (raw >= 0 && raw <= stream.Length - length)
                        {
                            int entries = (int)Math.Min(length / 28, 4096);
                            byte[] debug = ReadAt(stream, raw, entries * 28);
                            for (int i = 0; i < entries; i++)
                                if (U32(debug, i * 28 + 12) == 16)
                                    info.Note = "Reproducible build: DPS is the formatted header value and may not be an actual date. PCASVC is SizeOfImage.";
                        }
                    }
                }
            }
            catch (InvalidDataException ex)
            {
                info.Valid = false;
                info.Dps = null;
                info.PcaSvc = null;
                info.Kind = "Unreadable PE";
                info.Note = ex.Message + " Hashes and file size are still available.";
            }
            return info;
        }

        private static long MapRva(Stream stream, uint rva, int count, byte[] optional, byte[] sections)
        {
            if (rva == 0) return -1;
            if ((ulong)rva + (uint)count <= U32(optional, 60) && (long)rva + count <= stream.Length) return rva;
            for (int i = 0; i < sections.Length; i += 40)
            {
                uint address = U32(sections, i + 12);
                uint size = U32(sections, i + 16);
                if (rva >= address && (ulong)(rva - address) + (uint)count <= size)
                {
                    long raw = (long)U32(sections, i + 20) + rva - address;
                    if (raw >= 0 && raw <= stream.Length - count) return raw;
                }
            }
            return -1;
        }

        private static string AsciiZ(Stream stream, long offset, int maximum)
        {
            if (offset < 0 || offset >= stream.Length) return null;
            byte[] data = ReadAt(stream, offset, (int)Math.Min(maximum, stream.Length - offset));
            int length = Array.IndexOf(data, (byte)0);
            if (length <= 0) return null;
            for (int i = 0; i < length; i++) if (data[i] < 32 || data[i] > 126) return null;
            return Encoding.ASCII.GetString(data, 0, length);
        }

        private static uint AsRva(uint value, bool rvaBased, ulong imageBase)
        {
            if (rvaBased) return value;
            return value >= imageBase && (ulong)value - imageBase <= UInt32.MaxValue ? (uint)((ulong)value - imageBase) : 0;
        }

        private static void ReadImports(Stream stream, byte[] optional, byte[] sections, ushort magic, PeInfo info, bool delayed, CancellationToken cancel)
        {
            int directoryOffset = magic == 0x20b ? 112 : 96;
            int directoryIndex = delayed ? 13 : 1;
            if (U32(optional, directoryOffset - 4) <= directoryIndex || optional.Length < directoryOffset + (directoryIndex + 1) * 8) return;
            uint directory = U32(optional, directoryOffset + directoryIndex * 8);
            uint directorySize = U32(optional, directoryOffset + directoryIndex * 8 + 4);
            int entrySize = delayed ? 32 : 20;
            if (directory == 0 || directorySize < entrySize) return;
            ulong imageBase = magic == 0x20b ? BitConverter.ToUInt64(optional, 24) : U32(optional, 28);
            int pointerSize = magic == 0x20b ? 8 : 4;
            int count = (int)Math.Min(directorySize / entrySize, 513);
            for (int i = 0; i < count; i++)
            {
                cancel.ThrowIfCancellationRequested();
                if (info.Imports.Count >= 512 || info.FunctionCount >= 32768) { info.Note = "Import output limited to 512 libraries and 32,768 functions."; break; }
                ulong descriptorRva = (ulong)directory + (uint)(i * entrySize);
                if (descriptorRva > UInt32.MaxValue) break;
                long raw = MapRva(stream, (uint)descriptorRva, entrySize, optional, sections);
                if (raw < 0) { info.Note = "An import table could not be read completely."; break; }
                byte[] descriptor = ReadAt(stream, raw, entrySize);
                if (descriptor.All(b => b == 0)) break;
                bool rvaBased = !delayed || (U32(descriptor, 0) & 1) != 0;
                uint nameRva = AsRva(U32(descriptor, delayed ? 4 : 12), rvaBased, imageBase);
                uint lookup = AsRva(U32(descriptor, delayed ? 16 : 0), rvaBased, imageBase);
                if (lookup == 0) lookup = AsRva(U32(descriptor, delayed ? 12 : 16), rvaBased, imageBase);
                long nameRaw = MapRva(stream, nameRva, 1, optional, sections);
                string library = AsciiZ(stream, nameRaw, 512);
                if (String.IsNullOrEmpty(library)) continue;
                List<string> functions = new List<string>();
                for (int f = 0; lookup != 0 && f < 4096; f++)
                {
                    if ((f & 63) == 0) cancel.ThrowIfCancellationRequested();
                    if (info.FunctionCount >= 32768) { info.Note = "Import output limited to 32,768 functions."; break; }
                    ulong slotRva = (ulong)lookup + (uint)(f * pointerSize);
                    if (slotRva > UInt32.MaxValue) break;
                    long slot = MapRva(stream, (uint)slotRva, pointerSize, optional, sections);
                    if (slot < 0) break;
                    byte[] thunkData = ReadAt(stream, slot, pointerSize);
                    ulong thunk = pointerSize == 8 ? BitConverter.ToUInt64(thunkData, 0) : U32(thunkData, 0);
                    if (thunk == 0) break;
                    info.FunctionCount++;
                    ulong flag = pointerSize == 8 ? 0x8000000000000000UL : 0x80000000UL;
                    if ((thunk & flag) != 0) { functions.Add("Ordinal " + (thunk & 0xffff).ToString(CultureInfo.InvariantCulture)); continue; }
                    if (thunk > UInt32.MaxValue - 2) continue;
                    uint functionRva = AsRva((uint)thunk, rvaBased, imageBase);
                    if (functionRva > UInt32.MaxValue - 2) continue;
                    string function = AsciiZ(stream, MapRva(stream, functionRva + 2, 1, optional, sections), 512);
                    if (!String.IsNullOrEmpty(function)) functions.Add(function);
                    if (f == 4095) info.Note = "A library function list was limited to 4,096 entries.";
                }
                string preview = functions.Count > 0 ? String.Join(", ", functions.Take(3)) + (functions.Count > 3 ? " +" + (functions.Count - 3) : "") : "Functions could not be resolved";
                info.Imports.Add(new FileHint {
                    Value = library, Offset = nameRaw, Encoding = "PE import",
                    Relation = delayed ? "Delay-loaded DLL import" : "DLL import",
                    Functions = preview,
                    Details = (delayed ? "Declared for loading on demand." : "Declared in the import table.") + "\n" + (functions.Count > 0 ? "Imported functions:\n" + String.Join("\n", functions) : "Function names could not be resolved.")
                });
            }
        }
    }

    internal sealed class HintScanner
    {
        private const string Extensions = "cfg|ini|conf|config|json|xml|yaml|yml|toml|db|sqlite|sqlite3|dat|bin|log|txt|exe|dll|sys|asi|lua|js|ts|py|ps1|bat|cmd|vbs|pdb|pak|rpf|ydr|ytd|zip|7z|rar|png|jpg|webp|csv|sav|save|cache";
        private static readonly Regex Paths = new Regex(@"(?:[A-Za-z]:[\\/]|\\\\|%[A-Za-z_][A-Za-z_0-9]*%[\\/]|\.{1,2}[\\/])[^<>""|\r\n\x00]{1,2048}?\.(?:" + Extensions + @")(?=$|[\s""',;\)\]}\\/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex Names = new Regex(@"(?<![\p{L}\p{N}_@~$%+.-])[\p{L}\p{N}_@~$%+.-]{1,240}\.(?:" + Extensions + @")\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private readonly Dictionary<string, FileHint> found = new Dictionary<string, FileHint>(StringComparer.Ordinal);
        private readonly Run ascii;
        private readonly Run[] le = new Run[2];
        private int previous = -1;
        public bool Limited;
        public bool LongStrings;
        public IEnumerable<FileHint> Items { get { return found.Values; } }

        public HintScanner()
        {
            ascii = new Run(this, "ASCII", 1);
            for (int i = 0; i < 2; i++) le[i] = new Run(this, "UTF-16 LE", 2);
        }

        private static bool Printable(int c) { return (c >= 32 && c <= 126) || (c >= 160 && c <= 591); }

        public void Feed(byte[] buffer, int count, long start, CancellationToken cancel)
        {
            for (int i = 0; i < count; i++)
            {
                if ((i & 65535) == 0) cancel.ThrowIfCancellationRequested();
                int current = buffer[i];
                long offset = start + i;
                ascii.Push(current >= 32 && current <= 126, (char)current, offset);
                if (previous >= 0)
                {
                    int parity = (int)((offset - 1) & 1);
                    int lc = previous | current << 8;
                    le[parity].Push(Printable(lc), (char)lc, offset - 1);
                }
                previous = current;
            }
        }

        public void Finish()
        {
            ascii.Flush();
            foreach (Run run in le) run.Flush();
        }

        private void Extract(string text, string encoding, long offset, int stride)
        {
            if (text.IndexOf('.') < 0) return;
            try
            {
                foreach (Match match in Paths.Matches(text)) Add(match, encoding, offset, stride);
                foreach (Match match in Names.Matches(text)) Add(match, encoding, offset, stride);
            }
            catch (RegexMatchTimeoutException) { LongStrings = true; }
        }

        private void Add(Match match, string encoding, long offset, int stride)
        {
            if (found.ContainsKey(match.Value)) return;
            if (found.Count >= 20000) { Limited = true; return; }
            found.Add(match.Value, new FileHint { Value = match.Value, Encoding = encoding, Offset = offset + match.Index * stride });
        }

        private sealed class Run
        {
            private readonly HintScanner owner;
            private readonly string encoding;
            private readonly int stride;
            private readonly StringBuilder value = new StringBuilder();
            private long start;
            public Run(HintScanner owner, string encoding, int stride) { this.owner = owner; this.encoding = encoding; this.stride = stride; }
            public void Push(bool valid, char character, long offset)
            {
                if (!valid) { Flush(); return; }
                if (value.Length == 0) start = offset;
                value.Append(character);
                if (value.Length >= 8192)
                {
                    owner.Extract(value.ToString(), encoding, start, stride);
                    value.Remove(0, 4096);
                    start += 4096 * stride;
                    owner.LongStrings = true;
                }
            }
            public void Flush()
            {
                if (value.Length >= 4) owner.Extract(value.ToString(), encoding, start, stride);
                value.Clear();
            }
        }
    }
}
