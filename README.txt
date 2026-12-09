String Extractor — English edition 1.1.1
(c) cvrsd.maurice, all rights reserved

START
Open String Extractor EN.exe. Select a file or drag it into the window.
Windows 10/11 with .NET Framework 4.8. No installation or internet connection required.

OUTPUT
Name, Size, MD5, DPS, PCASVC, Sha1, Sha256 — in this order.
Size is the exact file size in bytes. Its individual copy button copies only the number.
DPS uses the PE timestamp, formatted as yyyy/MM/dd:HH:mm:ss in UTC without a leading !.
PCASVC is SizeOfImage in hexadecimal. Hashes cover the complete file.
Missing or damaged PE headers leave DPS/PCASVC unavailable; hashes remain available.

CONTROLS
Copy icon: copy an individual value.
Copy all: copy the seven labeled values and available Explorer references.
Copy results: copy the currently filtered references.
Open details, double-click or Enter on a reference: open the complete detail window.
Matching references are grouped without case sensitivity. Full function lists are scrollable and selectable.
Copy all details: copy the full detail report. Copy reference: copy only the filename/path.
Ctrl+O: select a file. Ctrl+Shift+C: copy all, or copy all details while the detail window is open.
Esc: cancel analysis, or close the detail window. Close also closes the detail window.
The loading animation lasts approximately three seconds for small files; larger files may take longer.

EXPLORER REFERENCES
The app scans ASCII and UTF-16 LE text for filenames and paths.
Relation to file distinguishes DLL imports, delay-loaded DLL imports and text references.
Open details shows all extracted import functions instead of the short row preview.
A filename such as favorites.cfg appears when supported readable text contains it.
No input file is executed. No running Explorer process or other process memory is read.
Encrypted, packed, dynamically generated or otherwise unreadable references may be absent.
Text references are limited to 20,000 unique matches. Import output is limited to 512 libraries
and 32,768 functions overall, with up to 4,096 functions per library. Reached limits are reported.

SOURCE CODE
Source includes C#, XAML, the icon, manifest, build script and tests.
Source\build.ps1 builds String Extractor EN.exe using the Windows .NET Framework compiler.
No third-party packages are needed. The included icon is sufficient to build the app.
make_icon.py uses only Python's standard library if you wish to regenerate the icon.
Source\tests\verify.py generates controlled fixtures and compares hashes against Python hashlib.
Source\tests\test-ui.ps1 validates layout, result order, detail buttons, long paths,
multiple relations and full detail lists without controlling the desktop.

VALIDATION
15 engine cases passed, including PE32/PE32+, hashes, exact size, damaged headers,
timestamps, reproducible builds, imports, delay imports, chunk boundaries and cancellation.
UI validation passed; main and detail layouts were rendered and visually inspected.

TECHNICAL REFERENCES
https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
https://napse.gitbook.io/napse-docs/custom-strings/get-strings
