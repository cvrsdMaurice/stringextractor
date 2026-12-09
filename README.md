# 🔍 StringExtractor — English

**Version 1.1.1** · Windows 10/11 · .NET Framework 4.8

Extract file hashes, PE values, and file references through a clean, modern interface.

---

## ⚡ Usage

1. Open **String Extractor EN.exe**.
2. Select a file or **drag and drop** it into the window.
3. Copy individual values using the copy icons, or select **Copy all**.

### 📋 Extracted Values

**Name → Size → MD5 → DPS → PCASVC → Sha1 → Sha256**

- **Size** — Exact file size in bytes.
- **MD5 / Sha1 / Sha256** — Hashes of the selected file.
- **DPS** — PE timestamp formatted as `yyyy/MM/dd:HH:mm:ss`.
- **PCASVC** — PE `SizeOfImage` displayed in hexadecimal.

Files without a valid PE header still show hashes and file size. **DPS** and **PCASVC** are marked as unavailable.

## 🔗 Explorer References

Explore extracted **filenames, paths, and DLL imports**. Each entry distinguishes DLL imports, delay-loaded imports, and text references.

- **Open details**, double-click, or press **Enter** to view all relations and imported functions for a selected reference.
- Use **Copy reference** or **Copy all details** inside the detail window.
- Search references and function names using the filter.
- Select **Copy results** to copy the currently filtered references.

## ⌨️ Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl + O` | Select a file |
| `Ctrl + Shift + C` | Copy all results or all details in the detail window |
| `Enter` | Open the selected reference |
| `Esc` | Cancel analysis or close the detail window |

## ⚙️ Technical Details

Files are analyzed **locally** and are **never executed**. The loading animation lasts approximately **three seconds** for small files. Larger files may take longer.

Text references are extracted from **ASCII** and **UTF-16 LE**. Encrypted, packed, or runtime-generated references may be absent.

| Extraction Limit | Maximum |
| :--- | ---: |
| Unique text references | 20,000 |
| Imported libraries | 512 |
| Imported functions overall | 32,768 |
| Functions per library | 4,096 |

Reached limits are reported.

---

© **cvrsd.maurice** — All rights reserved.
