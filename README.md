# MBAM Enhanced Scanner

A local Windows security companion that drives the real Malwarebytes scanner and adds extra on-demand checks in one place.

> **Important:** This project does **not** replace Malwarebytes, Windows Defender, or real-time antivirus protection. It does not contain Malwarebytes signatures, drivers, or proprietary engine code. It orchestrates the installed Malwarebytes/Defender tools and adds local audit checks.

## What it does

**MBAM Enhanced Scanner** (`MBAMEnhanced.exe`) runs a 4-step local scan workflow:

1. **Malwarebytes Threat Scan** - launches/focuses Malwarebytes, starts a Threat Scan, waits for completion, and records detections from the latest report.
2. **Windows Defender Quick Scan** - second-opinion scan via `MpCmdRun.exe`.
3. **Autorun / persistence audit** - checks Run/RunOnce registry keys, Startup folders, scheduled tasks, and automatic non-Windows services.
4. **Recent-file & SHA-256 blocklist audit** - scans recently created/modified EXEs, DLLs, scripts, and shortcuts (default: 14 days), flags double-extension names (e.g. `invoice.pdf.exe`), and matches hashes against `blocklist.txt`.

## Features

- Dark UI with live protection status (Defender / MBAM / Web protection)
- Step-by-step progress and color-coded scan log
- One-click enhanced scan + individual scan actions
- Defender Quick/Full/Custom scan buttons
- Folder hash scan against a local SHA-256 blocklist
- Autorun audit and recent executable/script audit
- Quarantine view with restore support
- Local consolidated reports (`reports/`)

## Files

- `MBAMEnhanced.cs` - main enhanced scanner source
- `MBAMEnhanced.exe` - built Windows executable (if included in release)
- `LocalScanner.cs` - earlier standalone Defender/hash/audit version
- `LocalScanner.exe` - built standalone version (if included in release)
- `blocklist.txt` - local SHA-256 blocklist (one hash per line, `#` comments)
- `reports/` - scan reports (created at runtime)
- `quarantine/` - quarantined files + index (created at runtime)

## Requirements

- Windows 10/11
- .NET Framework (for the included EXE / `csc.exe` build)
- Malwarebytes installed (for Malwarebytes scan steps)
- Windows Defender available (for Defender scan steps)

## Build (Windows)

Build with the .NET Framework C# compiler (`csc.exe`):

```powershell
# Example (adjust path to your installed .NET Framework version)
$CSC = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $CSC /nologo /target:winexe /out:MBAMEnhanced.exe MBAMEnhanced.cs
& $CSC /nologo /target:winexe /out:LocalScanner.exe LocalScanner.cs
```

## Usage

1. Run `MBAMEnhanced.exe` (recommended: as Administrator for full scan/quarantine access).
2. Click **ENHANCED SCAN** for the full 4-step workflow.
3. Review the log and report in `reports/`.
4. Use quarantine/restore only for files you are sure about.

## Safety & scope

- **Local only:** no web protection and no network code added by this tool.
- **No fake protection:** it reports what the underlying tools/checks actually did.
- **Not a replacement for AV:** keep real-time protection enabled.
- **Use caution:** quarantine/restore actions can affect files; review before acting.

## License

MIT License. See [LICENSE](./LICENSE).
