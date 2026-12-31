MBAM Enhanced Scanner (MBAMEnhanced.exe)
========================================

A local companion app that drives the REAL Malwarebytes scanner and adds extra
local security checks on top. No web/network protection, no network traffic.

UI (v2): dark rounded-card layout with live protection pills (Defender / MBAM /
Web protection), 4 status stat cards, step-by-step progress bar, and a
color-coded scan log.

Files:
- MBAMEnhanced.exe  <- use this one (enhanced Malwarebytes companion)
- MBAMEnhanced.cs   <- source
- LocalScanner.exe  <- earlier standalone Defender/hash/audit version
- LocalScanner.cs   <- its source
- blocklist.txt     <- your SHA-256 blocklist (one hash per line, # comments)
- reports\          <- consolidated scan reports
- quarantine\       <- quarantined files + index.txt (with Restore button)

Why "companion" and not a modified Malwarebytes:
Malwarebytes' scanning engine, signature database, cloud reputation and kernel
drivers are proprietary; they cannot be rewritten or patched from here. This
tool does NOT fake protection. It runs Malwarebytes' own Threat Scan (including
when the consumer edition has no CLI, via its UI) and adds checks Malwarebytes'
quick Threat Scan does not emphasize, all in one click and one report.

What the ENHANCED SCAN button does (4 steps):
1. Malwarebytes Threat Scan - launches/focuses Malwarebytes, starts its Threat
   Scan, waits for completion, and records the latest report's detections.
2. Windows Defender Quick Scan - second-opinion engine via MpCmdRun.exe.
3. Autorun / persistence audit - Run/RunOnce registry keys, Startup folders,
   scheduled tasks, and automatic non-Windows services.
4. Recent-file & SHA-256 blocklist audit - recently created/modified EXEs,
   DLLs, scripts and shortcuts (default 14 days), double-extension warnings
   (e.g. "invoice.pdf.exe"), and hash matching against blocklist.txt.

Extra buttons:
- Malwarebytes Threat Scan only
- Defender Quick / Full / Custom File-or-Folder scan
- Hash Scan Folder (full recursive SHA-256 check against blocklist.txt)
- Autorun Audit
- Recent EXE / Scripts
- Restore Quarantine
- Edit blocklist / Open reports / Quarantine folder

Safety notes:
- Local only. No web protection and no network code.
- It does NOT replace real-time antivirus protection. Keep Windows Defender
  (currently active) or Malwarebytes real-time protection enabled.
- Run as Administrator if Defender Full Scan or quarantining system files is
  blocked by permissions.
- Only quarantine files you are sure about; Restore is available.

Built with the Windows .NET Framework csc.exe on this machine.
