using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace LocalScanner
{
    public class MainForm : Form
    {
        private TextBox logBox;
        private TextBox hashBox;
        private Label statusLabel;
        private Button quickBtn, fullBtn, customBtn, hashScanBtn, autorunBtn, restoreBtn, clearLogBtn, openReportsBtn;
        private volatile bool busy = false;
        private string baseDir;
        private string reportsDir;
        private string quarantineDir;
        private string blocklistPath;
        private StringBuilder report = new StringBuilder();

        public MainForm()
        {
            baseDir = AppDomain.CurrentDomain.BaseDirectory;
            reportsDir = Path.Combine(baseDir, "reports");
            quarantineDir = Path.Combine(baseDir, "quarantine");
            blocklistPath = Path.Combine(baseDir, "blocklist.txt");
            Directory.CreateDirectory(reportsDir);
            Directory.CreateDirectory(quarantineDir);
            if (!File.Exists(blocklistPath))
            {
                File.WriteAllText(blocklistPath,
                    "# LocalScanner SHA-256 blocklist (one hash per line, # = comment)\r\n" +
                    "# Add hashes of files you want flagged and quarantined.\r\n", Encoding.UTF8);
            }

            Text = "LocalScanner - offline on-demand scanner (no web protection)";
            Width = 940;
            Height = 640;
            StartPosition = FormStartPosition.CenterScreen;
            Icon = SystemIcons.Shield;

            var top = new Panel { Dock = DockStyle.Top, Height = 160, Padding = new Padding(8) };

            quickBtn = new Button { Text = "Quick Scan (Defender)", Left = 10, Top = 10, Width = 165, Height = 32 };
            fullBtn = new Button { Text = "Full Scan (Defender)", Left = 185, Top = 10, Width = 165, Height = 32 };
            customBtn = new Button { Text = "Scan File / Folder", Left = 360, Top = 10, Width = 145, Height = 32 };
            hashScanBtn = new Button { Text = "Hash Scan Folder", Left = 515, Top = 10, Width = 145, Height = 32 };
            autorunBtn = new Button { Text = "Autorun Audit", Left = 670, Top = 10, Width = 130, Height = 32 };
            restoreBtn = new Button { Text = "Restore Quarantine", Left = 810, Top = 10, Width = 115, Height = 32 };

            var lbl = new Label { Text = "Hash scan target folder:", Left = 10, Top = 55, Width = 145 };
            hashBox = new TextBox { Left = 160, Top = 52, Width = 580, Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
            var browseBtn = new Button { Text = "Browse...", Left = 750, Top = 50, Width = 90, Height = 26 };
            browseBtn.Click += (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { SelectedPath = Directory.Exists(hashBox.Text) ? hashBox.Text : "" })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK) hashBox.Text = fbd.SelectedPath;
                }
            };

            clearLogBtn = new Button { Text = "Clear log", Left = 10, Top = 95, Width = 90 };
            openReportsBtn = new Button { Text = "Open reports", Left = 110, Top = 95, Width = 105 };
            var openBlocklistBtn = new Button { Text = "Edit blocklist", Left = 225, Top = 95, Width = 105 };
            var openQuarantineBtn = new Button { Text = "Open quarantine", Left = 340, Top = 95, Width = 115 };

            statusLabel = new Label { Text = "Status: idle. No web/network protection - local scans only.", Left = 10, Top = 132, Width = 900, ForeColor = Color.DarkGreen };

            quickBtn.Click += (s, e) => RunDefenderScan(1, "Quick Scan");
            fullBtn.Click += (s, e) => RunDefenderScan(2, "Full Scan");
            customBtn.Click += (s, e) =>
            {
                using (var ofd = new OpenFileDialog { Title = "Select a file to scan (or cancel to pick a folder)", CheckFileExists = false, FileName = "Select folder" })
                {
                    if (ofd.ShowDialog(this) == DialogResult.OK && File.Exists(ofd.FileName))
                    {
                        RunDefenderScan(3, "Custom File Scan", ofd.FileName);
                        return;
                    }
                }
                using (var fbd = new FolderBrowserDialog { Description = "Select a folder to scan with Windows Defender" })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK) RunDefenderScan(3, "Custom Folder Scan", fbd.SelectedPath);
                }
            };
            hashScanBtn.Click += (s, e) => RunHashScan();
            autorunBtn.Click += (s, e) => RunAutorunAudit();
            restoreBtn.Click += (s, e) => RestoreQuarantine();
            clearLogBtn.Click += (s, e) => { logBox.Clear(); report.Clear(); };
            openReportsBtn.Click += (s, e) => OpenFolder(reportsDir);
            openBlocklistBtn.Click += (s, e) => OpenFileInNotepad(blocklistPath);
            openQuarantineBtn.Click += (s, e) => OpenFolder(quarantineDir);

            top.Controls.AddRange(new Control[] { quickBtn, fullBtn, customBtn, hashScanBtn, autorunBtn, restoreBtn,
                lbl, hashBox, browseBtn, clearLogBtn, openReportsBtn, openBlocklistBtn, openQuarantineBtn, statusLabel });

            logBox = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both,
                Font = new Font("Consolas", 9f), WordWrap = false, BackColor = Color.FromArgb(250, 250, 250) };

            var bottom = new Label { Dock = DockStyle.Bottom, Height = 30,
                Text = "  Uses the built-in Windows Defender engine (MpCmdRun.exe) + local SHA-256 checks + autorun audit. No web protection, no network traffic.",
                TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.DimGray };

            Controls.Add(logBox);
            Controls.Add(bottom);
            Controls.Add(top);

            FormClosing += (s, e) => { if (busy) { MessageBox.Show("A scan is still running. Please wait for it to finish.", "Busy"); e.Cancel = true; } };

            Log("LocalScanner ready.");
            Log("This is a local on-demand scanner, NOT a replacement for Malwarebytes or a real-time AV driver.");
            Log("Windows Defender engine: " + (File.Exists(GetMpCmdRun()) ? "found" : "NOT FOUND"));
        }

        private static string GetMpCmdRun()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            return Path.Combine(pf, "Windows Defender", "MpCmdRun.exe");
        }

        private void SetBusy(bool b, string status)
        {
            busy = b;
            quickBtn.Enabled = !b; fullBtn.Enabled = !b; customBtn.Enabled = !b;
            hashScanBtn.Enabled = !b; autorunBtn.Enabled = !b; restoreBtn.Enabled = !b;
            statusLabel.Text = status;
            statusLabel.ForeColor = b ? Color.DarkOrange : Color.DarkGreen;
            Application.DoEvents();
        }

        private void RunDefenderScan(int scanType, string name, string fileOrFolder = null)
        {
            if (busy) return;
            string exe = GetMpCmdRun();
            if (!File.Exists(exe)) { Log("ERROR: Windows Defender MpCmdRun.exe not found at " + exe); return; }

            var args = "-Scan -ScanType " + scanType;
            if (scanType == 3 && !string.IsNullOrEmpty(fileOrFolder)) args += " -File \"" + fileOrFolder + "\"";
            report.Clear();
            Log("=== " + name + " (Windows Defender engine) ===");
            Log("Command: \"" + exe + "\" " + args);
            SetBusy(true, "Status: running " + name + "...");

            Thread t = new Thread(() =>
            {
                int exit = 0;
                string output = "";
                try
                {
                    var psi = new ProcessStartInfo(exe, args)
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        StandardOutputEncoding = Encoding.UTF8,
                        StandardErrorEncoding = Encoding.UTF8
                    };
                    using (var p = Process.Start(psi))
                    {
                        output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                        p.WaitForExit();
                        exit = p.ExitCode;
                    }
                }
                catch (Exception ex) { output = "ERROR: " + ex.Message; exit = -1; }

                BeginInvoke(new Action(() =>
                {
                    Log(output.Trim());
                    Log("Exit code: " + exit + (exit == 0 ? " (completed; check output above for threat findings)" : " (nonzero - may need Administrator or scan was interrupted)"));
                    SaveReport(name);
                    SetBusy(false, "Status: idle. Last: " + name + " (exit " + exit + "). No web protection.");
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunHashScan()
        {
            if (busy) return;
            string dir = hashBox.Text.Trim();
            if (!Directory.Exists(dir)) { Log("ERROR: folder does not exist: " + dir); return; }
            HashSet<string> hashes = LoadBlocklist();
            report.Clear();
            Log("=== Local SHA-256 blocklist scan ===");
            Log("Target: " + dir);
            Log("Blocklist entries: " + hashes.Count + " (" + blocklistPath + ")");
            if (hashes.Count == 0) { Log("Blocklist is empty. Add SHA-256 hashes to blocklist.txt to flag files."); SaveReport("Hash Scan"); return; }
            SetBusy(true, "Status: hashing files...");

            Thread t = new Thread(() =>
            {
                int scanned = 0, matches = 0, errors = 0;
                var findings = new List<string>();
                try
                {
                    foreach (string f in EnumerateFilesSafe(dir))
                    {
                        if (busy == false) break;
                        try
                        {
                            string h = Sha256File(f);
                            scanned++;
                            if (hashes.Contains(h))
                            {
                                matches++;
                                findings.Add(f);
                                Log("MATCH (blocked hash): " + f + "  [" + h + "]");
                            }
                        }
                        catch { errors++; }
                    }
                }
                catch (Exception ex) { Log("Scan error: " + ex.Message); }

                BeginInvoke(new Action(() =>
                {
                    Log("Done. Files hashed: " + scanned + ", matches: " + matches + ", unreadable: " + errors);
                    if (matches > 0)
                    {
                        var res = MessageBox.Show(this, matches + " blocked-hash match(es) found. Move them to quarantine?", "Matches found", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                        if (res == DialogResult.Yes) QuarantineFiles(findings);
                    }
                    SaveReport("Hash Scan");
                    SetBusy(false, "Status: idle. Last: Hash scan (" + matches + " matches). No web protection.");
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunAutorunAudit()
        {
            if (busy) return;
            report.Clear();
            Log("=== Autorun / persistence audit ===");
            var entries = new List<string>();
            string[] keys = new string[] {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
            };
            RegistryKey[] roots = new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine };
            foreach (var root in roots)
            {
                foreach (var sub in keys)
                {
                    try
                    {
                        using (RegistryKey k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            foreach (string name in k.GetValueNames())
                            {
                                object v = k.GetValue(name);
                                string line = root.Name + "\\" + sub + " :: " + name + " = " + (v == null ? "" : v.ToString());
                                entries.Add(line);
                                Log(line);
                            }
                        }
                    }
                    catch { }
                }
            }

            string[] startupDirs = new string[] {
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            };
            foreach (string d in startupDirs)
            {
                if (!Directory.Exists(d)) continue;
                Log("-- Startup folder: " + d);
                foreach (string f in Directory.GetFiles(d))
                {
                    var line = f + "  (" + new FileInfo(f).Length + " bytes)";
                    entries.Add(line);
                    Log(line);
                }
            }

            Log("-- Scheduled tasks (system Tasks folder):");
            string tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            if (Directory.Exists(tasksDir))
            {
                foreach (string f in EnumerateFilesSafe(tasksDir))
                {
                    var line = "TASK: " + f.Substring(tasksDir.Length).TrimStart('\\');
                    entries.Add(line);
                    Log(line);
                }
            }

            Log("-- Automatic services (non-Windows path):");
            try
            {
                foreach (var svc in ServiceController.GetServices())
                {
                    if (svc.StartType != ServiceStartMode.Automatic) continue;
                    string path = "";
                    try
                    {
                        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc.ServiceName))
                        {
                            if (k != null) path = (k.GetValue("ImagePath") ?? "").ToString();
                        }
                    }
                    catch { }
                    if (!string.IsNullOrEmpty(path) && path.IndexOf(@"\Windows\", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        var line = "SERVICE: " + svc.ServiceName + " = " + path;
                        entries.Add(line);
                        Log(line);
                    }
                }
            }
            catch (Exception ex) { Log("Service audit error: " + ex.Message); }

            Log("Autorun audit complete: " + entries.Count + " entries.");
            SaveReport("Autorun Audit");
            SetBusy(false, "Status: idle. Last: Autorun audit. No web protection.");
        }

        private HashSet<string> LoadBlocklist()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(blocklistPath)) return set;
            foreach (string raw in File.ReadAllLines(blocklistPath))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                string[] parts = line.Split(new char[] { '#', ' ', '\t' }, 2);
                string h = parts[0].Trim();
                if (h.Length == 64) set.Add(h);
            }
            return set;
        }

        private static string Sha256File(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(path))
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        private static IEnumerable<string> EnumerateFilesSafe(string root)
        {
            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string[] files;
                string[] dirs;
                try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); }
                catch { continue; }
                foreach (string f in files) yield return f;
                foreach (string d in dirs) stack.Push(d);
            }
        }

        private void QuarantineFiles(List<string> files)
        {
            string index = Path.Combine(quarantineDir, "index.txt");
            int moved = 0;
            using (var sw = new StreamWriter(index, true, Encoding.UTF8))
            {
                foreach (string f in files)
                {
                    try
                    {
                        if (!File.Exists(f)) continue;
                        string name = Path.GetFileName(f);
                        string dest = Path.Combine(quarantineDir, DateTime.Now.ToString("yyyyMMdd_HHmmss_fff") + "_" + name);
                        File.Move(f, dest);
                        sw.WriteLine(dest + "\t" + f);
                        Log("Quarantined: " + f + " -> " + dest);
                        moved++;
                    }
                    catch (Exception ex) { Log("Quarantine failed for " + f + ": " + ex.Message); }
                }
            }
            Log("Quarantined " + moved + " file(s).");
        }

        private void RestoreQuarantine()
        {
            string index = Path.Combine(quarantineDir, "index.txt");
            if (!File.Exists(index)) { Log("Quarantine index is empty."); return; }
            var lines = new List<string>(File.ReadAllLines(index));
            if (lines.Count == 0) { Log("Quarantine is empty."); return; }
            int restored = 0;
            var remaining = new List<string>();
            foreach (string line in lines)
            {
                string[] parts = line.Split('\t');
                if (parts.Length != 2) { remaining.Add(line); continue; }
                string q = parts[0], orig = parts[1];
                try
                {
                    if (!File.Exists(q)) { Log("Missing quarantined file: " + q); continue; }
                    if (File.Exists(orig)) { Log("Original path already exists, keeping quarantined copy: " + orig); remaining.Add(line); continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(orig));
                    File.Move(q, orig);
                    Log("Restored: " + orig);
                    restored++;
                }
                catch (Exception ex) { Log("Restore failed: " + ex.Message); remaining.Add(line); }
            }
            File.WriteAllLines(index, remaining.ToArray(), Encoding.UTF8);
            Log("Restored " + restored + " file(s); " + remaining.Count + " still quarantined.");
        }

        private void SaveReport(string title)
        {
            try
            {
                string path = Path.Combine(reportsDir, "scan_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt");
                File.WriteAllText(path, "LocalScanner report - " + title + "\r\n" + DateTime.Now.ToString("F") + "\r\n\r\n" + report.ToString(), Encoding.UTF8);
                Log("Report saved: " + path);
            }
            catch { }
        }

        private void OpenFolder(string path)
        {
            try { Directory.CreateDirectory(path); Process.Start("explorer.exe", path); } catch (Exception ex) { Log("Open error: " + ex.Message); }
        }

        private void OpenFileInNotepad(string path)
        {
            try { Process.Start("notepad.exe", path); } catch (Exception ex) { Log("Open error: " + ex.Message); }
        }

        private void Log(string msg)
        {
            string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            report.AppendLine(line);
            if (logBox.InvokeRequired)
            {
                try { logBox.BeginInvoke(new Action(() => logBox.AppendText(line + Environment.NewLine))); } catch { }
                return;
            }
            logBox.AppendText(line + Environment.NewLine);
        }

        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
