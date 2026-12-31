using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Automation;
using System.Windows.Forms;
using Microsoft.Win32;

namespace MBAMEnhanced
{
    public class ModernButton : Button
    {
        private bool hover;
        private Color normal, hoverColor, border;
        public ModernButton(string text, Color fill, Color hoverFill, Color borderColor, Color textColor, int radius = 8)
        {
            Text = text;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            BackColor = fill;
            ForeColor = textColor;
            Font = new Font("Segoe UI Semibold", 9f);
            normal = fill; hoverColor = hoverFill; border = borderColor;
            Radius = radius;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            Cursor = Cursors.Hand;
            Margin = new Padding(0);
        }
        public int Radius { get; set; }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs pevent)
        {
            var g = pevent.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent == null ? normal : Parent.BackColor);
            using (var path = RoundedRect(new Rectangle(1, 1, Width - 3, Height - 3), Radius))
            {
                using (var brush = new SolidBrush(hover || !Enabled ? hoverColor : normal)) g.FillPath(brush, path);
                using (var pen = new Pen(border, 1)) g.DrawPath(pen, path);
            }
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            using (var tb = new SolidBrush(Enabled ? ForeColor : Color.FromArgb(110, 120, 135)))
                g.DrawString(Text, Font, tb, new RectangleF(2, 2, Width - 4, Height - 4), sf);
        }
        private static GraphicsPath RoundedRect(Rectangle r, int rad)
        {
            var p = new GraphicsPath();
            int d = Math.Min(rad * 2, Math.Min(r.Width, r.Height));
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }
    }

    public class Card : Panel
    {
        public Card(int radius = 10)
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            BackColor = Color.FromArgb(32, 39, 50);
            Radius = radius;
        }
        public int Radius { get; set; }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent == null ? BackColor : Parent.BackColor);
            using (var path = new GraphicsPath())
            {
                int r = Math.Min(Radius * 2, Math.Min(Width, Height));
                path.AddArc(1, 1, r, r, 180, 90);
                path.AddArc(Width - r - 1, 1, r, r, 270, 90);
                path.AddArc(Width - r - 1, Height - r - 1, r, r, 0, 90);
                path.AddArc(1, Height - r - 1, r, r, 90, 90);
                path.CloseFigure();
                using (var b = new SolidBrush(BackColor)) g.FillPath(b, path);
                using (var p = new Pen(Color.FromArgb(58, 68, 84), 1)) g.DrawPath(p, path);
            }
        }
    }

    public class MainForm : Form
    {
        private RichTextBox logBox;
        private TextBox hashBox;
        private NumericUpDown recentDaysBox;
        private Label statusLabel, stepLabel, pillDefender, pillMbam, pillWeb;
        private Label statMbam, statDefender, statAutorun, statHash;
        private ProgressBar progressBar;
        private ModernButton enhancedBtn, mbamBtn, quickBtn, fullBtn, customBtn, hashScanBtn, autorunBtn, recentBtn, restoreBtn;
        private volatile bool busy = false;
        private string baseDir, reportsDir, quarantineDir, blocklistPath;
        private StringBuilder report = new StringBuilder();
        private readonly Color bg = Color.FromArgb(20, 25, 33);
        private readonly Color card = Color.FromArgb(32, 39, 50);
        private readonly Color accent = Color.FromArgb(46, 196, 182);
        private readonly Color accentHover = Color.FromArgb(62, 220, 204);
        private readonly Color textMain = Color.FromArgb(230, 237, 245);
        private readonly Color textDim = Color.FromArgb(145, 158, 176);

        public MainForm()
        {
            baseDir = AppDomain.CurrentDomain.BaseDirectory;
            reportsDir = Path.Combine(baseDir, "reports");
            quarantineDir = Path.Combine(baseDir, "quarantine");
            blocklistPath = Path.Combine(baseDir, "blocklist.txt");
            Directory.CreateDirectory(reportsDir);
            Directory.CreateDirectory(quarantineDir);
            if (!File.Exists(blocklistPath))
                File.WriteAllText(blocklistPath, "# SHA-256 blocklist (one hash per line, # = comment)\r\n", Encoding.UTF8);

            Text = "MBAM Enhanced Scanner";
            Width = 1120;
            Height = 740;
            MinimumSize = new Size(960, 620);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = bg;
            Icon = SystemIcons.Shield;
            Font = new Font("Segoe UI", 9f);

            var header = new Panel { Dock = DockStyle.Top, Height = 78, BackColor = Color.FromArgb(26, 33, 43), Padding = new Padding(20, 12, 20, 8) };
            var title = new Label { Text = "MBAM ENHANCED SCANNER", Left = 22, Top = 12, AutoSize = true,
                Font = new Font("Segoe UI Semibold", 16f), ForeColor = textMain };
            var subtitle = new Label { Text = "Malwarebytes engine  +  Windows Defender  +  local deep audit", Left = 22, Top = 42, AutoSize = true,
                Font = new Font("Segoe UI", 9f), ForeColor = textDim };

            pillDefender = MakePill("DEFENDER: CHECKING", Color.FromArgb(60, 70, 85), 300);
            pillMbam = MakePill("MBAM: CHECKING", Color.FromArgb(60, 70, 85), 470);
            pillWeb = MakePill("WEB PROTECTION: OFF", Color.FromArgb(42, 70, 66), 625);
            header.Controls.AddRange(new Control[] { title, subtitle, pillDefender, pillMbam, pillWeb });

            var body = new Panel { Dock = DockStyle.Fill, BackColor = bg, Padding = new Padding(18, 14, 18, 10) };

            // Left rail: actions
            var rail = new Panel { Dock = DockStyle.Left, Width = 270, BackColor = bg };
            var railTitle = new Label { Text = "SCAN ACTIONS", Left = 0, Top = 2, Width = 250, ForeColor = textDim,
                Font = new Font("Segoe UI Semibold", 8.5f) };
            enhancedBtn = new ModernButton("ENHANCED FULL SCAN", accent, accentHover, accent, Color.FromArgb(12, 30, 30), 10) { Left = 0, Top = 24, Width = 250, Height = 48, Font = new Font("Segoe UI Semibold", 10f) };
            mbamBtn = new ModernButton("Malwarebytes Threat Scan", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 84, Width = 250, Height = 38 };
            quickBtn = new ModernButton("Defender Quick Scan", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 130, Width = 250, Height = 38 };
            fullBtn = new ModernButton("Defender Full Scan", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 176, Width = 250, Height = 38 };
            customBtn = new ModernButton("Scan File / Folder", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 222, Width = 250, Height = 38 };

            var sep = new Label { Text = "LOCAL AUDITS", Left = 0, Top = 276, Width = 250, ForeColor = textDim, Font = new Font("Segoe UI Semibold", 8.5f) };
            hashScanBtn = new ModernButton("SHA-256 Hash Scan", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 298, Width = 250, Height = 36 };
            autorunBtn = new ModernButton("Autorun / Persistence Audit", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 342, Width = 250, Height = 36 };
            recentBtn = new ModernButton("Recent EXE / Scripts", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 386, Width = 250, Height = 36 };
            restoreBtn = new ModernButton("Restore Quarantine", card, Color.FromArgb(46, 56, 70), Color.FromArgb(64, 76, 94), textMain) { Left = 0, Top = 430, Width = 250, Height = 36 };

            var targets = new Card { Left = 0, Top = 484, Width = 250, Height = 118 };
            var tTitle = new Label { Text = "SCAN TARGETS", Left = 12, Top = 10, ForeColor = textDim, Font = new Font("Segoe UI Semibold", 8.5f) };
            var lblHash = new Label { Text = "Hash folder", Left = 12, Top = 30, ForeColor = textMain, AutoSize = true };
            hashBox = new TextBox { Left = 12, Top = 48, Width = 226, Height = 24, BackColor = Color.FromArgb(22, 28, 37), ForeColor = textMain, BorderStyle = BorderStyle.FixedSingle, Font = new Font("Consolas", 8.5f), Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
            var browseBtn = new ModernButton("...", Color.FromArgb(50, 60, 75), Color.FromArgb(66, 78, 96), Color.FromArgb(72, 84, 102), textMain, 5) { Left = 210, Top = 48, Width = 28, Height = 24 };
            browseBtn.Click += (s, e) => { using (var fbd = new FolderBrowserDialog { SelectedPath = Directory.Exists(hashBox.Text) ? hashBox.Text : "" }) { if (fbd.ShowDialog(this) == DialogResult.OK) hashBox.Text = fbd.SelectedPath; } };
            var lblDays = new Label { Text = "Recent window (days)", Left = 12, Top = 80, ForeColor = textMain, AutoSize = true };
            recentDaysBox = new NumericUpDown { Left = 178, Top = 77, Width = 60, Height = 24, Minimum = 1, Maximum = 365, Value = 14, BackColor = Color.FromArgb(22, 28, 37), ForeColor = textMain, BorderStyle = BorderStyle.FixedSingle };
            targets.Controls.AddRange(new Control[] { tTitle, lblHash, hashBox, browseBtn, lblDays, recentDaysBox });
            rail.Controls.AddRange(new Control[] { railTitle, enhancedBtn, mbamBtn, quickBtn, fullBtn, customBtn, sep, hashScanBtn, autorunBtn, recentBtn, restoreBtn, targets });

            // Right area: stats + progress + log
            var right = new Panel { Dock = DockStyle.Fill, BackColor = bg, Padding = new Padding(18, 0, 0, 0) };

            var statRow = new Panel { Dock = DockStyle.Top, Height = 96, BackColor = bg };
            statMbam = AddStat(statRow, 0, "MALWARE BYTES", "Ready", accent);
            statDefender = AddStat(statRow, 1, "WINDOWS DEFENDER", "Ready", accent);
            statAutorun = AddStat(statRow, 2, "AUTORUN ENTRIES", "-", Color.FromArgb(120, 180, 255));
            statHash = AddStat(statRow, 3, "HASH MATCHES", "-", Color.FromArgb(255, 180, 90));

            var progressCard = new Card { Dock = DockStyle.Top, Height = 76, Margin = new Padding(0) };
            stepLabel = new Label { Text = "Ready to scan", Left = 16, Top = 12, Width = 740, AutoSize = true, ForeColor = textMain, Font = new Font("Segoe UI Semibold", 10f) };
            statusLabel = new Label { Text = "Local only - no web protection", Left = 16, Top = 36, Width = 740, AutoSize = true, ForeColor = textDim };
            progressBar = new ProgressBar { Left = 16, Top = 58, Width = 780, Height = 8, Minimum = 0, Maximum = 100, Value = 0, ForeColor = accent, BackColor = Color.FromArgb(48, 58, 72), Style = ProgressBarStyle.Continuous };
            progressCard.Controls.AddRange(new Control[] { stepLabel, statusLabel, progressBar });

            var logCard = new Card { Dock = DockStyle.Fill, Margin = new Padding(0, 12, 0, 0) };
            var logHeader = new Label { Text = "SCAN OUTPUT", Left = 16, Top = 10, AutoSize = true, ForeColor = textDim, Font = new Font("Segoe UI Semibold", 8.5f) };
            var clearLogBtn = new ModernButton("Clear", Color.FromArgb(44, 54, 68), Color.FromArgb(58, 70, 88), Color.FromArgb(64, 76, 94), textMain, 6) { Left = 700, Top = 6, Width = 64, Height = 24 };
            clearLogBtn.Click += (s, e) => { logBox.Clear(); report.Clear(); };
            var openReportsBtn = new ModernButton("Reports", Color.FromArgb(44, 54, 68), Color.FromArgb(58, 70, 88), Color.FromArgb(64, 76, 94), textMain, 6) { Left = 770, Top = 6, Width = 72, Height = 24 };
            openReportsBtn.Click += (s, e) => OpenFolder(reportsDir);
            var editBlocklistBtn = new ModernButton("Blocklist", Color.FromArgb(44, 54, 68), Color.FromArgb(58, 70, 88), Color.FromArgb(64, 76, 94), textMain, 6) { Left = 848, Top = 6, Width = 72, Height = 24 };
            editBlocklistBtn.Click += (s, e) => { try { Process.Start("notepad.exe", blocklistPath); } catch { } };
            var openQuarantineBtn = new ModernButton("Quarantine", Color.FromArgb(44, 54, 68), Color.FromArgb(58, 70, 88), Color.FromArgb(64, 76, 94), textMain, 6) { Left = 926, Top = 6, Width = 80, Height = 24 };
            openQuarantineBtn.Click += (s, e) => OpenFolder(quarantineDir);

            logBox = new RichTextBox { Left = 12, Top = 36, Width = 1006, Height = 400, ReadOnly = true,
                BackColor = Color.FromArgb(22, 28, 37), ForeColor = textMain, BorderStyle = BorderStyle.None,
                Font = new Font("Consolas", 9f), ScrollBars = RichTextBoxScrollBars.Both, WordWrap = false };
            logBox.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            logCard.Resize += (s, e) => { logBox.Width = logCard.Width - 24; logBox.Height = logCard.Height - 48; };
            logCard.Controls.AddRange(new Control[] { logHeader, clearLogBtn, openReportsBtn, editBlocklistBtn, openQuarantineBtn, logBox });

            right.Controls.Add(logCard);
            right.Controls.Add(progressCard);
            right.Controls.Add(statRow);
            body.Controls.Add(right);
            body.Controls.Add(rail);
            Controls.Add(body);
            Controls.Add(header);

            FormClosing += (s, e) => { if (busy) { MessageBox.Show("A scan is still running. Please wait for it to finish.", "Busy"); e.Cancel = true; } };

            enhancedBtn.Click += (s, e) => RunEnhancedFullScan();
            mbamBtn.Click += (s, e) => RunMalwarebytesScanOnly();
            quickBtn.Click += (s, e) => RunDefenderScan(1, "Defender Quick Scan");
            fullBtn.Click += (s, e) => RunDefenderScan(2, "Defender Full Scan");
            customBtn.Click += (s, e) =>
            {
                using (var ofd = new OpenFileDialog { Title = "Select a file (or cancel to choose a folder)", CheckFileExists = false, FileName = "Select folder" })
                {
                    if (ofd.ShowDialog(this) == DialogResult.OK && File.Exists(ofd.FileName)) { RunDefenderScan(3, "Defender Custom File Scan", ofd.FileName); return; }
                }
                using (var fbd = new FolderBrowserDialog()) { if (fbd.ShowDialog(this) == DialogResult.OK) RunDefenderScan(3, "Defender Custom Folder Scan", fbd.SelectedPath); }
            };
            hashScanBtn.Click += (s, e) => RunHashScan();
            autorunBtn.Click += (s, e) => RunAutorunAudit();
            recentBtn.Click += (s, e) => RunRecentFileAudit();
            restoreBtn.Click += (s, e) => RestoreQuarantine();

            RefreshHealthPills();
            Log("MBAM Enhanced Scanner ready.");
            Log("Runs Malwarebytes' own Threat Scan, then adds Windows Defender + autorun/recent-file/hash audits.");
            Log("Malwarebytes: " + (File.Exists(GetMbamPath()) ? "installed" : "NOT FOUND") + " | Defender engine: " + (File.Exists(GetMpCmdRun()) ? "found" : "NOT FOUND"));
        }

        private Label MakePill(string text, Color fill, int left)
        {
            return new Label { Text = text, Left = left, Top = 34, Width = 145, Height = 26, TextAlign = ContentAlignment.MiddleCenter,
                BackColor = fill, ForeColor = Color.FromArgb(225, 235, 240), Font = new Font("Segoe UI Semibold", 8f) };
        }

        private Label AddStat(Panel row, int index, string title, string value, Color accentColor)
        {
            int w = (row.Width - 40) / 4;
            var c = new Card { Left = index * (w + 12), Top = 4, Width = w, Height = 84 };
            var bar = new Panel { Left = 0, Top = 0, Width = 4, Height = 84, BackColor = accentColor };
            var t = new Label { Text = title, Left = 16, Top = 14, AutoSize = true, ForeColor = textDim, Font = new Font("Segoe UI Semibold", 8.5f) };
            var v = new Label { Text = value, Left = 16, Top = 36, Width = w - 28, AutoSize = true, ForeColor = textMain, Font = new Font("Segoe UI Semibold", 15f) };
            c.Controls.AddRange(new Control[] { bar, t, v });
            row.Controls.Add(c);
            row.Resize += (s, e) =>
            {
                int nw = (row.Width - 36) / 4;
                c.Width = nw; c.Left = index * (nw + 12); v.Width = nw - 28;
            };
            return v;
        }

        private void RefreshHealthPills()
        {
            try
            {
                bool defender = false;
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"))
                    if (k != null) defender = Convert.ToInt32(k.GetValue("DisableRealtimeMonitoring", 1)) == 0;
                pillDefender.Text = defender ? "DEFENDER: ACTIVE" : "DEFENDER: OFF";
                pillDefender.BackColor = defender ? Color.FromArgb(40, 92, 74) : Color.FromArgb(110, 55, 55);
            }
            catch { pillDefender.Text = "DEFENDER: UNKNOWN"; }
            bool mbamRunning = Process.GetProcessesByName("MBAMService").Length > 0;
            pillMbam.Text = mbamRunning ? "MBAM: INSTALLED" : "MBAM: NOT RUNNING";
            pillMbam.BackColor = mbamRunning ? Color.FromArgb(40, 78, 106) : Color.FromArgb(110, 55, 55);
            pillWeb.Text = "WEB PROTECTION: OFF";
        }

        private static string GetMbamPath() { return @"C:\Program Files\Malwarebytes\Anti-Malware\mbam.exe"; }
        private static string GetMpCmdRun() { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe"); }

        private void SetStep(string text, int percent, string status = null)
        {
            if (stepLabel.InvokeRequired) { stepLabel.BeginInvoke(new Action(() => SetStep(text, percent, status))); return; }
            stepLabel.Text = text;
            progressBar.Value = Math.Max(0, Math.Min(100, percent));
            if (status != null) statusLabel.Text = status;
            Application.DoEvents();
        }

        private void SetBusy(bool b, string status)
        {
            busy = b;
            foreach (var c in new Control[] { enhancedBtn, mbamBtn, quickBtn, fullBtn, customBtn, hashScanBtn, autorunBtn, recentBtn, restoreBtn }) c.Enabled = !b;
            statusLabel.Text = status;
            if (!b) { stepLabel.Text = "Ready to scan"; progressBar.Value = 0; }
            Application.DoEvents();
        }

        private void RunEnhancedFullScan()
        {
            if (busy) return;
            report.Clear();
            Log("========================================================");
            Log("ENHANCED SCAN STARTED - Malwarebytes + Defender + Local Audit");
            Log("========================================================");
            SetBusy(true, "Local only - no web protection");
            SetStep("Step 1/4: Malwarebytes Threat Scan...", 15);
            Thread t = new Thread(() =>
            {
                try
                {
                    string mbamResult = RunMalwarebytesThreatScanWorker();
                    Log("MBAM step: " + mbamResult);
                    SetStep("Step 2/4: Windows Defender Quick Scan...", 45);
                    RunDefenderScanWorker(1, "Defender Quick Scan", null);
                    SetStep("Step 3/4: Autorun & recent-file audit...", 70);
                    RunAutorunAuditWorker();
                    RunRecentFileAuditWorker();
                    SetStep("Step 4/4: Hash blocklist scan...", 90);
                    RunHashScanWorker(hashBox.Text.Trim(), false);
                    BeginInvoke(new Action(() =>
                    {
                        Log("========================================================");
                        Log("ENHANCED SCAN COMPLETE - consolidated report saved.");
                        SaveReport("Enhanced Full Scan");
                        SetBusy(false, "Enhanced scan complete. Report saved.");
                        SetStep("Completed - all checks finished", 100);
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke(new Action(() => { Log("Enhanced scan error: " + ex.Message); SaveReport("Enhanced Scan (error)"); SetBusy(false, "Error during scan."); }));
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunMalwarebytesScanOnly()
        {
            if (busy) return;
            report.Clear();
            SetBusy(true, "Running Malwarebytes Threat Scan...");
            SetStep("Malwarebytes Threat Scan in progress...", 30);
            Thread t = new Thread(() =>
            {
                string res = RunMalwarebytesThreatScanWorker();
                BeginInvoke(new Action(() => { SaveReport("Malwarebytes Threat Scan"); SetBusy(false, res); SetStep("Malwarebytes step finished", 100); }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private string RunMalwarebytesThreatScanWorker()
        {
            try
            {
                string exe = GetMbamPath();
                if (!File.Exists(exe)) return "Malwarebytes not installed.";
                if (Process.GetProcessesByName("Malwarebytes").Length == 0)
                {
                    Log("Launching Malwarebytes...");
                    Process.Start(exe);
                    Thread.Sleep(6000);
                }
                AutomationElement root = AutomationElement.RootElement;
                AutomationElement win = null;
                for (int i = 0; i < 20 && win == null; i++)
                {
                    win = root.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.NameProperty, "Malwarebytes"));
                    if (win == null) Thread.Sleep(1000);
                }
                if (win == null) return "Malwarebytes window not found.";

                try
                {
                    var later = win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, "Maybe later"));
                    if (later != null) { var ip = later.GetCurrentPattern(InvokePattern.Pattern) as InvokePattern; if (ip != null) ip.Invoke(); }
                }
                catch { }

                var scanCond = new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                    new PropertyCondition(AutomationElement.NameProperty, "Scan"));
                var scanBtn = win.FindFirst(TreeScope.Descendants, scanCond);
                if (scanBtn == null) return "Malwarebytes Scan button not found.";

                Log("Starting Malwarebytes Threat Scan via its UI...");
                (scanBtn.GetCurrentPattern(InvokePattern.Pattern) as InvokePattern).Invoke();

                bool done = false;
                for (int i = 0; i < 120; i++)
                {
                    Thread.Sleep(5000);
                    try
                    {
                        win = root.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.NameProperty, "Malwarebytes"));
                        if (win == null) continue;
                        var els = win.FindAll(TreeScope.Descendants, Condition.TrueCondition);
                        bool scanning = false, lastToday = false;
                        foreach (var obj in els)
                        {
                            var e = (AutomationElement)obj;
                            string n = e.Current.Name;
                            if (n == "Cancel" || n == "Scanning...") scanning = true;
                            if (n != null && n.IndexOf("Last scan: today", StringComparison.OrdinalIgnoreCase) >= 0) lastToday = true;
                        }
                        if (!scanning && lastToday) { done = true; break; }
                    }
                    catch { }
                }

                string summary = "Malwarebytes scan " + (done ? "completed" : "still running or timed out");
                try
                {
                    win = root.FindFirst(TreeScope.Children, new PropertyCondition(AutomationElement.NameProperty, "Malwarebytes"));
                    if (win != null)
                    {
                        foreach (var obj in win.FindAll(TreeScope.Descendants, Condition.TrueCondition))
                        {
                            var e = (AutomationElement)obj;
                            string n = e.Current.Name;
                            if (n != null && n.StartsWith("Type: Threat Scan") && n.Contains(DateTime.Now.ToString("M/d/yyyy")))
                            {
                                Log("Malwarebytes latest report: " + n);
                                UpdateStat(statMbam, n.Contains("Detections: None") ? "0 detections" : "See report", n.Contains("Detections: None") ? accent : Color.FromArgb(255, 130, 110));
                                summary += " | " + n;
                                break;
                            }
                        }
                    }
                }
                catch { }
                Log(summary);
                return summary;
            }
            catch (Exception ex) { return "Malwarebytes automation error: " + ex.Message; }
        }

        private void RunDefenderScan(int scanType, string name, string fileOrFolder = null)
        {
            if (busy) return;
            report.Clear();
            SetBusy(true, "Running " + name + "...");
            SetStep(name + " in progress...", 40);
            Thread t = new Thread(() =>
            {
                RunDefenderScanWorker(scanType, name, fileOrFolder);
                BeginInvoke(new Action(() => { SaveReport(name); SetBusy(false, name + " finished."); SetStep(name + " finished", 100); }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunDefenderScanWorker(int scanType, string name, string fileOrFolder)
        {
            string exe = GetMpCmdRun();
            if (!File.Exists(exe)) { Log("ERROR: MpCmdRun.exe not found."); return; }
            string args = "-Scan -ScanType " + scanType;
            if (scanType == 3 && !string.IsNullOrEmpty(fileOrFolder)) args += " -File \"" + fileOrFolder + "\"";
            Log("Command: \"" + exe + "\" " + args);
            int exit = -1;
            try
            {
                var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    p.WaitForExit();
                    exit = p.ExitCode;
                    foreach (string line in output.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)) Log(line);
                }
            }
            catch (Exception ex) { Log("Defender error: " + ex.Message); }
            Log("Exit code: " + exit);
            UpdateStat(statDefender, exit == 0 ? "Clean (exit 0)" : "Exit " + exit, exit == 0 ? accent : Color.FromArgb(255, 130, 110));
        }

        private void RunHashScan()
        {
            if (busy) return;
            report.Clear();
            SetBusy(true, "Hashing files...");
            SetStep("SHA-256 blocklist scan...", 40);
            Thread t = new Thread(() =>
            {
                RunHashScanWorker(hashBox.Text.Trim(), true);
                BeginInvoke(new Action(() => { SaveReport("Hash Scan"); SetBusy(false, "Hash scan done."); SetStep("Hash scan finished", 100); }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private List<string> RunHashScanWorker(string dir, bool promptQuarantine)
        {
            var findings = new List<string>();
            Log("=== SHA-256 blocklist scan ===");
            if (!Directory.Exists(dir)) { Log("ERROR: folder does not exist: " + dir); return findings; }
            HashSet<string> hashes = LoadBlocklist();
            Log("Target: " + dir + " | Blocklist entries: " + hashes.Count);
            if (hashes.Count == 0) { Log("Blocklist is empty - add SHA-256 hashes to blocklist.txt."); return findings; }
            int scanned = 0, errors = 0;
            foreach (string f in EnumerateFilesSafe(dir))
            {
                try
                {
                    string h = Sha256File(f);
                    scanned++;
                    if (hashes.Contains(h)) { findings.Add(f); Log("MATCH (blocked hash): " + f + " [" + h + "]"); }
                }
                catch { errors++; }
            }
            Log("Done. Hashed: " + scanned + ", matches: " + findings.Count + ", unreadable: " + errors);
            UpdateStat(statHash, findings.Count + " matches", findings.Count == 0 ? accent : Color.FromArgb(255, 130, 110));
            if (promptQuarantine && findings.Count > 0 && MessageBox.Show("Move " + findings.Count + " matched file(s) to quarantine?", "Matches found", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                QuarantineFiles(findings);
            return findings;
        }

        private void RunAutorunAudit()
        {
            if (busy) return;
            report.Clear();
            SetBusy(true, "Auditing autoruns...");
            SetStep("Autorun / persistence audit...", 40);
            Thread t = new Thread(() =>
            {
                RunAutorunAuditWorker();
                BeginInvoke(new Action(() => { SaveReport("Autorun Audit"); SetBusy(false, "Autorun audit done."); SetStep("Autorun audit finished", 100); }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunAutorunAuditWorker()
        {
            Log("=== Autorun / persistence audit ===");
            int count = 0;
            string[] keys = new string[] { @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run" };
            foreach (var root in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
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
                                Log("RUN: " + root.Name + "\\" + sub + " :: " + name + " = " + (v == null ? "" : v.ToString()));
                                count++;
                            }
                        }
                    }
                    catch { }
                }
            }
            foreach (string d in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            {
                if (!Directory.Exists(d)) continue;
                Log("-- Startup folder: " + d);
                foreach (string f in Directory.GetFiles(d)) { Log("STARTUP: " + f); count++; }
            }
            string tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            if (Directory.Exists(tasksDir))
                foreach (string f in EnumerateFilesSafe(tasksDir)) { Log("TASK: " + f.Substring(tasksDir.Length).TrimStart('\\')); count++; }
            try
            {
                foreach (var svc in ServiceController.GetServices())
                {
                    if (svc.StartType != ServiceStartMode.Automatic) continue;
                    string path = "";
                    try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc.ServiceName)) { if (k != null) path = (k.GetValue("ImagePath") ?? "").ToString(); } } catch { }
                    if (!string.IsNullOrEmpty(path) && path.IndexOf(@"\Windows\", StringComparison.OrdinalIgnoreCase) < 0)
                    { Log("AUTO SERVICE: " + svc.ServiceName + " = " + path); count++; }
                }
            }
            catch (Exception ex) { Log("Service audit error: " + ex.Message); }
            Log("Autorun audit complete: " + count + " entries.");
            UpdateStat(statAutorun, count + " entries", Color.FromArgb(120, 180, 255));
        }

        private void RunRecentFileAudit()
        {
            if (busy) return;
            report.Clear();
            SetBusy(true, "Checking recent files...");
            SetStep("Recent executable & script audit...", 40);
            Thread t = new Thread(() =>
            {
                RunRecentFileAuditWorker();
                BeginInvoke(new Action(() => { SaveReport("Recent Files Audit"); SetBusy(false, "Recent-file audit done."); SetStep("Recent-file audit finished", 100); }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RunRecentFileAuditWorker()
        {
            int days = (int)recentDaysBox.Value;
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            Log("=== Recent executables & scripts (last " + days + " days) ===");
            string[] exts = new string[] { ".exe", ".dll", ".scr", ".msi", ".ps1", ".js", ".vbs", ".bat", ".cmd", ".hta", ".jar", ".lnk" };
            var extSet = new HashSet<string>(exts, StringComparer.OrdinalIgnoreCase);
            DateTime cutoff = DateTime.Now.AddDays(-days);
            int count = 0, suspicious = 0;
            foreach (string f in EnumerateFilesSafe(profile))
            {
                if (count > 400) { Log("(truncated at 400 results)"); break; }
                string ext = Path.GetExtension(f);
                if (!extSet.Contains(ext)) continue;
                try
                {
                    var fi = new FileInfo(f);
                    if (fi.LastWriteTime < cutoff) continue;
                    string name = Path.GetFileName(f);
                    string stem = Path.GetFileNameWithoutExtension(name);
                    string flag = (Path.HasExtension(stem) && extSet.Contains(Path.GetExtension(stem))) ? "  <== DOUBLE EXTENSION (suspicious)" : "";
                    if (flag.Length > 0) suspicious++;
                    Log(fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm") + "  " + fi.Length + " B  " + f + flag);
                    count++;
                }
                catch { }
            }
            Log("Recent files listed: " + count + ", double-extension warnings: " + suspicious);
        }

        private HashSet<string> LoadBlocklist()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(blocklistPath)) return set;
            foreach (string raw in File.ReadAllLines(blocklistPath))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                string h = line.Split(new char[] { '#', ' ', '\t' }, 2)[0].Trim();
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
                string[] files, dirs;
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
                        string dest = Path.Combine(quarantineDir, DateTime.Now.ToString("yyyyMMdd_HHmmss_fff") + "_" + Path.GetFileName(f));
                        File.Move(f, dest);
                        sw.WriteLine(dest + "\t" + f);
                        Log("Quarantined: " + f + " -> " + dest);
                        moved++;
                    }
                    catch (Exception ex) { Log("Quarantine failed: " + ex.Message); }
                }
            }
            Log("Quarantined " + moved + " file(s).");
        }

        private void RestoreQuarantine()
        {
            string index = Path.Combine(quarantineDir, "index.txt");
            if (!File.Exists(index)) { Log("Quarantine is empty."); return; }
            var remaining = new List<string>();
            int restored = 0;
            foreach (string line in File.ReadAllLines(index))
            {
                string[] parts = line.Split('\t');
                if (parts.Length != 2) { remaining.Add(line); continue; }
                try
                {
                    if (!File.Exists(parts[0]) || File.Exists(parts[1])) { remaining.Add(line); continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(parts[1]));
                    File.Move(parts[0], parts[1]);
                    Log("Restored: " + parts[1]);
                    restored++;
                }
                catch { remaining.Add(line); }
            }
            File.WriteAllLines(index, remaining.ToArray(), Encoding.UTF8);
            Log("Restored " + restored + " file(s); " + remaining.Count + " still quarantined.");
        }

        private void SaveReport(string title)
        {
            try
            {
                string path = Path.Combine(reportsDir, "scan_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt");
                File.WriteAllText(path, "MBAM Enhanced Scanner - " + title + "\r\n" + DateTime.Now.ToString("F") + "\r\n\r\n" + report.ToString(), Encoding.UTF8);
                Log("Report saved: " + path);
            }
            catch { }
        }

        private void OpenFolder(string path)
        {
            try { Directory.CreateDirectory(path); Process.Start("explorer.exe", path); } catch (Exception ex) { Log("Open error: " + ex.Message); }
        }

        private void UpdateStat(Label label, string text, Color color)
        {
            if (label.InvokeRequired) { label.BeginInvoke(new Action(() => UpdateStat(label, text, color))); return; }
            label.Text = text;
            label.ForeColor = color;
        }

        private void Log(string msg)
        {
            string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            report.AppendLine(line);
            Action append = () =>
            {
                Color col = textMain;
                if (msg.StartsWith("===") || msg.StartsWith("ENHANCED")) col = accent;
                else if (msg.IndexOf("ERROR", StringComparison.OrdinalIgnoreCase) >= 0 || msg.IndexOf("MATCH (", StringComparison.OrdinalIgnoreCase) >= 0 || msg.IndexOf("DOUBLE EXTENSION", StringComparison.OrdinalIgnoreCase) >= 0) col = Color.FromArgb(255, 120, 110);
                else if (msg.IndexOf("quarantin", StringComparison.OrdinalIgnoreCase) >= 0 || msg.IndexOf("warning", StringComparison.OrdinalIgnoreCase) >= 0) col = Color.FromArgb(255, 190, 110);
                else if (msg.IndexOf("complete", StringComparison.OrdinalIgnoreCase) >= 0 || msg.IndexOf("Clean", StringComparison.OrdinalIgnoreCase) >= 0 || msg.IndexOf("Detections: None", StringComparison.OrdinalIgnoreCase) >= 0) col = Color.FromArgb(110, 230, 170);
                logBox.SelectionStart = logBox.TextLength;
                logBox.SelectionColor = col;
                logBox.AppendText(line + Environment.NewLine);
                logBox.SelectionColor = textMain;
                logBox.ScrollToCaret();
            };
            if (logBox.InvokeRequired) { try { logBox.BeginInvoke(append); } catch { } return; }
            append();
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
