using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace EndpointAuditAgent
{
    public class AgentConfig
    {
        public string serverUrl = "http://127.0.0.1:8080";
        public string agentToken = "change-me-intranet-secret-token";
        public int heartbeatIntervalSeconds = 30;
        public int flushIntervalSeconds = 5;
        public int snapshotPollSeconds = 3;
        public int activeWindowPollSeconds = 5;
        public int networkPollSeconds = 10;
        public int maxOfflineQueueMB = 100;
        public bool monitorUserProfileDirs = true;
        public List<string> extraWatchDirs = new List<string>();
        public List<string> ignoreExtensions = new List<string>();
        public List<string> ignorePathSubstrings = new List<string>();
    }

    public class AuditEvent
    {
        public string event_id;
        public string device_id;
        public string hostname;
        public string username;
        public string event_type;   // process_start, process_stop, window_focus, file_transfer, usb_event, net_connect
        public string category;     // software, data_migration, device, network
        public string event_time;   // ISO-8601 UTC timestamp with ms
        public string target;       // app name / file path / remote ip / usb drive
        public string action;       // start, stop, focus, created, changed, renamed, deleted, inserted, removed, outbound
        public Dictionary<string, object> details;
    }

    internal static class NativeMethods
    {
        [DllImport("user32.dll")]
        internal static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        internal static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);

        [DllImport("user32.dll")]
        internal static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        internal static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        internal const int AF_INET = 2;
        internal const int TCP_TABLE_OWNER_PID_ALL = 5;

        [StructLayout(LayoutKind.Sequential)]
        internal struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public byte localPort1;
            public byte localPort2;
            public byte localPort3;
            public byte localPort4;
            public uint remoteAddr;
            public byte remotePort1;
            public byte remotePort2;
            public byte remotePort3;
            public byte remotePort4;
            public uint owningPid;
        }
    }

    public class AuditCore
    {
        private readonly string _baseDir;
        private readonly AgentConfig _config;
        private readonly string _deviceId;
        private readonly string _hostname;
        private readonly string _queueFilePath;
        private readonly string _logFilePath;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

        // Cached interactive username (WMI queries are relatively expensive and were
        // previously executed once per captured event).
        private string _cachedUsername = "";
        private DateTime _cachedUsernameAt = DateTime.MinValue;
        private readonly object _usernameLock = new object();
        private const long MaxLogFileBytes = 10L * 1024 * 1024;
        private int _consecutiveUploadFailures = 0;

        private readonly ConcurrentQueue<AuditEvent> _eventQueue = new ConcurrentQueue<AuditEvent>();
        private readonly object _fileQueueLock = new object();
        private readonly object _logLock = new object();

        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly Dictionary<string, FileSystemWatcher> _usbWatchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        private readonly object _usbLock = new object();

        private ManagementEventWatcher _procStartWatcher;
        private ManagementEventWatcher _procStopWatcher;
        private ManagementEventWatcher _volumeWatcher;

        private readonly HashSet<int> _knownPids = new HashSet<int>();
        private readonly Dictionary<string, DateTime> _recentFileEvents = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _recentNetKeys = new HashSet<string>();
        private readonly HashSet<string> _knownRemovableDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private string _lastWindowKey = "";
        private DateTime _lastWindowStart = DateTime.UtcNow;
        private long _lastBytesSent = 0;
        private long _lastBytesRecv = 0;
        private DateTime _lastNetStatTime = DateTime.UtcNow;

        private volatile bool _running = false;
        private readonly List<Thread> _threads = new List<Thread>();

        public AuditCore(string baseDir)
        {
            _baseDir = baseDir;
            // Log path must be known before LoadConfig, which may log a warning.
            _logFilePath = Path.Combine(_baseDir, "agent.log");
            _config = LoadConfig(Path.Combine(_baseDir, "agent.config.json"));
            NormalizeConfig(_config);
            _hostname = Environment.MachineName;
            _deviceId = LoadOrCreateDeviceId(Path.Combine(_baseDir, "device.id"));
            _queueFilePath = Path.Combine(_baseDir, "offline_queue.jsonl");

            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            Log("INFO", "EndpointAuditAgent starting. DeviceId=" + _deviceId + ", Server=" + _config.serverUrl);
            if (string.IsNullOrEmpty(_config.agentToken) || _config.agentToken == "change-me-intranet-secret-token")
            {
                Log("WARN", "agentToken is empty or still the default value. Change it in agent.config.json to match the server before deployment.");
            }

            InitProcessBaseline();
            InitRemovableDriveWatchers();
            InitDirectoryWatchers();
            InitWmiWatchers();
            InitNetworkBaseline();

            StartThread("FlushLoop", FlushLoop);
            StartThread("HeartbeatLoop", HeartbeatLoop);
            StartThread("ProcessPollLoop", ProcessPollLoop);
            StartThread("WindowFocusLoop", WindowFocusLoop);
            StartThread("NetworkMonitorLoop", NetworkMonitorLoop);
            StartThread("UsbPollLoop", UsbPollLoop);
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;
            Log("INFO", "EndpointAuditAgent stopping...");

            try { if (_procStartWatcher != null) _procStartWatcher.Stop(); } catch { }
            try { if (_procStopWatcher != null) _procStopWatcher.Stop(); } catch { }
            try { if (_volumeWatcher != null) _volumeWatcher.Stop(); } catch { }

            lock (_usbLock)
            {
                foreach (var w in _usbWatchers.Values)
                {
                    try { w.Dispose(); } catch { }
                }
                _usbWatchers.Clear();
            }

            foreach (var w in _watchers)
            {
                try { w.Dispose(); } catch { }
            }
            _watchers.Clear();

            FlushBatch();
            Log("INFO", "EndpointAuditAgent stopped.");
        }

        private void StartThread(string name, ThreadStart entry)
        {
            var t = new Thread(() =>
            {
                while (_running)
                {
                    try { entry(); }
                    catch (ThreadAbortException) { break; }
                    catch (Exception ex) { Log("ERROR", name + " error: " + ex.Message); Thread.Sleep(2000); }
                }
            });
            t.Name = name;
            t.IsBackground = true;
            t.Start();
            _threads.Add(t);
        }

        private AgentConfig LoadConfig(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    string raw = File.ReadAllText(path, Encoding.UTF8);
                    var cfg = _json.Deserialize<AgentConfig>(raw);
                    if (cfg != null) return cfg;
                }
            }
            catch (Exception ex)
            {
                Log("WARN", "Failed to load agent.config.json, using defaults: " + ex.Message);
            }
            return new AgentConfig();
        }

        private static void NormalizeConfig(AgentConfig cfg)
        {
            if (string.IsNullOrWhiteSpace(cfg.serverUrl)) cfg.serverUrl = "http://127.0.0.1:8080";
            if (cfg.agentToken == null) cfg.agentToken = "";
            if (cfg.extraWatchDirs == null) cfg.extraWatchDirs = new List<string>();
            if (cfg.ignoreExtensions == null) cfg.ignoreExtensions = new List<string>();
            if (cfg.ignorePathSubstrings == null) cfg.ignorePathSubstrings = new List<string>();
            if (cfg.maxOfflineQueueMB <= 0) cfg.maxOfflineQueueMB = 100;
        }

        private string LoadOrCreateDeviceId(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    string existing = File.ReadAllText(path, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(existing)) return existing;
                }
                string newId = _hostname.ToLowerInvariant() + "-" + Guid.NewGuid().ToString("N").Substring(0, 12);
                File.WriteAllText(path, newId, Encoding.UTF8);
                return newId;
            }
            catch
            {
                return _hostname.ToLowerInvariant() + "-" + Environment.TickCount.ToString("x");
            }
        }

        private string GetActiveUsername()
        {
            lock (_usernameLock)
            {
                if (!string.IsNullOrEmpty(_cachedUsername) && (DateTime.UtcNow - _cachedUsernameAt).TotalSeconds < 30)
                    return _cachedUsername;
            }
            string name = QueryActiveUsername();
            lock (_usernameLock)
            {
                _cachedUsername = name;
                _cachedUsernameAt = DateTime.UtcNow;
            }
            return name;
        }

        private string QueryActiveUsername()
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT UserName FROM Win32_ComputerSystem"))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject obj in results)
                    using (obj)
                    {
                        var val = obj["UserName"];
                        if (val != null && !string.IsNullOrWhiteSpace(val.ToString()))
                            return val.ToString();
                    }
                }
            }
            catch { }
            return Environment.UserDomainName + "\\" + Environment.UserName;
        }

        private AuditEvent NewEvent(string eventType, string category, string target, string action, Dictionary<string, object> details)
        {
            return new AuditEvent
            {
                event_id = Guid.NewGuid().ToString("N"),
                device_id = _deviceId,
                hostname = _hostname,
                username = GetActiveUsername(),
                event_type = eventType,
                category = category,
                event_time = DateTime.UtcNow.ToString("o"),
                target = target ?? "",
                action = action ?? "",
                details = details ?? new Dictionary<string, object>()
            };
        }

        private void EnqueueEvent(AuditEvent ev)
        {
            _eventQueue.Enqueue(ev);
        }

        // ==================== 1. Software / Process Monitoring ====================

        private void InitProcessBaseline()
        {
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    _knownPids.Add(p.Id);
                    try { p.Dispose(); } catch { }
                }
            }
            catch { }
        }

        private void InitWmiWatchers()
        {
            try
            {
                _procStartWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
                _procStartWatcher.EventArrived += OnWmiProcessStart;
                _procStartWatcher.Start();

                _procStopWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStopTrace"));
                _procStopWatcher.EventArrived += OnWmiProcessStop;
                _procStopWatcher.Start();

                Log("INFO", "WMI process trace watchers active (kernel-level precision).");
            }
            catch (Exception ex)
            {
                Log("WARN", "WMI process trace unavailable (likely non-admin mode), falling back to polling: " + ex.Message);
            }

            try
            {
                _volumeWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent"));
                _volumeWatcher.EventArrived += OnVolumeChange;
                _volumeWatcher.Start();
            }
            catch (Exception ex)
            {
                Log("WARN", "WMI volume watcher unavailable, using polling fallback: " + ex.Message);
            }
        }

        private void OnWmiProcessStart(object sender, EventArrivedEventArgs e)
        {
            try
            {
                int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
                int ppid = Convert.ToInt32(e.NewEvent.Properties["ParentProcessID"].Value);
                string name = Convert.ToString(e.NewEvent.Properties["ProcessName"].Value);

                lock (_knownPids) { _knownPids.Add(pid); }

                var info = QueryProcessDetail(pid);
                if (IsNoisySystemProcess(name)) return;

                var details = new Dictionary<string, object>
                {
                    { "pid", pid },
                    { "ppid", ppid },
                    { "executable_path", info.Item1 },
                    { "command_line", info.Item2 },
                    { "source", "wmi_trace" }
                };
                EnqueueEvent(NewEvent("process_start", "software", name, "start", details));
            }
            catch { }
        }

        private void OnWmiProcessStop(object sender, EventArrivedEventArgs e)
        {
            try
            {
                int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
                string name = Convert.ToString(e.NewEvent.Properties["ProcessName"].Value);
                lock (_knownPids) { _knownPids.Remove(pid); }

                if (IsNoisySystemProcess(name)) return;

                var details = new Dictionary<string, object>
                {
                    { "pid", pid },
                    { "source", "wmi_trace" }
                };
                EnqueueEvent(NewEvent("process_stop", "software", name, "stop", details));
            }
            catch { }
        }

        private void ProcessPollLoop()
        {
            int intervalMs = Math.Max(1, _config.snapshotPollSeconds) * 1000;
            Thread.Sleep(intervalMs);

            var currentPids = new HashSet<int>();
            var procMap = new Dictionary<int, Process>();

            foreach (var p in Process.GetProcesses())
            {
                currentPids.Add(p.Id);
                procMap[p.Id] = p;
            }

            List<int> added = new List<int>();
            lock (_knownPids)
            {
                foreach (int pid in currentPids)
                {
                    if (!_knownPids.Contains(pid))
                    {
                        added.Add(pid);
                        _knownPids.Add(pid);
                    }
                }
                _knownPids.RemoveWhere(pid => !currentPids.Contains(pid));
            }

            foreach (int pid in added)
            {
                try
                {
                    Process p = procMap[pid];
                    string name = p.ProcessName + ".exe";
                    if (IsNoisySystemProcess(name)) continue;

                    var info = QueryProcessDetail(pid);
                    string exePath = info.Item1;
                    if (string.IsNullOrEmpty(exePath))
                    {
                        try { exePath = p.MainModule.FileName; } catch { }
                    }

                    var details = new Dictionary<string, object>
                    {
                        { "pid", pid },
                        { "executable_path", exePath },
                        { "command_line", info.Item2 },
                        { "source", "snapshot_poll" }
                    };
                    EnqueueEvent(NewEvent("process_start", "software", name, "start", details));
                }
                catch { }
            }

            // Release native handles held by Process objects
            foreach (var p in procMap.Values)
            {
                try { p.Dispose(); } catch { }
            }
        }

        private Tuple<string, string> QueryProcessDetail(int pid)
        {
            string exePath = "";
            string cmdLine = "";
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId = " + pid))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject obj in results)
                    using (obj)
                    {
                        exePath = Convert.ToString(obj["ExecutablePath"]) ?? "";
                        cmdLine = Convert.ToString(obj["CommandLine"]) ?? "";
                        break;
                    }
                }
            }
            catch { }
            return Tuple.Create(exePath, cmdLine);
        }

        private bool IsNoisySystemProcess(string name)
        {
            if (string.IsNullOrEmpty(name)) return true;
            string n = name.ToLowerInvariant();
            return n == "conhost.exe" || n == "svchost.exe" || n == "backgroundtaskhost.exe" ||
                   n == "runtimebroker.exe" || n == "searchprotocolhost.exe" || n == "searchfilterhost.exe" ||
                   n == "wmiprvse.exe" || n == "audiodg.exe" || n == "dllhost.exe";
        }

        // ==================== 2. Active Window / Software Usage Duration ====================

        private void WindowFocusLoop()
        {
            int intervalMs = Math.Max(2, _config.activeWindowPollSeconds) * 1000;
            Thread.Sleep(intervalMs);

            IntPtr hwnd = NativeMethods.GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return;

            var sb = new StringBuilder(512);
            NativeMethods.GetWindowText(hwnd, sb, sb.Capacity);
            string title = sb.ToString().Trim();

            uint pid = 0;
            NativeMethods.GetWindowThreadProcessId(hwnd, out pid);
            if (pid == 0) return;

            string procName = "";
            try
            {
                using (var fp = Process.GetProcessById((int)pid))
                {
                    procName = fp.ProcessName + ".exe";
                }
            }
            catch { return; }

            string key = procName + "|" + title;
            if (!string.Equals(key, _lastWindowKey, StringComparison.Ordinal))
            {
                DateTime now = DateTime.UtcNow;
                if (!string.IsNullOrEmpty(_lastWindowKey))
                {
                    int durationSec = (int)Math.Round((now - _lastWindowStart).TotalSeconds);
                    if (durationSec >= 2)
                    {
                        string[] parts = _lastWindowKey.Split(new[] { '|' }, 2);
                        var details = new Dictionary<string, object>
                        {
                            { "window_title", parts.Length > 1 ? parts[1] : "" },
                            { "duration_seconds", durationSec },
                            { "started_at", _lastWindowStart.ToString("o") }
                        };
                        EnqueueEvent(NewEvent("window_focus", "software", parts[0], "focus", details));
                    }
                }
                _lastWindowKey = key;
                _lastWindowStart = now;
            }
        }

        // ==================== 3. Data Migration / File & USB Monitoring ====================

        private void InitDirectoryWatchers()
        {
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (_config.monitorUserProfileDirs)
            {
                string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "Users");
                if (Directory.Exists(usersRoot))
                {
                    foreach (string userDir in Directory.GetDirectories(usersRoot))
                    {
                        string folderName = Path.GetFileName(userDir);
                        if (string.Equals(folderName, "Public", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(folderName, "Default", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(folderName, "Default User", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(folderName, "All Users", StringComparison.OrdinalIgnoreCase))
                            continue;

                        AddIfExists(dirs, Path.Combine(userDir, "Desktop"));
                        AddIfExists(dirs, Path.Combine(userDir, "Documents"));
                        AddIfExists(dirs, Path.Combine(userDir, "Downloads"));
                    }
                }
            }

            if (_config.extraWatchDirs != null)
            {
                foreach (string d in _config.extraWatchDirs)
                {
                    AddIfExists(dirs, d);
                }
            }

            foreach (string dir in dirs)
            {
                AttachFileWatcher(dir, false);
            }
        }

        private void AddIfExists(HashSet<string> set, string path)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                    set.Add(path);
            }
            catch { }
        }

        private void AttachFileWatcher(string path, bool isRemovable)
        {
            try
            {
                var watcher = new FileSystemWatcher(path);
                watcher.IncludeSubdirectories = true;
                watcher.InternalBufferSize = 65536;
                watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.Size | NotifyFilters.LastWrite;

                watcher.Created += (s, e) => HandleFileEvent(e.FullPath, "created", null, isRemovable);
                watcher.Changed += (s, e) => HandleFileEvent(e.FullPath, "changed", null, isRemovable);
                watcher.Deleted += (s, e) => HandleFileEvent(e.FullPath, "deleted", null, isRemovable);
                watcher.Renamed += (s, e) => HandleFileEvent(e.FullPath, "renamed", e.OldFullPath, isRemovable);
                watcher.EnableRaisingEvents = true;

                if (isRemovable)
                {
                    lock (_usbLock) { _usbWatchers[path] = watcher; }
                }
                else
                {
                    _watchers.Add(watcher);
                }
                Log("INFO", "Watching directory (" + (isRemovable ? "USB" : "Local") + "): " + path);
            }
            catch (Exception ex)
            {
                Log("WARN", "Cannot watch directory " + path + ": " + ex.Message);
            }
        }

        private void HandleFileEvent(string fullPath, string action, string oldPath, bool isRemovable)
        {
            try
            {
                if (ShouldIgnorePath(fullPath)) return;

                // Deduplicate rapid repeated Changed events within 2 seconds
                string dedupKey = action + "|" + fullPath;
                lock (_recentFileEvents)
                {
                    DateTime last;
                    if (_recentFileEvents.TryGetValue(dedupKey, out last) && (DateTime.UtcNow - last).TotalSeconds < 2)
                        return;
                    _recentFileEvents[dedupKey] = DateTime.UtcNow;

                    if (_recentFileEvents.Count > 5000)
                        _recentFileEvents.Clear();
                }

                long fileSize = 0;
                bool isDir = false;
                if (action != "deleted")
                {
                    try
                    {
                        if (Directory.Exists(fullPath)) isDir = true;
                        else if (File.Exists(fullPath)) fileSize = new FileInfo(fullPath).Length;
                    }
                    catch { }
                }

                if (isDir && action == "changed") return;

                string ext = "";
                try { ext = Path.GetExtension(fullPath).ToLowerInvariant(); } catch { }

                var details = new Dictionary<string, object>
                {
                    { "file_name", Path.GetFileName(fullPath) },
                    { "extension", ext },
                    { "file_size_bytes", fileSize },
                    { "is_removable_media", isRemovable },
                    { "is_directory", isDir }
                };
                if (!string.IsNullOrEmpty(oldPath)) details["old_path"] = oldPath;

                EnqueueEvent(NewEvent("file_transfer", "data_migration", fullPath, action, details));
            }
            catch { }
        }

        private bool ShouldIgnorePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;

            if (_config.ignorePathSubstrings != null)
            {
                foreach (string sub in _config.ignorePathSubstrings)
                {
                    if (!string.IsNullOrEmpty(sub) && path.IndexOf(sub, StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;
                }
            }

            if (_config.ignoreExtensions != null)
            {
                string ext = Path.GetExtension(path);
                foreach (string ig in _config.ignoreExtensions)
                {
                    if (string.Equals(ext, ig, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }

            return false;
        }

        // ==================== 4. USB Removable Drive Tracking ====================

        private void InitRemovableDriveWatchers()
        {
            SyncRemovableDrives(false);
        }

        private void OnVolumeChange(object sender, EventArrivedEventArgs e)
        {
            SyncRemovableDrives(true);
        }

        private void UsbPollLoop()
        {
            Thread.Sleep(5000);
            SyncRemovableDrives(true);
        }

        private void SyncRemovableDrives(bool emitEvents)
        {
            try
            {
                var currentRemovable = new Dictionary<string, DriveInfo>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in DriveInfo.GetDrives())
                {
                    if (d.DriveType == DriveType.Removable && d.IsReady)
                    {
                        currentRemovable[d.Name] = d;
                    }
                }

                lock (_usbLock)
                {
                    // Check inserted drives
                    foreach (var kv in currentRemovable)
                    {
                        if (!_knownRemovableDrives.Contains(kv.Key))
                        {
                            _knownRemovableDrives.Add(kv.Key);
                            AttachFileWatcher(kv.Key, true);

                            if (emitEvents)
                            {
                                var d = kv.Value;
                                var details = new Dictionary<string, object>
                                {
                                    { "volume_label", d.VolumeLabel },
                                    { "drive_format", d.DriveFormat },
                                    { "total_size_mb", Math.Round(d.TotalSize / 1048576.0, 2) },
                                    { "free_space_mb", Math.Round(d.AvailableFreeSpace / 1048576.0, 2) }
                                };
                                EnqueueEvent(NewEvent("usb_event", "device", kv.Key, "inserted", details));
                            }
                        }
                    }

                    // Check removed drives
                    var removed = new List<string>();
                    foreach (string existing in _knownRemovableDrives)
                    {
                        if (!currentRemovable.ContainsKey(existing))
                            removed.Add(existing);
                    }

                    foreach (string drv in removed)
                    {
                        _knownRemovableDrives.Remove(drv);
                        FileSystemWatcher w;
                        if (_usbWatchers.TryGetValue(drv, out w))
                        {
                            try { w.Dispose(); } catch { }
                            _usbWatchers.Remove(drv);
                        }
                        if (emitEvents)
                        {
                            EnqueueEvent(NewEvent("usb_event", "device", drv, "removed", new Dictionary<string, object>()));
                        }
                    }
                }
            }
            catch { }
        }

        // ==================== 5. Network Outbound & Throughput Monitoring ====================

        private void InitNetworkBaseline()
        {
            var stats = ReadTotalNetworkBytes();
            _lastBytesSent = stats.Item1;
            _lastBytesRecv = stats.Item2;
            _lastNetStatTime = DateTime.UtcNow;
        }

        private Tuple<long, long> ReadTotalNetworkBytes()
        {
            long sent = 0, recv = 0;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var s = ni.GetIPv4Statistics();
                    sent += s.BytesSent;
                    recv += s.BytesReceived;
                }
            }
            catch { }
            return Tuple.Create(sent, recv);
        }

        private void NetworkMonitorLoop()
        {
            int intervalMs = Math.Max(5, _config.networkPollSeconds) * 1000;
            Thread.Sleep(intervalMs);

            // 1. Check large outbound network transfer burst
            var now = DateTime.UtcNow;
            var stats = ReadTotalNetworkBytes();
            double elapsed = Math.Max(1.0, (now - _lastNetStatTime).TotalSeconds);
            long deltaSent = Math.Max(0, stats.Item1 - _lastBytesSent);
            long deltaRecv = Math.Max(0, stats.Item2 - _lastBytesRecv);
            _lastBytesSent = stats.Item1;
            _lastBytesRecv = stats.Item2;
            _lastNetStatTime = now;

            // Report if outbound upload exceeds 5 MB in one polling window (potential data upload)
            if (deltaSent > 5 * 1024 * 1024)
            {
                var details = new Dictionary<string, object>
                {
                    { "bytes_sent", deltaSent },
                    { "bytes_received", deltaRecv },
                    { "window_seconds", Math.Round(elapsed, 1) },
                    { "upload_mbps", Math.Round((deltaSent * 8.0) / (elapsed * 1000000.0), 2) }
                };
                EnqueueEvent(NewEvent("net_transfer_spike", "network", "outbound_nic", "upload_spike", details));
            }

            // 2. Poll active established external TCP connections with owning process
            PollExternalTcpConnections();
        }

        private void PollExternalTcpConnections()
        {
            int bufferSize = 0;
            NativeMethods.GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufferSize <= 0) return;

            IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint ret = NativeMethods.GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret != 0) return;

                int rowCount = Marshal.ReadInt32(tcpTablePtr);
                IntPtr rowPtr = IntPtr.Add(tcpTablePtr, 4);
                int rowSize = Marshal.SizeOf(typeof(NativeMethods.MIB_TCPROW_OWNER_PID));
                var currentKeys = new HashSet<string>();

                for (int i = 0; i < rowCount; i++)
                {
                    var row = (NativeMethods.MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(NativeMethods.MIB_TCPROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    // State 5 = ESTABLISHED
                    if (row.state != 5) continue;

                    var remoteIp = new IPAddress(BitConverter.GetBytes(row.remoteAddr));
                    string ipStr = remoteIp.ToString();
                    if (ipStr == "0.0.0.0" || ipStr == "127.0.0.1") continue;

                    int remotePort = (row.remotePort1 << 8) + row.remotePort2;
                    int pid = (int)row.owningPid;

                    string procName = "pid:" + pid;
                    try
                    {
                        using (var op = Process.GetProcessById(pid))
                        {
                            procName = op.ProcessName + ".exe";
                        }
                    }
                    catch { }

                    string connKey = procName + "->" + ipStr + ":" + remotePort;
                    currentKeys.Add(connKey);

                    if (!_recentNetKeys.Contains(connKey))
                    {
                        var details = new Dictionary<string, object>
                        {
                            { "pid", pid },
                            { "process_name", procName },
                            { "remote_ip", ipStr },
                            { "remote_port", remotePort },
                            { "is_private_ip", IsPrivateIp(remoteIp) }
                        };
                        EnqueueEvent(NewEvent("net_connect", "network", ipStr + ":" + remotePort, "outbound", details));
                    }
                }

                _recentNetKeys.Clear();
                foreach (string k in currentKeys) _recentNetKeys.Add(k);
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(tcpTablePtr);
            }
        }

        private bool IsPrivateIp(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            return false;
        }

        // ==================== 6. Batch Upload, Heartbeat & Offline Queue ====================

        private void FlushLoop()
        {
            int intervalMs = Math.Max(2, _config.flushIntervalSeconds) * 1000;
            Thread.Sleep(intervalMs);
            FlushBatch();
        }

        private void FlushBatch()
        {
            var batch = new List<AuditEvent>();
            AuditEvent ev;
            while (batch.Count < 200 && _eventQueue.TryDequeue(out ev))
            {
                batch.Add(ev);
            }

            if (batch.Count > 0)
            {
                var payload = new Dictionary<string, object>
                {
                    { "device_id", _deviceId },
                    { "hostname", _hostname },
                    { "events", batch }
                };

                if (!PostJson("/api/v1/ingest/events", payload))
                {
                    NoteUploadFailure(batch.Count);
                    SaveToOfflineQueue(batch);
                }
                else
                {
                    NoteUploadSuccess();
                }
            }

            // Try replaying offline queue if any
            ReplayOfflineQueue();
        }

        // Log upload problems at most once every 20 consecutive failures to avoid flooding agent.log
        private void NoteUploadFailure(int count)
        {
            int failures = Interlocked.Increment(ref _consecutiveUploadFailures);
            if (failures == 1 || failures % 20 == 0)
            {
                Log("WARN", "Failed to upload " + count + " events to " + _config.serverUrl +
                    " (consecutive failures: " + failures + "). Events are cached in offline_queue.jsonl." +
                    " Check serverUrl, agentToken and network connectivity.");
            }
        }

        private void NoteUploadSuccess()
        {
            int previous = Interlocked.Exchange(ref _consecutiveUploadFailures, 0);
            if (previous > 0)
            {
                Log("INFO", "Upload to server recovered after " + previous + " failed attempt(s).");
            }
        }

        private void SaveToOfflineQueue(List<AuditEvent> batch)
        {
            lock (_fileQueueLock)
            {
                try
                {
                    if (File.Exists(_queueFilePath))
                    {
                        var fi = new FileInfo(_queueFilePath);
                        if (fi.Length > _config.maxOfflineQueueMB * 1024L * 1024L)
                        {
                            Log("WARN", "Offline queue exceeded max limit, rotating.");
                            File.Delete(_queueFilePath);
                        }
                    }

                    using (var sw = new StreamWriter(_queueFilePath, true, Encoding.UTF8))
                    {
                        foreach (var ev in batch)
                        {
                            sw.WriteLine(_json.Serialize(ev));
                        }
                    }
                }
                catch { }
            }
        }

        private void ReplayOfflineQueue()
        {
            lock (_fileQueueLock)
            {
                if (!File.Exists(_queueFilePath)) return;
                try
                {
                    string[] lines = File.ReadAllLines(_queueFilePath, Encoding.UTF8);
                    if (lines.Length == 0)
                    {
                        File.Delete(_queueFilePath);
                        return;
                    }

                    var batch = new List<AuditEvent>();
                    int idx = 0;
                    for (; idx < lines.Length && batch.Count < 200; idx++)
                    {
                        if (string.IsNullOrWhiteSpace(lines[idx])) continue;
                        try
                        {
                            var ev = _json.Deserialize<AuditEvent>(lines[idx]);
                            if (ev != null) batch.Add(ev);
                        }
                        catch { }
                    }

                    if (batch.Count == 0)
                    {
                        File.Delete(_queueFilePath);
                        return;
                    }

                    var payload = new Dictionary<string, object>
                    {
                        { "device_id", _deviceId },
                        { "hostname", _hostname },
                        { "events", batch }
                    };

                    if (PostJson("/api/v1/ingest/events", payload))
                    {
                        NoteUploadSuccess();
                        if (idx >= lines.Length)
                        {
                            File.Delete(_queueFilePath);
                        }
                        else
                        {
                            var remaining = new string[lines.Length - idx];
                            Array.Copy(lines, idx, remaining, 0, remaining.Length);
                            File.WriteAllLines(_queueFilePath, remaining, Encoding.UTF8);
                        }
                    }
                }
                catch { }
            }
        }

        private void HeartbeatLoop()
        {
            SendHeartbeat();
            int intervalMs = Math.Max(10, _config.heartbeatIntervalSeconds) * 1000;
            Thread.Sleep(intervalMs);
        }

        private void SendHeartbeat()
        {
            try
            {
                string ip = "";
                string mac = "";
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            ip = ua.Address.ToString();
                            mac = ni.GetPhysicalAddress().ToString();
                            break;
                        }
                    }
                    if (!string.IsNullOrEmpty(ip)) break;
                }

                var payload = new Dictionary<string, object>
                {
                    { "device_id", _deviceId },
                    { "hostname", _hostname },
                    { "username", GetActiveUsername() },
                    { "ip_address", ip },
                    { "mac_address", mac },
                    { "os_version", Environment.OSVersion.VersionString },
                    { "agent_version", "1.0.0" },
                    { "timestamp", DateTime.UtcNow.ToString("o") }
                };
                PostJson("/api/v1/ingest/heartbeat", payload);
            }
            catch { }
        }

        private bool PostJson(string path, object bodyObj)
        {
            try
            {
                string url = _config.serverUrl.TrimEnd('/') + path;
                string jsonStr = _json.Serialize(bodyObj);
                byte[] data = Encoding.UTF8.GetBytes(jsonStr);

                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/json; charset=utf-8";
                req.Timeout = 8000;
                req.Headers["X-Agent-Token"] = _config.agentToken;
                req.ContentLength = data.Length;

                using (var stream = req.GetRequestStream())
                {
                    stream.Write(data, 0, data.Length);
                }

                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    return (int)resp.StatusCode >= 200 && (int)resp.StatusCode < 300;
                }
            }
            catch
            {
                return false;
            }
        }

        private void Log(string level, string msg)
        {
            string line = string.Format("[{0}] [{1}] {2}", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), level, msg);
            try
            {
                if (Environment.UserInteractive) Console.WriteLine(line);
                lock (_logLock)
                {
                    try
                    {
                        var fi = new FileInfo(_logFilePath);
                        if (fi.Exists && fi.Length > MaxLogFileBytes)
                        {
                            // Keep one rotated backup: agent.log -> agent.log.1
                            string backup = _logFilePath + ".1";
                            if (File.Exists(backup)) File.Delete(backup);
                            File.Move(_logFilePath, backup);
                        }
                    }
                    catch { }
                    File.AppendAllText(_logFilePath, line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }

    public class AuditWindowsService : ServiceBase
    {
        private AuditCore _core;

        public AuditWindowsService()
        {
            ServiceName = "EndpointAuditAgent";
        }

        protected override void OnStart(string[] args)
        {
            _core = new AuditCore(AppDomain.CurrentDomain.BaseDirectory);
            _core.Start();
        }

        protected override void OnStop()
        {
            if (_core != null) _core.Stop();
        }
    }

    internal static class Program
    {
        private static void Main(string[] args)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            bool consoleMode = Environment.UserInteractive || (args.Length > 0 && args[0] == "--console");

            if (consoleMode)
            {
                var core = new AuditCore(baseDir);
                core.Start();
                Console.WriteLine("EndpointAuditAgent running in console mode. Press Ctrl+C or Enter to exit.");
                Console.ReadLine();
                core.Stop();
            }
            else
            {
                ServiceBase.Run(new AuditWindowsService());
            }
        }
    }
}
