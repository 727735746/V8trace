using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace V8Trace {
    public sealed class LogStorageItem {
        public string Path, Name, State, Stamp;
        public bool Directory, CanClean, SizeKnown, Nested, ProgramLike, NestedVcs, ReservedEntries;
        public long Bytes;
        public DateTime ModifiedUtc;
    }
    public sealed class LogStorageSnapshot {
        public string Root, Warning;
        public bool Truncated, Expanded;
        public readonly List<LogStorageItem> Items = new List<LogStorageItem>();
        public long KnownBytes { get { return Items.Where(x => x.SizeKnown).Sum(x => x.Bytes); } }
    }
    public sealed class LogCleanupResult {
        public int Removed, Skipped, Failed;
        public bool Cancelled;
        public readonly List<string> Details = new List<string>();
    }
    public sealed class LogStorage {
        public const long LargeBytes = 1073741824;
        readonly string installation, audit;
        readonly Action<string, bool> remove;
        static readonly string[] projectFiles = { "CMakeLists.txt", "CMakeCache.txt", "build.ninja", "package.json", "pyproject.toml", "Cargo.toml", ".gclient" };

        public LogStorage(string installationRoot, string auditFile, Action<string, bool> remover = null) {
            installation = Canonical(installationRoot); audit = Canonical(auditFile); remove = remover ?? Remove;
        }
        public static string Canonical(string value) {
            if (String.IsNullOrWhiteSpace(value)) throw new IOException("请先选择日志目录。");
            if (value.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) value = @"\\" + value.Substring(8);
            else if (value.StartsWith(@"\\?\", StringComparison.Ordinal)) value = value.Substring(4);
            var path = System.IO.Path.GetFullPath(value);
            var root = System.IO.Path.GetPathRoot(path);
            return path.Length > root.Length ? path.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar) : root;
        }
        public static bool Within(string path, string parent) {
            path = Canonical(path); parent = Canonical(parent);
            return String.Equals(path, parent, StringComparison.OrdinalIgnoreCase) || path.StartsWith(parent.TrimEnd('\\', '/') + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        static bool Overlaps(string left, string right) { return Within(left, right) || Within(right, left); }
        static bool ExpansionAllowed(string root) {
            // Walking a locked root is bounded, but never crawl the OS tree.
            foreach (var folder in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.System, Environment.SpecialFolder.CommonApplicationData }) {
                var value = Environment.GetFolderPath(folder);
                if (!String.IsNullOrEmpty(value) && Within(root, value)) return false;
            }
            return !String.Equals(root, System.IO.Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase);
        }
        static void NoLinks(string path) {
            for (var current = Canonical(path); !String.IsNullOrEmpty(current); current = System.IO.Path.GetDirectoryName(current)) {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new IOException("链接或重解析路径保持原样：" + current);
                if (String.Equals(current, System.IO.Path.GetPathRoot(current), StringComparison.OrdinalIgnoreCase)) break;
            }
        }
        static bool Project(string directory) {
            // A log directory is only treated as source/build data when it is itself a
            // project or build root. A stray .ps1/.cs/.dll captured inside a log folder
            // must not lock the whole subtree: individual program files are still
            // rejected by Inspect(), which keeps them visible and protected one by one.
            return System.IO.Directory.Exists(System.IO.Path.Combine(directory, ".git")) ||
                projectFiles.Any(name => File.Exists(System.IO.Path.Combine(directory, name))) ||
                System.IO.Directory.Exists(System.IO.Path.Combine(directory, "CMakeFiles")) ||
                System.IO.Directory.Exists(System.IO.Path.Combine(directory, "node_modules"));
        }
        static bool SourceRoot(string directory) {
            return System.IO.Directory.Exists(System.IO.Path.Combine(directory, ".git")) || projectFiles.Any(name => File.Exists(System.IO.Path.Combine(directory, name)));
        }
        // A directory is inside a source/project tree when it is itself a project root or
        // sits under one. Log/capture/build containers are cut-outs: selecting one of them
        // (or a child of one) must not re-enable source-level protection, otherwise a stray
        // .exe/.cs copy inside a capture folder locks the whole folder from cleanup.
        static readonly string[] containmentSegments = { "logs", "log", "captures", "capture", "evidence", "archive", "traces", "sessions", "profiles", "tmp", "temp" };
        static bool ContainmentSegment(string name) {
            return name.Length > 0 && containmentSegments.Contains(name, StringComparer.OrdinalIgnoreCase);
        }
        static bool SourceScope(string directory) {
            directory = Canonical(directory);
            for (var current = directory; !String.IsNullOrEmpty(current); current = System.IO.Path.GetDirectoryName(current)) {
                var name = System.IO.Path.GetFileName(current);
                if (ContainmentSegment(name)) return false;
                if (SourceRoot(current)) return true;
                var parent = System.IO.Path.GetDirectoryName(current);
                if (String.IsNullOrEmpty(parent) || String.Equals(parent, current, StringComparison.OrdinalIgnoreCase)) break;
            }
            return false;
        }        static bool ProgramContent(string path) { return new[] { ".exe", ".dll", ".sys", ".sln", ".csproj", ".vcxproj", ".cpp", ".cc", ".h", ".cs", ".ps1", ".cmd", ".bat", ".gitignore", ".gitattributes", ".gitmodules", ".gitkeep" }.Contains(System.IO.Path.GetExtension(path), StringComparer.OrdinalIgnoreCase); }
        static bool VcsSegment(string name) {
            return String.Equals(name, ".git", StringComparison.OrdinalIgnoreCase) || String.Equals(name, ".svn", StringComparison.OrdinalIgnoreCase) || String.Equals(name, ".hg", StringComparison.OrdinalIgnoreCase);
        }
        public static bool VcsMetadata(string path) {
            return VcsSegment(System.IO.Path.GetFileName(Canonical(path)));
        }
        public static bool InVcsMetadata(string path) {
            var current = Canonical(path);
            while (!String.IsNullOrEmpty(current)) {
                if (VcsSegment(System.IO.Path.GetFileName(current))) return true;
                var parent = System.IO.Path.GetDirectoryName(current);
                if (String.IsNullOrEmpty(parent) || String.Equals(parent, current, StringComparison.OrdinalIgnoreCase)) break;
                current = parent;
            }
            return false;
        }
        static readonly string[] cleanableContainers = { "logs", "log", "captures", "capture", "traces", "trace", "evidence", "archive", "sessions", "profiles", "dumps", "dump", "reports", "exports" }; static bool CleanableContainer(string name) { return name.Length > 0 && cleanableContainers.Contains(name, StringComparer.OrdinalIgnoreCase); } static bool HasCleanableContainer(string relative) { return relative.Split(new[] { System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries).Any(CleanableContainer); }         static readonly string[] disposableSegments = { "logs", "log", "captures", "capture", "traces", "trace", "evidence", "archive", "sessions", "profiles", "dumps", "dump", "reports", "exports", "work", "buildcache", "dist", "build", "out", "tmp", "temp", ".cache", "artifacts" };
        // Directories below a log / capture / build-output container carry copied .git data.
        // That copy must not lock the whole folder: only the .git entry itself stays reserved.
        static bool DisposableScope(string directory) {
            directory = Canonical(directory);
            for (var current = directory; !String.IsNullOrEmpty(current); current = System.IO.Path.GetDirectoryName(current)) {
                var name = System.IO.Path.GetFileName(current);
                if (name.Length > 0 && disposableSegments.Contains(name, StringComparer.OrdinalIgnoreCase)) return true;
                var parent = System.IO.Path.GetDirectoryName(current);
                if (String.IsNullOrEmpty(parent) || String.Equals(parent, current, StringComparison.OrdinalIgnoreCase)) break;
            }
            return false;
        }
        static bool OsCriticalDirectory(string root) {
            root = Canonical(root);
            if (String.Equals(root, System.IO.Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase)) return true;
            foreach (var folder in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.System, Environment.SpecialFolder.CommonApplicationData }) {
                var value = Environment.GetFolderPath(folder);
                if (!String.IsNullOrEmpty(value) && Within(root, value)) return true;
            }
            return false;
        }
        bool BrowseOnlyRoot(string root) {
            root = Canonical(root);
            if (String.Equals(root, System.IO.Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase)) return true;
            var install = Canonical(installation);
            if (String.Equals(root, install, StringComparison.OrdinalIgnoreCase)) return true; // Only the installation root itself, its parents, drive roots and system folders are read-only.
            // Everything below the installation may be managed: work\, buildcache\, dist\, logs\ and
            // capture folders are the user's own artefacts, not application payload.
            if (Within(root, install)) return false; if (Within(install, root)) return true;
            var tempRoot = Canonical(System.IO.Path.GetTempPath()); if (String.Equals(root, tempRoot, StringComparison.OrdinalIgnoreCase)) return true; if (Within(tempRoot, root)) return true;
            var special = new[] { Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.MyDocuments,
                Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.Windows,
                Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.System };
            foreach (var folder in special) {
                var value = Environment.GetFolderPath(folder);
                if (!String.IsNullOrEmpty(value) && String.Equals(root, Canonical(value), StringComparison.OrdinalIgnoreCase)) return true;
            }
            foreach (var folder in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.System, Environment.SpecialFolder.CommonApplicationData }) {
                var value = Environment.GetFolderPath(folder);
                if (!String.IsNullOrEmpty(value) && Within(root, value)) return true;
            }
            return false;
        }
        void Guard(string root) {
            root = Canonical(root); NoLinks(root);
            if (!System.IO.Directory.Exists(root)) throw new IOException("日志目录不存在，或当前账户没有读取权限。");
            if (InVcsMetadata(root)) throw new IOException("版本库元数据目录仅供浏览，清理操作已锁定。");
            if (BrowseOnlyRoot(root)) throw new IOException("此目录属于磁盘根、系统目录或软件上级目录，仅供浏览，清理操作已锁定。");
        }
        public static string RootLockReason(string installationRoot, string root) {
            try { var probe = new LogStorage(installationRoot, System.IO.Path.Combine(System.IO.Path.GetTempPath(), "v8trace-root-probe.jsonl")); probe.Guard(root); return null; }
            catch (Exception error) { return error.Message; }
        }
        static string RootLockedState(string warning) {
            var reason = (warning ?? "").Trim();
            if (reason.Length == 0) reason = "当前目录受保护，仅可浏览。";
            return "根目录受保护 · " + reason;
        }
        static List<string> ChildCandidates(string root) {
            var found = new List<string>();
            foreach (var name in new[] { "logs", "captures", "capture", "evidence", "archive" }) {
                var path = System.IO.Path.Combine(root, name);
                if (System.IO.Directory.Exists(path)) found.Add(path);
            }
            try {
                foreach (var path in System.IO.Directory.EnumerateDirectories(root).OrderBy(value => value, StringComparer.OrdinalIgnoreCase)) {
                    var name = System.IO.Path.GetFileName(path);
                    if (name.IndexOf("log", StringComparison.OrdinalIgnoreCase) < 0 && name.IndexOf("capture", StringComparison.OrdinalIgnoreCase) < 0 && name.IndexOf("evidence", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    if (!found.Any(item => String.Equals(item, path, StringComparison.OrdinalIgnoreCase))) found.Add(path);
                }
            } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return found;
        }
        public static string SuggestChild(string installationRoot, string root) {
            try {
                root = Canonical(root);
                if (RootLockReason(installationRoot, root) == null) return null;
                foreach (var candidate in ChildCandidates(root)) if (RootLockReason(installationRoot, candidate) == null) return candidate;
            } catch (Exception) { }
            return null;
        }
        public static string HopTarget(string installationRoot, string root) {
            root = Canonical(root);
            bool locked;
            try { var probe = new LogStorage(installationRoot, System.IO.Path.Combine(System.IO.Path.GetTempPath(), "v8trace-hop-probe.jsonl")); probe.Guard(root); locked = false; }
            catch (Exception) { locked = true; }
            if (!locked && !SourceRoot(root)) return null;
            foreach (var candidate in ChildCandidates(root)) if (RootLockReason(installationRoot, candidate) == null) return candidate;
            return null;
        }
        public static string SuggestCleanableChild(string installationRoot, string root, IEnumerable<string> protectedPaths, CancellationToken stop) {
            try {
                root = Canonical(root);
                if (!System.IO.Directory.Exists(root)) return null;
                var probe = new LogStorage(installationRoot, System.IO.Path.Combine(System.IO.Path.GetTempPath(), "v8trace-child-probe.jsonl"));
                var protectedList = probe.Protected(protectedPaths); var strictPrograms = SourceScope(root);
                string best = null; var bestDepth = Int32.MaxValue; var bestCount = 0;
                var pending = new Queue<KeyValuePair<string, int>>();
                pending.Enqueue(new KeyValuePair<string, int>(root, 0));
                var visited = 0;
                while (pending.Count > 0 && visited < 400) {
                    stop.ThrowIfCancellationRequested();
                    var current = pending.Dequeue();
                    if (current.Value >= 3) continue;
                    List<string> children;
                    try { children = System.IO.Directory.EnumerateDirectories(current.Key).OrderBy(value => value, StringComparer.OrdinalIgnoreCase).ToList(); }
                    catch (Exception) { continue; }
                    foreach (var child in children) {
                        stop.ThrowIfCancellationRequested();
                        if (++visited > 400) break;
                        FileAttributes flags;
                        try { flags = File.GetAttributes(child); } catch (Exception) { continue; }
                        if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) continue;
                        pending.Enqueue(new KeyValuePair<string, int>(child, current.Value + 1));
                        if (RootLockReason(installationRoot, child) != null) continue;
                        var count = 0;
                        try {
                            foreach (var entry in System.IO.Directory.EnumerateFileSystemEntries(child)) {
                                stop.ThrowIfCancellationRequested();
                                if (CleanableAtTopLevel(entry, protectedList, strictPrograms, stop)) count++;
                                if (count > 200) break;
                            }
                        } catch (OperationCanceledException) { throw; } catch (Exception) { continue; }
                        var depth = current.Value + 1;
                        if (count > 0 && (depth < bestDepth || (depth == bestDepth && count > bestCount))) { best = child; bestDepth = depth; bestCount = count; }
                    }
                }
                return best;
            } catch (OperationCanceledException) { throw; }
            catch (Exception) { return null; }
        }
        static bool QuickCleanableProbe(string directory, List<string> protectedPaths, bool strictPrograms, CancellationToken stop) {
            var seen = 0;
            try {
                foreach (var entry in System.IO.Directory.EnumerateFileSystemEntries(directory).OrderBy(value => value, StringComparer.OrdinalIgnoreCase)) {
                    stop.ThrowIfCancellationRequested();
                    if (CleanableAtTopLevel(entry, protectedPaths, strictPrograms, stop)) return true;
                    if (++seen >= 200) break;
                }
            } catch (OperationCanceledException) { throw; }
            catch (Exception) { return false; }
            return false;
        }
        // Zero-cleanable directories still need one usable navigation target: a deep cleanable child,
        // a known container name, or the first open child that actually holds cleanable data. A purely
        // protected child (no cleanable entries at any depth) is never offered as a jump target.
        public static string NavigableChild(string installationRoot, string root, IEnumerable<string> protectedPaths, CancellationToken stop) {
            try {
                root = Canonical(root);
                if (!System.IO.Directory.Exists(root)) return null;
                if (RootLockReason(installationRoot, root) != null) {
                    foreach (var candidate in ChildCandidates(root)) if (RootLockReason(installationRoot, candidate) == null) return candidate;
                    return null;
                }
                var deep = SuggestCleanableChild(installationRoot, root, protectedPaths, stop);
                if (!String.IsNullOrEmpty(deep)) return deep;
                var probe = new LogStorage(installationRoot, System.IO.Path.Combine(System.IO.Path.GetTempPath(), "v8trace-nav-probe.jsonl"));
                var protectedList = probe.Protected(protectedPaths); var strictPrograms = SourceScope(root);
                var visited = 0;
                foreach (var child in System.IO.Directory.EnumerateDirectories(root).OrderBy(value => value, StringComparer.OrdinalIgnoreCase)) {
                    stop.ThrowIfCancellationRequested();
                    if (++visited > 200) break;
                    FileAttributes flags;
                    try { flags = File.GetAttributes(child); } catch (Exception) { continue; }
                    if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) continue;
                    if (RootLockReason(installationRoot, child) != null) continue;
                    if (QuickCleanableProbe(child, protectedList, strictPrograms, stop)) return child;
                }
                return null;
            } catch (OperationCanceledException) { throw; }
            catch (Exception) { return null; }
        }
        static bool ContainsProgramContent(string directory, int budget, bool strictPrograms, CancellationToken stop) {
            var pending = new Stack<string>(); pending.Push(directory);
            while (pending.Count > 0) {
                stop.ThrowIfCancellationRequested();
                var current = pending.Pop();
                if (VcsMetadata(current)) return true;
                if (Project(current)) return true;
                List<string> children;
                try { children = System.IO.Directory.EnumerateFileSystemEntries(current).ToList(); }
                catch (Exception) { return true; }
                foreach (var child in children) {
                    if (--budget <= 0) return true;
                    stop.ThrowIfCancellationRequested();
                    FileAttributes flags;
                    try { flags = File.GetAttributes(child); } catch (Exception) { return true; }
                    if (VcsMetadata(child)) return true;
                    if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) return true;
                    if ((flags & FileAttributes.Directory) != 0) pending.Push(child);
                    else if (strictPrograms && ProgramContent(child)) return true;
                }
            }
            return false;
        }
        static bool CleanableAtTopLevel(string path, List<string> protectedPaths, bool strictPrograms, CancellationToken stop) {
            try {
                if (VcsMetadata(path)) return false;
                var flags = File.GetAttributes(path);
                if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) return false;
                if (protectedPaths.Any(value => Overlaps(path, value))) return false;
                if ((flags & FileAttributes.Directory) == 0) return !strictPrograms || !ProgramContent(path);
                if (strictPrograms && Project(path)) return false;
                return !ContainsProgramContent(path, 4000, strictPrograms, stop);
            } catch (OperationCanceledException) { throw; }
            catch (Exception) { return false; }
        }
        List<string> Protected(IEnumerable<string> values) {
            var result = new List<string> { audit, System.IO.Path.Combine(installation, "runtime"), System.IO.Path.Combine(installation, "chromium"), System.IO.Path.Combine(installation, "app"), System.IO.Path.Combine(installation, "verification") };
            if (values != null) foreach (var value in values) if (!String.IsNullOrWhiteSpace(value)) result.Add(Canonical(value));
            return result;
        }
        static bool IsCaptureFolder(string directory) {
            return File.Exists(System.IO.Path.Combine(directory, "summary.json")) ||
                File.Exists(System.IO.Path.Combine(directory, "launch.json")) ||
                File.Exists(System.IO.Path.Combine(directory, "capture-options.json"));
        }
        static bool BinaryPayload(string path) {
            var ext = System.IO.Path.GetExtension(path);
            return String.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(ext, ".sys", StringComparison.OrdinalIgnoreCase);
        }
        static void FingerprintInfo(HashAlgorithm hash, FileSystemInfo info, string fullPath) {
            var file = info as FileInfo;
            long len = (info.Attributes & FileAttributes.Directory) != 0 || file == null ? 0 : file.Length;
            var value = fullPath + "\0" + ((int)info.Attributes).ToString() + "\0" + info.CreationTimeUtc.Ticks + "\0" + info.LastWriteTimeUtc.Ticks + "\0" + len + "\n";
            var bytes = Encoding.UTF8.GetBytes(value); hash.TransformBlock(bytes, 0, bytes.Length, bytes, 0);
        }
        LogStorageItem InspectForce(string path, List<string> activeProtectedPaths, CancellationToken stop) {
            stop.ThrowIfCancellationRequested();
            var canonicalPath = Canonical(path);
            var item = new LogStorageItem { Path = canonicalPath, Name = System.IO.Path.GetFileName(path), State = "可强制删除", CanClean = true, SizeKnown = true };
            try {
                var attributes = File.GetAttributes(canonicalPath); item.Directory = (attributes & FileAttributes.Directory) != 0;
                FileSystemInfo rootInfo = item.Directory ? (FileSystemInfo)new DirectoryInfo(canonicalPath) : new FileInfo(canonicalPath);
                item.ModifiedUtc = rootInfo.LastWriteTimeUtc;
                if (OsCriticalDirectory(canonicalPath)) throw new IOException("系统核心目录，保留");
                if ((attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("链接 / 重解析点，保留");
                if (activeProtectedPaths != null && activeProtectedPaths.Any(value => Overlaps(canonicalPath, value))) throw new IOException("采集中正在写入，保留");
                long count = 0;
                if (!item.Directory) {
                    item.Bytes = ((FileInfo)rootInfo).Length;
                } else {
                    var pending = new Stack<DirectoryInfo>();
                    pending.Push((DirectoryInfo)rootInfo);
                    while (pending.Count > 0) {
                        stop.ThrowIfCancellationRequested();
                        var dir = pending.Pop();
                        IEnumerable<FileSystemInfo> children;
                        try { children = dir.EnumerateFileSystemInfos(); } catch (Exception) { item.SizeKnown = false; continue; }
                        foreach (var childInfo in children) {
                            stop.ThrowIfCancellationRequested();
                            if (++count > 200000) { item.SizeKnown = false; pending.Clear(); break; }
                            var flags = childInfo.Attributes;
                            if ((flags & FileAttributes.ReparsePoint) != 0) continue;
                            if ((flags & FileAttributes.Directory) != 0) pending.Push((DirectoryInfo)childInfo);
                            else {
                                try { item.Bytes = checked(item.Bytes + ((FileInfo)childInfo).Length); } catch (Exception) { item.SizeKnown = false; }
                            }
                        }
                    }
                }
                item.Stamp = "force:" + item.ModifiedUtc.Ticks + ":" + item.Bytes;
            } catch (OperationCanceledException) { throw; }
            catch (Exception error) { item.CanClean = false; item.SizeKnown = false; item.State = error is UnauthorizedAccessException ? "读取受限，保留" : error.Message; }
            return item;
        }
        LogStorageItem Inspect(string path, List<string> protectedPaths, bool strictPrograms, bool payloadVcs, CancellationToken stop) {
            stop.ThrowIfCancellationRequested();
            var canonicalPath = Canonical(path);
            var item = new LogStorageItem { Path = canonicalPath, Name = System.IO.Path.GetFileName(path), State = "可清理", CanClean = true, SizeKnown = true };
            try {
                var attributes = File.GetAttributes(canonicalPath); item.Directory = (attributes & FileAttributes.Directory) != 0;
                FileSystemInfo rootInfo = item.Directory ? (FileSystemInfo)new DirectoryInfo(canonicalPath) : new FileInfo(canonicalPath);
                if (!item.Directory && ProgramContent(canonicalPath)) item.ProgramLike = true;
                item.ModifiedUtc = rootInfo.LastWriteTimeUtc;
                if (VcsMetadata(canonicalPath)) throw new IOException("版本库元数据，保留");
                if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) throw new IOException("链接 / 系统项，保留");
                if ((strictPrograms && !item.Directory && ProgramContent(canonicalPath)) || (!item.Directory && BinaryPayload(canonicalPath))) throw new IOException("程序 / 工程文件，保留");
                if (protectedPaths.Any(value => Overlaps(canonicalPath, value))) throw new IOException("当前使用中，保留");
                bool captureFolder = item.Directory && IsCaptureFolder(canonicalPath);
                long count = 0;
                using (var fingerprint = SHA256.Create()) {
                FingerprintInfo(fingerprint, rootInfo, canonicalPath);
                var pending = new Stack<DirectoryInfo>();
                if (item.Directory) pending.Push((DirectoryInfo)rootInfo);
                else { item.Bytes = ((FileInfo)rootInfo).Length; count = 1; }
                while (pending.Count > 0) {
                    stop.ThrowIfCancellationRequested();
                    var directory = pending.Pop();
                    var dirPath = directory.FullName;
                    if ((strictPrograms || !captureFolder) && Project(dirPath)) throw new IOException("含工程 / 构建数据，保留");
                    var children = directory.EnumerateFileSystemInfos().Take((int)(200001 - count)).OrderBy(value => value.FullName, StringComparer.OrdinalIgnoreCase);
                    foreach (var childInfo in children) {
                        stop.ThrowIfCancellationRequested();
                        if (++count > 200000) throw new IOException("目录条目过多，请进入子目录管理");
                        var child = childInfo.FullName;
                        var flags = childInfo.Attributes;
                        if (VcsMetadata(child)) {
                            if (!payloadVcs) throw new IOException("含版本库元数据，保留");
                            item.NestedVcs = true;
                            continue;
                        }
                        if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) { item.ReservedEntries = true; continue; }
                        if (protectedPaths.Any(value => Overlaps(child, value))) throw new IOException("含使用中数据，保留");
                        FingerprintInfo(fingerprint, childInfo, child);
                        bool isDir = (flags & FileAttributes.Directory) != 0;
                        if (!isDir && ((strictPrograms && ProgramContent(child)) || (!captureFolder && BinaryPayload(child)))) throw new IOException("含程序 / 工程文件，保留");
                        if (!strictPrograms && !isDir && ProgramContent(child)) item.ProgramLike = true;
                        if (isDir) pending.Push((DirectoryInfo)childInfo);
                        else item.Bytes = checked(item.Bytes + ((FileInfo)childInfo).Length);
                    }
                }
                fingerprint.TransformFinalBlock(new byte[0], 0, 0);
                item.Stamp = BitConverter.ToString(fingerprint.Hash).Replace("-", "");
                if (item.ReservedEntries) { item.CanClean = false; item.SizeKnown = false; item.State = "含链接 / 系统项，整目录保留；已展开其可清理子项，可逐项勾选"; }
                if (item.CanClean && item.NestedVcs) item.State = item.ProgramLike ? "\u53ef\u6e05\u7406 \u00b7 \u542b\u7248\u672c\u5e93\u5143\u6570\u636e\u4e0e\u7a0b\u5e8f\u526f\u672c" : "\u53ef\u6e05\u7406 \u00b7 \u542b\u7248\u672c\u5e93\u5143\u6570\u636e";
                else if (item.CanClean && item.ProgramLike) item.State = item.Directory ? "\u53ef\u6e05\u7406 \u00b7 \u542b\u7a0b\u5e8f\u6587\u4ef6\u526f\u672c" : "\u53ef\u6e05\u7406 \u00b7 \u7a0b\u5e8f\u6587\u4ef6\u526f\u672c";
                }
            } catch (OperationCanceledException) { throw; }
            catch (Exception error) { item.CanClean = false; item.SizeKnown = false; item.State = error is UnauthorizedAccessException ? "读取受限，保留" : error.Message; }
            return item;
        }
        /// <summary>
        /// A log folder that also contains a stray .exe/.dll/.cs is protected as a whole
        /// (deleting it would delete program data). The user still needs to manage the log
        /// payload inside it, so when the direct children contain nothing cleanable we walk
        /// down a bounded distance and list the top-most cleanable descendants as separate,
        /// individually deletable rows. Direct children stay untouched.
        /// </summary>
        List<LogStorageItem> ExpandCleanableDescendants(string root, List<string> protectedPaths, CancellationToken stop, IEnumerable<string> seeds = null) {
            var found = new List<LogStorageItem>(); var strictPrograms = SourceScope(root); var payloadVcs = DisposableScope(root);
            var pending = new Queue<KeyValuePair<string, int>>();
            if (seeds == null) {
                try { foreach (var child in System.IO.Directory.EnumerateDirectories(root)) pending.Enqueue(new KeyValuePair<string, int>(child, 1)); }
                catch (Exception) { return found; }
            } else {
                foreach (var seed in seeds) pending.Enqueue(new KeyValuePair<string, int>(seed, 1));
            }
            var visited = 0;
            while (pending.Count > 0 && found.Count < 500 && visited < 4000) {
                stop.ThrowIfCancellationRequested();
                var current = pending.Dequeue();
                if (current.Value > 3) continue;
                ++visited;
                FileAttributes flags;
                try { flags = File.GetAttributes(current.Key); } catch (Exception) { continue; }
                if ((flags & (FileAttributes.ReparsePoint | FileAttributes.System)) != 0) continue;
                if (VcsMetadata(current.Key) || protectedPaths.Any(value => Overlaps(current.Key, value))) continue;
                var item = Inspect(current.Key, protectedPaths, strictPrograms, payloadVcs, stop);
                if (item.CanClean) {
                    item.Nested = true;
                    item.Name = current.Key.Substring(root.Length).TrimStart(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
                    found.Add(item);
                    continue;
                }
                if (current.Value >= 3) continue;
                try { foreach (var child in System.IO.Directory.EnumerateDirectories(current.Key)) pending.Enqueue(new KeyValuePair<string, int>(child, current.Value + 1)); }
                catch (Exception) { }
            }
            return found;
        }
        public LogStorageSnapshot Scan(string root, IEnumerable<string> protectedPaths, CancellationToken stop, bool forceMode = false) {
            root = Canonical(root);
            var snapshot = new LogStorageSnapshot { Root = root };
            if (!System.IO.Directory.Exists(root)) { snapshot.Warning = "目录不存在或没有读取权限；请选择其他日志目录。"; return snapshot; }
            NoLinks(root);
            string lockedRoot = null;
            if (forceMode) {
                if (OsCriticalDirectory(root)) {
                    snapshot.Warning = "系统核心目录或磁盘根仅供浏览，禁止批量强制删除。";
                    lockedRoot = snapshot.Warning;
                }
            } else if (BrowseOnlyRoot(root)) {
                snapshot.Warning = "此目录属于磁盘根、系统目录或软件上级目录，仅供浏览；请选择更具体的日志子目录。";
                lockedRoot = snapshot.Warning;
            } else if (InVcsMetadata(root)) {
                snapshot.Warning = "版本库元数据目录仅供浏览，清理操作已锁定。";
                lockedRoot = snapshot.Warning;
            } else if (SourceScope(root)) {
                snapshot.Warning = "源码或工程根目录：仅可勾选其中可清理的日志条目，程序与工程数据保持原样。";
            }
            var forceActiveProtected = new List<string>();
            if (forceMode && protectedPaths != null) foreach (var value in protectedPaths) if (!String.IsNullOrWhiteSpace(value)) forceActiveProtected.Add(Canonical(value));
            var protectedList = forceMode ? forceActiveProtected : Protected(protectedPaths);
            var strictPrograms = !forceMode && SourceScope(root); var payloadVcs = forceMode || DisposableScope(root);
            string readError = null;
            try {
            foreach (var path in System.IO.Directory.EnumerateFileSystemEntries(root)) {
                stop.ThrowIfCancellationRequested();
                if (snapshot.Items.Count >= 10000) { snapshot.Truncated = true; snapshot.Warning = "条目超过 10000，请进入更具体的子目录；全部清理暂时锁定。"; break; }
                LogStorageItem item;
                if (lockedRoot == null) item = forceMode ? InspectForce(path, protectedList, stop) : Inspect(path, protectedList, strictPrograms, payloadVcs, stop);
                else {
                    item = new LogStorageItem { Path = Canonical(path), Name = System.IO.Path.GetFileName(path), CanClean = false, SizeKnown = false, State = RootLockedState(lockedRoot) };
                    try { item.Directory = (File.GetAttributes(path) & FileAttributes.Directory) != 0; item.ModifiedUtc = File.GetLastWriteTimeUtc(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                }
                snapshot.Items.Add(item);
            }
            } catch (OperationCanceledException) { throw; }
            catch (Exception error) {
                readError = error.Message;
                var readPrefix = String.IsNullOrEmpty(snapshot.Warning) ? "" : snapshot.Warning + " ";
                snapshot.Warning = readPrefix + "目录读取中断：" + error.Message + "；已列出 " + snapshot.Items.Count.ToString("N0") + " 项，可继续勾选已列出的条目。";
            }
            snapshot.Items.Sort((a, b) => {
                var group = a.Nested.CompareTo(b.Nested);
                if (group != 0) return group;
                var kind = b.Directory.CompareTo(a.Directory);
                return kind != 0 ? kind : StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name);
            });
            if (!forceMode && readError == null && lockedRoot == null && !InVcsMetadata(root) && ExpansionAllowed(root) && snapshot.Items.Count > 0) {
                // Expand when nothing direct is cleanable, and also when a locked container
                // (source/build/workspace folder, or one holding a stray link) sits next to
                // cleanable rows. Without the second case a single cleanable sibling hid every
                // nested log row and the select-all set collapsed to one item.
                var noDirectCleanable = !snapshot.Items.Any(item => item.CanClean);
                var seeds = new List<string>();
                if (noDirectCleanable) {
                    seeds.AddRange(snapshot.Items.Where(item => item.Directory).Select(item => item.Path));
                } else {
                    foreach (var entry in snapshot.Items) {
                        if (!entry.Directory || entry.CanClean) continue;
                        string relative;
                        try { relative = entry.Path.Substring(root.Length).TrimStart(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar); }
                        catch (ArgumentOutOfRangeException) { continue; }
                        if (entry.ReservedEntries || HasCleanableContainer(relative)) seeds.Add(entry.Path);
                    }
                }
                var nested = seeds.Count == 0 ? new List<LogStorageItem>() : ExpandCleanableDescendants(root, protectedList, stop, seeds);
                if (nested.Count > 0) {
                    snapshot.Items.AddRange(nested);
                    snapshot.Items.Sort((a, b) => {
                        var group = a.Nested.CompareTo(b.Nested);
                        if (group != 0) return group;
                        var kind = b.Directory.CompareTo(a.Directory);
                        return kind != 0 ? kind : StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name);
                    });
                    snapshot.Expanded = true;
                    var prefix = String.IsNullOrEmpty(snapshot.Warning) ? "" : snapshot.Warning + " ";
                    snapshot.Warning = prefix + "目录整体含程序 / 工程文件，整目录受保护；已展开 " + nested.Count.ToString("N0") + " 项可单独清理的子项，可逐项勾选。";
                }
            }
            return snapshot;
        }
        void Audit(string state, string root, string target, bool recycle, string error) {
            System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(audit));
            var value = new Dictionary<string, object> { { "time", DateTimeOffset.UtcNow.ToString("o") }, { "state", state }, { "root", root }, { "path", target }, { "recycle", recycle }, { "error", error } };
            var bytes = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(value) + "\n");
            using (var stream = new FileStream(audit, FileMode.Append, FileAccess.Write, FileShare.Read)) { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
        }
        public LogCleanupResult Clean(LogStorageSnapshot snapshot, IEnumerable<string> selected, IEnumerable<string> protectedPaths, bool recycle, CancellationToken stop, bool forceMode = false) {
            if (snapshot == null) throw new IOException("请先刷新日志列表。");
            if (forceMode) {
                if (OsCriticalDirectory(snapshot.Root)) throw new IOException("系统核心目录或磁盘根禁止批量强制删除。");
                if (!System.IO.Directory.Exists(snapshot.Root)) throw new IOException("日志目录不存在，或当前账户没有读取权限。");
                NoLinks(snapshot.Root);
            } else {
                // A locked root (app parent / drive parent) stays read-only as a whole. When Scan
                // expanded individually validated cleanable descendants, those rows may still be
                // removed: every target is re-inspected below against the same protection rules.
                try { Guard(snapshot.Root); }
                catch (IOException) {
                    if (!snapshot.Expanded) throw;
                    if (!System.IO.Directory.Exists(snapshot.Root)) throw new IOException("日志目录不存在，或当前账户没有读取权限。");
                    NoLinks(snapshot.Root);
                }
            }
            var result = new LogCleanupResult();
            var activeProtected = new List<string>();
            if (forceMode && protectedPaths != null) foreach (var value in protectedPaths) if (!String.IsNullOrWhiteSpace(value)) activeProtected.Add(Canonical(value));
            var protectedList = forceMode ? activeProtected : Protected(protectedPaths);
            var strictPrograms = !forceMode && SourceScope(snapshot.Root); var payloadVcs = forceMode || DisposableScope(snapshot.Root);
            var wanted = new HashSet<string>(selected.Select(Canonical), StringComparer.OrdinalIgnoreCase);
            var listed = snapshot.Items.ToDictionary(item => item.Path, StringComparer.OrdinalIgnoreCase);
            foreach (var target in wanted) {
                if (stop.IsCancellationRequested) { result.Cancelled = true; break; }
                try {
                    if (!Within(target, snapshot.Root) || String.Equals(target, snapshot.Root, StringComparison.OrdinalIgnoreCase) || !listed.ContainsKey(target)) throw new IOException("目标不属于当前已列出的日志目录。");
                    var original = listed[target];
                    if (forceMode) {
                        if (OsCriticalDirectory(target)) { ++result.Skipped; result.Details.Add(original.Name + "：系统核心目录，保留。"); continue; }
                        if (protectedList.Any(value => Overlaps(target, value))) { ++result.Skipped; result.Details.Add(original.Name + "：采集中正在写入，保留。"); continue; }
                        NoLinks(target);
                        if (!recycle) ClearReadOnlyAttributes(target, true);
                        Audit("force-requested", snapshot.Root, target, recycle, "");
                        remove(target, recycle);
                    } else {
                        var current = Inspect(target, protectedList, strictPrograms, payloadVcs, stop);
                        if (!original.CanClean || !current.CanClean || original.Stamp != current.Stamp) { ++result.Skipped; result.Details.Add(original.Name + "：使用中、受保护或已有变化，请刷新。"); continue; }
                        NoLinks(target); Audit("requested", snapshot.Root, target, recycle, "");
                        remove(target, recycle);
                    }
                    if (File.Exists(target) || System.IO.Directory.Exists(target)) throw new IOException("条目仍存在，已保留失败信息。");
                    ++result.Removed;
                    try { Audit(forceMode ? "force-removed" : "removed", snapshot.Root, target, recycle, ""); } catch (Exception error) { result.Details.Add(System.IO.Path.GetFileName(target) + "：已移除，结果审计追加失败：" + error.Message); }
                } catch (OperationCanceledException) { result.Cancelled = true; break; }
                catch (Exception error) { ++result.Failed; result.Details.Add(System.IO.Path.GetFileName(target) + "：" + error.Message); try { Audit("failed", snapshot.Root, target, recycle, error.Message); } catch (Exception) { } }
            }
            return result;
        }
        [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellItem { }
        [ComImport, Guid("947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IFileOperation {
            uint Advise(IntPtr pfops);
            void Unadvise(uint dwCookie);
            void SetOperationFlags(uint dwOperationFlags);
            void SetProgressMessage([MarshalAs(UnmanagedType.LPWStr)] string pszMessage);
            void SetProgressDialog(IntPtr popd);
            void SetProperties(IntPtr pproparray);
            void SetOwnerWindow(IntPtr hwndOwner);
            void ApplyPropertiesToItem(IShellItem psiItem);
            void ApplyPropertiesToItems(IntPtr punkItems);
            void RenameItem(IShellItem psiItem, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, IntPtr pfopsItem);
            void RenameItems(IntPtr pUnkItems, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName);
            void MoveItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, IntPtr pfopsItem);
            void MoveItems(IntPtr punkItems, IShellItem psiDestinationFolder);
            void CopyItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string pszCopyName, IntPtr pfopsItem);
            void CopyItems(IntPtr punkItems, IShellItem psiDestinationFolder);
            void DeleteItem(IShellItem psiItem, IntPtr pfopsItem);
            void DeleteItems(IntPtr punkItems);
            uint NewItem(IShellItem psiDestinationFolder, uint dwFileAttributes, [MarshalAs(UnmanagedType.LPWStr)] string pszName, [MarshalAs(UnmanagedType.LPWStr)] string pszTemplateName, IntPtr pfopsItem);
            void PerformOperations();
            [return: MarshalAs(UnmanagedType.Bool)]
            bool GetAnyOperationsAborted();
        }
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
        static extern void SHCreateItemFromParsingName([MarshalAs(UnmanagedType.LPWStr)] string pszPath, IntPtr pbc, [MarshalAs(UnmanagedType.LPStruct)] Guid riid, out IShellItem ppv);
        static void ClearReadOnlyAttributes(string path, bool stripHiddenSystem = false) {
            var stripMask = stripHiddenSystem ? (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System) : FileAttributes.ReadOnly;
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) return;
            if ((attrs & stripMask) != 0) File.SetAttributes(path, attrs & ~stripMask);
            if ((attrs & FileAttributes.Directory) == 0) return;
            var stack = new Stack<DirectoryInfo>();
            stack.Push(new DirectoryInfo(path));
            while (stack.Count > 0) {
                var dir = stack.Pop();
                foreach (var child in dir.EnumerateFileSystemInfos()) {
                    if ((child.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if ((child.Attributes & stripMask) != 0) child.Attributes = child.Attributes & ~stripMask;
                    var sub = child as DirectoryInfo;
                    if (sub != null) stack.Push(sub);
                }
            }
        }
        static void Remove(string path, bool recycle) {
            if (!recycle) {
                ClearReadOnlyAttributes(path);
                if (System.IO.Directory.Exists(path)) System.IO.Directory.Delete(path, true);
                else File.Delete(path);
                return;
            }
            IFileOperation op = null;
            IShellItem item = null;
            try {
                op = (IFileOperation)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("3ad05575-8857-4850-9277-11b85bdb8e09"), true));
                // FOFX_RECYCLEONDELETE (0x00080000) | FOF_NOCONFIRMATION (0x10) | FOF_SILENT (0x4) | FOF_NOERRORUI (0x400):
                // strictly fails instead of falling back to permanent deletion when Recycle Bin quota is exceeded.
                op.SetOperationFlags(0x00080000u | 0x0010u | 0x0004u | 0x0400u);
                SHCreateItemFromParsingName(Canonical(path), IntPtr.Zero, typeof(IShellItem).GUID, out item);
                op.DeleteItem(item, IntPtr.Zero);
                op.PerformOperations();
                if (op.GetAnyOperationsAborted()) throw new OperationCanceledException("清理已取消，剩余条目保持原样。");
            } catch (OperationCanceledException) { throw; }
            catch (Exception error) { throw new IOException("回收站操作失败（未转为永久删除），条目保持原样：" + error.Message, error); }
            finally {
                if (item != null && Marshal.IsComObject(item)) Marshal.ReleaseComObject(item);
                if (op != null && Marshal.IsComObject(op)) Marshal.ReleaseComObject(op);
            }
        }
    }
}
