using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace V8Trace {
    public sealed class WorkerClient : IDisposable {
        readonly ConcurrentQueue<string> messages = new ConcurrentQueue<string>();
        readonly object queueGate = new object();
        readonly object sendGate = new object();
        readonly JavaScriptSerializer sendJson = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        readonly JavaScriptSerializer receiveJson = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        readonly JavaScriptSerializer errorJson = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        readonly object errorGate = new object();
        Process process;
        StreamWriter input;
        IntPtr jobHandle = IntPtr.Zero;
        int sequence;
        long queuedMessages, queuedUtf16Bytes, enqueuedMessages, dequeuedMessages, highWaterMessages, highWaterUtf16Bytes;
        bool started, stdoutEnded = true, stderrEnded = true;

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct IO_COUNTERS {
            public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr CreateJobObjectW(IntPtr securityAttributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int length);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        static IntPtr AttachKillOnCloseJob(Process owned) {
            IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return IntPtr.Zero;
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = 0x2000;
            if (!SetInformationJobObject(job, 9, ref info, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION))) || !AssignProcessToJobObject(job, owned.Handle)) {
                CloseHandle(job);
                return IntPtr.Zero;
            }
            return job;
        }

        public bool Alive { get { try { return started && process != null && !process.HasExited; } catch { return false; } } }
        public bool OutputDrained { get { lock (queueGate) return !Alive && stdoutEnded && stderrEnded && queuedMessages == 0; } }
        public Dictionary<string, object> QueueMetrics { get { lock (queueGate) return new Dictionary<string, object> {
            { "protocol", "v8trace/ui-queue/1" }, { "pendingMessages", queuedMessages }, { "pendingUtf16Bytes", queuedUtf16Bytes },
            { "enqueuedMessages", enqueuedMessages }, { "dequeuedMessages", dequeuedMessages },
            { "highWaterMessages", highWaterMessages }, { "highWaterUtf16Bytes", highWaterUtf16Bytes },
            { "stdoutEnded", stdoutEnded }, { "stderrEnded", stderrEnded },
            { "byteMeaning", "queued UTF-16 string payload; excludes object and parser overhead" },
            { "discardPolicy", "protocol-lossless; diagnostic stderr bounded above 4096 pending frames" } }; } }

        void Enqueue(string text, bool diagnosticOnly) {
            lock (queueGate) {
                if (diagnosticOnly && queuedMessages >= 4096) return;
                messages.Enqueue(text); ++queuedMessages; ++enqueuedMessages; queuedUtf16Bytes += (long)text.Length * 2;
                highWaterMessages = Math.Max(highWaterMessages, queuedMessages); highWaterUtf16Bytes = Math.Max(highWaterUtf16Bytes, queuedUtf16Bytes);
            }
        }

        public void Start(string root) {
            var runtime = Path.Combine(root, "runtime", "v8trace-runtime.exe");
            if (!File.Exists(runtime)) throw new FileNotFoundException("请保留完整便携软件目录，C++ 采集内核缺失；不会自动回退其他运行时。");
            var owned = new Process { StartInfo = new ProcessStartInfo {
                FileName = runtime, Arguments = "--worker", WorkingDirectory = root,
                UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            }};
            owned.OutputDataReceived += (sender, args) => { if (args.Data == null) { lock (queueGate) stdoutEnded = true; } else Enqueue(args.Data, false); };
            owned.ErrorDataReceived += (sender, args) => {
                if (args.Data == null) { lock (queueGate) stderrEnded = true; }
                else if (args.Data.Length > 0) {
                    string payload;
                    lock (errorGate) payload = errorJson.Serialize(new { type = "worker-stderr", error = args.Data });
                    Enqueue(payload, true);
                }
            };
            owned.Start();
            process = owned;
            started = true;
            try {
                jobHandle = AttachKillOnCloseJob(owned);
                input = new StreamWriter(owned.StandardInput.BaseStream, new UTF8Encoding(false)) { AutoFlush = true };
                lock (queueGate) stdoutEnded = false;
                try { owned.BeginOutputReadLine(); } catch { lock (queueGate) stdoutEnded = true; throw; }
                lock (queueGate) stderrEnded = false;
                try { owned.BeginErrorReadLine(); } catch { lock (queueGate) stderrEnded = true; throw; }
            } catch {
                started = false;
                if (input != null) { try { input.Dispose(); } catch { } input = null; }
                else { try { owned.StandardInput.Close(); } catch { } }
                try { if (!owned.HasExited) owned.Kill(); } catch { }
                try { owned.Dispose(); } catch { }
                process = null;
                if (jobHandle != IntPtr.Zero) { CloseHandle(jobHandle); jobHandle = IntPtr.Zero; }
                throw;
            }
        }

        public string Send(string command, Dictionary<string, object> fields = null) {
            lock (sendGate) {
                if (!Alive || input == null) throw new InvalidOperationException("采集内核尚未就绪或已经退出。");
                var message = fields ?? new Dictionary<string, object>();
                var id = (++sequence).ToString();
                message["id"] = id;
                message["command"] = command;
                input.WriteLine(sendJson.Serialize(message));
                return id;
            }
        }

        public bool TryRead(out Dictionary<string, object> message) {
            string text;
            lock (queueGate) {
                if (!messages.TryDequeue(out text)) { message = null; return false; }
                --queuedMessages; ++dequeuedMessages; queuedUtf16Bytes -= (long)text.Length * 2;
            }
            try { message = receiveJson.Deserialize<Dictionary<string, object>>(text); }
            catch (Exception error) { message = new Dictionary<string, object> { { "type", "error" }, { "error", "界面协议解析失败：" + error.Message } }; }
            return true;
        }

        public void ForceStop() {
            lock (sendGate) {
                if (input != null) { try { input.Dispose(); } catch { } input = null; }
            }
            var owned = process;
            if (owned != null) {
                try { if (!owned.HasExited && !owned.WaitForExit(1200)) { try { owned.Kill(); } catch (InvalidOperationException) { } catch (Win32Exception) { } owned.WaitForExit(500); } }
                catch { }
                try { owned.CancelOutputRead(); } catch { }
                try { owned.CancelErrorRead(); } catch { }
                lock (queueGate) { stdoutEnded = true; stderrEnded = true; }
            }
        }

        public void Dispose() {
            ForceStop();
            if (process != null) { try { process.Dispose(); } catch { } process = null; started = false; }
            if (jobHandle != IntPtr.Zero) { CloseHandle(jobHandle); jobHandle = IntPtr.Zero; }
        }
    }
}
