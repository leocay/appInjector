using Microsoft.Win32;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;

namespace AppWPF
{
    public partial class MainWindow : Window
    {
        public MainWindow()
        {
            InitializeComponent();
            TxtPid.Text = "";
            TxtDll.Text = "";
        }

        // ---------- UI helpers ----------
        void Log(string s)
        {
            Dispatcher.Invoke(() =>
            {
                TxtLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {s}\n");
                TxtLog.ScrollToEnd();
            });
        }
        bool TryGetPid(out int pid)
        {
            if (!int.TryParse(TxtPid.Text.Trim(), out pid) || pid <= 0)
            {
                Log("❌ PID không hợp lệ.");
                return false;
            }
            return true;
        }

        // ---------- Buttons ----------
        private void BtnBrowse_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Filter = "DLL files (*.dll)|*.dll|All files (*.*)|*.*" };
            if (dlg.ShowDialog() == true)
                TxtDll.Text = dlg.FileName;
        }

        private async void BtnInject_Click(object sender, RoutedEventArgs e)
        {
            if (!TryGetPid(out var pid)) return;
            string dll = TxtDll.Text.Trim();
            if (!File.Exists(dll)) { Log("❌ DLL không tồn tại."); return; }

            BtnInject.IsEnabled = BtnPressC.IsEnabled = BtnPressCWait.IsEnabled = false;
            try
            {
                await Task.Run(() => DoInject(pid, dll));
            }
            catch (Exception ex) { Log("❌ Exception: " + ex.Message); }
            finally { BtnInject.IsEnabled = BtnPressC.IsEnabled = BtnPressCWait.IsEnabled = true; }
        }

        private async void BtnPressC_Click(object sender, RoutedEventArgs e)
        {
            if (!TryGetPid(out var pid)) return;
            await Task.Run(() => TriggerPressC(pid, 0));
        }

        private async void BtnInjectAndPressC_Click(object sender, RoutedEventArgs e)
        {
            if (!TryGetPid(out var pid)) return;
            string dll = TxtDll.Text.Trim();
            if (!File.Exists(dll)) { Log("❌ DLL không tồn tại."); return; }

            BtnInject.IsEnabled = BtnPressC.IsEnabled = BtnPressCWait.IsEnabled = false;
            try
            {
                bool ok = await Task.Run(() => DoInject(pid, dll));
                if (ok)
                {
                    // chờ DLL khởi tạo hook & Named Event
                    await Task.Run(() => TriggerPressC(pid, waitMs: 3000));
                }
            }
            catch (Exception ex) { Log("❌ Exception: " + ex.Message); }
            finally { BtnInject.IsEnabled = BtnPressC.IsEnabled = BtnPressCWait.IsEnabled = true; }
        }

        private void BtnCheckBitness_Click(object sender, RoutedEventArgs e)
        {
            if (!TryGetPid(out var pid)) return;
            try
            {
                var is64 = ProcessIs64Bit(pid, out bool unknown);
                if (unknown) Log("⚠️ Không xác định được bitness (IsWow64Process2 không khả dụng). Hãy chắc cấu hình x86/x64 khớp target.");
                else Log(is64 ? "✅ Target là 64-bit." : "✅ Target là 32-bit.");
                Log($"Proc injector hiện {(Environment.Is64BitProcess ? "64-bit" : "32-bit")}.");
            }
            catch (Exception ex) { Log("❌ " + ex.Message); }
        }

        // ---------- Core: inject + trigger ----------
        bool DoInject(int pid, string dllPath)
        {
            EnableDebugPrivilege();

            var hProcess = OpenProcess(ProcessAccessFlags.All, false, pid);
            if (hProcess == IntPtr.Zero)
            {
                Log($"❌ OpenProcess thất bại. err={Marshal.GetLastWin32Error()}");
                return false;
            }

            try
            {
                string full = Path.GetFullPath(dllPath);
                byte[] bytes = Encoding.Unicode.GetBytes(full + "\0");

                IntPtr remoteMem = VirtualAllocEx(hProcess, IntPtr.Zero, (uint)bytes.Length,
                    AllocationType.Commit | AllocationType.Reserve, MemoryProtection.ReadWrite);
                if (remoteMem == IntPtr.Zero)
                {
                    Log($"❌ VirtualAllocEx thất bại. err={Marshal.GetLastWin32Error()}");
                    return false;
                }

                if (!WriteProcessMemory(hProcess, remoteMem, bytes, (uint)bytes.Length, out var _))
                {
                    Log($"❌ WriteProcessMemory thất bại. err={Marshal.GetLastWin32Error()}");
                    return false;
                }

                IntPtr hKernel = GetModuleHandle("kernel32.dll");
                IntPtr pLoadLib = GetProcAddress(hKernel, "LoadLibraryW");
                if (pLoadLib == IntPtr.Zero)
                {
                    Log("❌ Không tìm được LoadLibraryW.");
                    return false;
                }

                var hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0, pLoadLib, remoteMem, 0, out _);
                if (hThread == IntPtr.Zero)
                {
                    Log($"❌ CreateRemoteThread thất bại. err={Marshal.GetLastWin32Error()}");
                    return false;
                }

                WaitForSingleObject(hThread, 10_000);
                GetExitCodeThread(hThread, out var hModLoaded);
                CloseHandle(hThread);

                if (hModLoaded == IntPtr.Zero)
                {
                    Log("❌ LoadLibraryW trong tiến trình đích trả về NULL (inject fail).");
                    return false;
                }

                Log($"✅ Inject OK. Module @ 0x{hModLoaded.ToInt64():X}");
                return true;
            }
            finally { CloseHandle(hProcess); }
        }

        void TriggerPressC(int pid, int waitMs)
        {
            if (waitMs > 0) Thread.Sleep(waitMs);

            string name = $"Global\\IL_PressC_{pid}";
            EventWaitHandle? ev = null;

            // chờ tối đa ~3s nếu event chưa sẵn sàng
            int retries = 15;
            while (retries-- > 0)
            {
                try
                {
                    ev = EventWaitHandle.OpenExisting(name);
                    break;
                }
                catch (WaitHandleCannotBeOpenedException)
                {
                    Thread.Sleep(200);
                }
            }

            if (ev == null)
            {
                Log($"❌ Không mở được Named Event: {name}. Có chắc DLL đã hook?");
                return;
            }

            using (ev)
            {
                ev.Set();
                Log("✅ Đã trigger 'Press C' qua hook (không cần active).");
            }
        }

        // ---------- Bitness detect ----------
        bool ProcessIs64Bit(int pid, out bool unknown)
        {
            unknown = false;
            if (!Environment.Is64BitOperatingSystem) return false;

            IntPtr hProc = OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                // Try IsWow64Process2 first
                if (IsWow64Process2(hProc, out ushort processMachine, out ushort nativeMachine))
                {
                    // If running under WOW64, it's 32-bit; else native ⇒ 64-bit.
                    return processMachine == 0 ? true : false;
                }
                // Fallback IsWow64Process
                bool wow;
                if (!IsWow64Process(hProc, out wow)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return !wow;
            }
            finally { CloseHandle(hProc); }
        }

        // ---------- Privilege ----------
        void EnableDebugPrivilege()
        {
            if (!OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, out IntPtr hToken)) return; // TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY
            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeDebugPrivilege", out luid)) return;
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = 0x2 } // SE_PRIVILEGE_ENABLED
                };
                AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally { CloseHandle(hToken); }
        }

        // ---------- P/Invoke ----------
        [Flags]
        enum ProcessAccessFlags : uint
        {
            All = 0x001F0FFF,
            QueryInformation = 0x0400,
            QueryLimitedInformation = 0x1000,
            VMOperation = 0x0008,
            VMRead = 0x0010,
            VMWrite = 0x0020,
            CreateThread = 0x0002
        }

        [Flags]
        enum AllocationType : uint { Commit = 0x1000, Reserve = 0x2000 }
        [Flags]
        enum MemoryProtection : uint { ReadWrite = 0x04 }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(ProcessAccessFlags dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize,
            AllocationType flAllocationType, MemoryProtection flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer,
            uint nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true, ExactSpelling = true)]
        static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize,
            IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeThread(IntPtr hThread, out IntPtr lpExitCode);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState, int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsWow64Process(IntPtr hProcess, out bool Wow64Process);

        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "IsWow64Process2")]
        static extern bool IsWow64Process2(IntPtr hProcess, out ushort processMachine, out ushort nativeMachine);

        [StructLayout(LayoutKind.Sequential)]
        struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privileges;
        }
    }
}
