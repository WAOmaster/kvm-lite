// Win32 calls. Everything here works for a normal (non-admin) user.
using System;
using System.Drawing;
using System.Runtime.InteropServices;

namespace KvmLite
{
    static class Native
    {
        public const int WH_KEYBOARD_LL = 13, WH_MOUSE_LL = 14;
        public const int WM_MOUSEMOVE = 0x200, WM_LBUTTONDOWN = 0x201, WM_LBUTTONUP = 0x202, WM_RBUTTONDOWN = 0x204, WM_RBUTTONUP = 0x205,
                         WM_MBUTTONDOWN = 0x207, WM_MBUTTONUP = 0x208, WM_MOUSEWHEEL = 0x20A, WM_XBUTTONDOWN = 0x20B, WM_XBUTTONUP = 0x20C,
                         WM_MOUSEHWHEEL = 0x20E, WM_CLIPBOARDUPDATE = 0x031D;
        public const uint MOUSEEVENTF_MOVE = 1, LEFTDOWN = 2, LEFTUP = 4, RIGHTDOWN = 8, RIGHTUP = 0x10, MIDDLEDOWN = 0x20, MIDDLEUP = 0x40,
                          XDOWN = 0x80, XUP = 0x100, WHEEL = 0x800, HWHEEL = 0x1000, VIRTUALDESK = 0x4000, ABSOLUTE = 0x8000;
        public const uint KEYEVENTF_EXTENDEDKEY = 1, KEYEVENTF_KEYUP = 2, KEYEVENTF_SCANCODE = 8;
        public const int VK_CAPITAL = 0x14, VK_NUMLOCK = 0x90, VK_SCROLL = 0x91;
        public const uint ES_SYSTEM_REQUIRED = 1, ES_DISPLAY_REQUIRED = 2;
        public const int WS_EX_TRANSPARENT = 0x20, WS_EX_TOOLWINDOW = 0x80, WS_EX_LAYERED = 0x80000, WS_EX_NOACTIVATE = 0x8000000, WS_EX_TOPMOST = 8;

        public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)] public struct MSLLHOOKSTRUCT { public POINT pt; public uint mouseData, flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct KBDLLHOOKSTRUCT { public uint vkCode, scanCode, flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Explicit)] public struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
        [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public InputUnion u; }

        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SetWindowsHookEx(int idHook, HookProc fn, IntPtr hMod, uint threadId);
        [DllImport("user32.dll")] public static extern bool UnhookWindowsHookEx(IntPtr h);
        [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr h, int nCode, IntPtr wParam, IntPtr lParam);
        [DllImport("kernel32.dll")] public static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
        [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] public static extern bool AddClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern bool RemoveClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern short GetKeyState(int vk);
        [DllImport("user32.dll")] public static extern bool LockWorkStation();
        [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);
        [DllImport("user32.dll")] static extern bool SetSystemCursor(IntPtr hcur, uint id);
        [DllImport("user32.dll")] static extern IntPtr CopyIcon(IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr CreateCursor(IntPtr hInst, int xHot, int yHot, int w, int h, byte[] andPlane, byte[] xorPlane);
        [DllImport("user32.dll")] static extern bool SystemParametersInfo(uint action, uint param, IntPtr pv, uint winIni);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
        [DllImport("shcore.dll")] static extern int SetProcessDpiAwareness(int v);
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
        [DllImport("kernel32.dll")] public static extern bool AttachConsole(int pid);

        public static void SetDpiAware()
        {
            try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; } catch { }
            try { if (SetProcessDpiAwareness(2) == 0) return; } catch { }
            try { SetProcessDPIAware(); } catch { }
        }

        static readonly int InputSize = Marshal.SizeOf(typeof(INPUT));

        public static void Mouse(uint flags, int dx, int dy, uint data)
        {
            var i = new INPUT { type = 0 };
            i.u.mi = new MOUSEINPUT { dx = dx, dy = dy, mouseData = data, dwFlags = flags };
            SendInput(1, new[] { i }, InputSize);
        }

        public static void Key(ushort vk, ushort scan, bool ext, bool up)
        {
            var i = new INPUT { type = 1 };
            uint f = (up ? KEYEVENTF_KEYUP : 0) | (ext ? KEYEVENTF_EXTENDEDKEY : 0);
            if (scan != 0) { f |= KEYEVENTF_SCANCODE; i.u.ki = new KEYBDINPUT { wVk = 0, wScan = scan, dwFlags = f }; }
            else i.u.ki = new KEYBDINPUT { wVk = vk, wScan = 0, dwFlags = f };
            SendInput(1, new[] { i }, InputSize);
        }

        // types one character directly, whatever the keyboard layout
        public static void Unicode(char ch, bool up)
        {
            var i = new INPUT { type = 1 };
            i.u.ki = new KEYBDINPUT { wVk = 0, wScan = ch, dwFlags = 4u | (up ? KEYEVENTF_KEYUP : 0) };
            SendInput(1, new[] { i }, InputSize);
        }

        public static void TapVk(ushort vk) { Key(vk, 0, false, false); Key(vk, 0, false, true); }

        public static bool Toggled(int vk) { return (GetKeyState(vk) & 1) != 0; }

        public static void MoveAbs(Point p)
        {
            var v = Geo.Virtual;
            int nx = (int)Math.Round((p.X - v.Left) * 65535.0 / Math.Max(1, v.Width - 1));
            int ny = (int)Math.Round((p.Y - v.Top) * 65535.0 / Math.Max(1, v.Height - 1));
            Mouse(MOUSEEVENTF_MOVE | ABSOLUTE | VIRTUALDESK, nx, ny, 0);
        }

        public static Point CursorPos() { POINT p; GetCursorPos(out p); return new Point(p.X, p.Y); }

        // ---- hide the pointer while it is parked (this PC is driving another one)
        static readonly uint[] CursorIds = { 32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644, 32645, 32646, 32648, 32649, 32650, 32651 };
        static bool cursorHidden;

        public static void HideCursor()
        {
            if (cursorHidden) return;
            var and = new byte[128]; for (int i = 0; i < and.Length; i++) and[i] = 0xFF;
            var blank = CreateCursor(IntPtr.Zero, 0, 0, 32, 32, and, new byte[128]);
            if (blank == IntPtr.Zero) return;
            foreach (var id in CursorIds) SetSystemCursor(CopyIcon(blank), id);
            cursorHidden = true;
        }

        public static void ShowCursorIfHidden() { if (cursorHidden) RestoreCursor(); }

        // reloads the user's own pointer scheme; safe to call any time
        public static void RestoreCursor()
        {
            SystemParametersInfo(0x57 /*SPI_SETCURSORS*/, 0, IntPtr.Zero, 0);
            cursorHidden = false;
        }
    }
}
