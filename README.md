# KvmLite

Share one mouse, keyboard and clipboard between two Windows PCs. You don't need admin rights, nothing gets installed, and no inbound firewall rule is needed.

Push the mouse off the edge of one screen and it appears on the other PC. Copy text or a picture on one PC and paste it on the other.

## Why another one?

Deskflow, Input Leap and Barrier need an admin install and a Windows service. Mouse Without Borders needs other PCs to be able to connect in through the firewall, and on a locked-down PC only an admin can allow that. KvmLite is for PCs where you have no admin rights.

## Features

- Mouse (move, all buttons, wheel, side buttons) and keyboard, in both directions. Either PC can take control.
- Clipboard sync for text and pictures, up to 4 MB.
- Multi-monitor and high-DPI aware.
- Runs as a normal user, with no install, service or registry changes. Settings are saved next to the exe, or in `%APPDATA%\KvmLite` if that folder isn't writable.
- Encrypted (AES) and authenticated (HMAC-SHA256) with a shared password. A PC with the wrong password can't connect.
- One C# file, built with the compiler that ships with Windows 10/11.

## Build

On each PC, double-click `build.cmd`. It produces `KvmLite.exe` using Windows' own .NET Framework compiler (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`). Nothing is downloaded.

Building on each PC (instead of copying the exe) also helps on work PCs that block downloaded programs.

## Use

1. Open `KvmLite.exe` on both PCs. The top line shows **This PC's address**.
2. On each PC:
   - **Other PC's address:** the address shown on the *other* PC.
   - **Port:** the same on both (default `24850`).
   - **Password:** the same on both, at least 6 characters.
   - **Other PC sits to my:** the side of your screen the other PC is on. Example: PC A says *Right* and PC B says *Left*.
3. Press **Start** on both. The status changes to **Connected**.
4. Push the mouse off the chosen edge to move to the other PC. To come back, push it off the matching edge on the other side, press **Scroll Lock**, or just touch the other PC's own mouse.

If Windows Firewall asks to allow access, you can press **Cancel**. It still works (see below).

Tick **Connect automatically when opened** to skip pressing Start next time. To start it with Windows, put a shortcut to `KvmLite.exe` in `shell:startup`. That doesn't need admin either.

## How it works without admin rights

- **Input:** low-level mouse and keyboard hooks capture input, and `SendInput` replays it. A normal user is allowed to do both.
- **Network:** both PCs send UDP packets to each other on the same port. Windows Firewall treats packets from an address you have already sent to as replies, so neither PC needs an inbound rule.
- **Security:** a key is derived from the password (PBKDF2) and mixed with fresh random values each session, so recorded old traffic can't be replayed.
- **Reliability:** key presses, clicks and clipboard data are numbered, acknowledged and resent if lost, so a dropped packet never leaves a key stuck. Mouse movement is sent without resends for speed.

## Limits

These come from Windows itself and apply to every tool that runs without admin rights:

- It can't control windows running as administrator, UAC prompts, the lock screen, or Ctrl+Alt+Del.
- Both PCs must be able to reach each other directly (same network, or a VPN between them). It doesn't go through the internet or a relay.
- Two PCs only.
- Clipboard covers text and pictures, not files.
- Some company networks block traffic between PCs on the same network. Then nothing short of an IT change will connect them.

## Self-test

```
KvmLite.exe --selftest
```

Runs two peers over loopback with 20% simulated packet loss. It checks the connection, in-order delivery, a 300 KB clipboard-sized transfer, reconnecting after a restart, wrong-password refusal, and the screen-edge logic. Results go to the console and `selftest-result.txt`. The exit code is 0 if everything passes.

## License

MIT
