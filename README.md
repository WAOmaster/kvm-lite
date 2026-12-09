# KvmLite

Share one mouse, keyboard, clipboard and files across up to 8 Windows PCs. You don't need admin rights, nothing gets installed, and no inbound firewall rule is needed.

Push the pointer off the edge of one screen and it appears on the next PC. Copy on one PC and paste on another, whether it's text, formatted text, pictures or files. Drag files from one screen to another.

## Why another one?

Deskflow, Input Leap and Barrier need an admin install and a Windows service. Mouse Without Borders and ShareMouse need other PCs to be able to connect in through the firewall, and on a locked-down PC only an admin can allow that. KvmLite is for PCs where you have no admin rights. If you do have admin, an optional install unlocks a few extras (see below).

## Features

| | |
|---|---|
| **Several PCs** | Up to 8 PCs, arranged on a grid like the screens on your desk. Each PC only needs to know one other PC's address, and the rest are learned. |
| **Layout editor** | Drag PCs around on the **Screens** tab. The layout is shared with every PC automatically. |
| **Hotkeys** | Jump to any PC, keep the pointer on one screen, game mode, lock all PCs (see below). |
| **Clipboard** | Text, formatted text (RTF), HTML and pictures, in every direction. |
| **Files** | Copy files or folders on one PC and paste them on another with Ctrl+V. Or drag them across the edge, and they land in `Downloads\KvmLite` on the other PC. Default limit 100 MB, which you can change. |
| **Safe switching** | Optional delay at the edge, ignored corners, touch the edge twice to switch, and no switching while a button is held. |
| **Comfort** | The pointer on the PC you're not using is hidden. Optionally that PC's screens are dimmed. Caps Lock and Num Lock match. PCs stay awake while you work on another one. |
| **Game mode** | Raw mouse movement for games and 3D apps. The pointer stays on that screen. |
| **Easy setup** | Pairing code generator, **Find PCs** on the local network, start with Windows, start hidden in the tray. |
| **Secure** | Encrypted (AES) and authenticated (HMAC-SHA256) with the pairing code. A PC with the wrong code can't connect. Received files can't escape their folder. |
| **No admin** | Runs as a normal user, with no install, service or registry changes. It's built with the compiler that ships with Windows. |

## Build

Double-click `build.cmd`. It produces `KvmLite.exe` using Windows' own .NET Framework compiler (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`). Nothing is downloaded.

Building on each PC (instead of copying the exe) also helps on work PCs that block downloaded programs.

## Set up

1. On the first PC, open `KvmLite.exe`, press **New code** and note the pairing code.
2. On every PC:
   - **This PC's name:** must be different on each PC (it defaults to the computer name).
   - **Pairing code:** the same on all PCs.
   - **Port:** the same on all PCs (default `24850`).
   - **Other PCs' addresses:** at least one other PC's address (shown at the top of KvmLite on that PC). More is fine.
3. Press **Start** on each PC. The PCs appear in the list as **Connected**.
4. On any one PC, open **Screens** and drag the PCs to match where the screens sit. Every PC gets the change.

If Windows Firewall asks to allow access, you can press **Cancel**. It still works, because each PC sends to the others first (see below).

## Hotkeys

These use the keyboard you're typing on.

| Keys | What it does |
|---|---|
| **Scroll Lock** | Bring the pointer back to this PC |
| **Ctrl+Alt+F1 … F8** | Jump to PC 1 … 8 (the numbers are shown on the Screens tab) |
| **Ctrl+Alt+Shift+S** | Keep the pointer on the current screen (press again to release) |
| **Ctrl+Alt+Shift+G** | Game mode on/off |
| **Ctrl+Alt+Shift+L** | Lock every PC |

Touching a PC's own mouse also takes that PC back.

## Optional: admin install (only if you have admin rights)

Run `install-admin.cmd`. It asks Windows for admin rights once, then:

- copies KvmLite to `Program Files\KvmLite`
- starts it **with admin rights every time you sign in**, so it can also control windows running as administrator
- adds a firewall rule (private and work networks only), so **Find PCs** and incoming connections always work

`uninstall-admin.cmd` removes all of it. Your settings are kept.

What still can't be controlled, even with the admin install:

- **UAC prompts, the lock screen and the sign-in screen.** These run on Windows' secure desktop, which only a program running as a system service can reach (that's how Mouse Without Borders' "service mode" works). A system-level program that accepts input over the network is a big security risk, so it isn't included yet.
- **Dragging files across screens from Explorer.** Windows blocks dragging from a normal app into an admin app. Use copy/paste instead.

## How it works without admin rights

- **Input:** low-level mouse and keyboard hooks capture input, and `SendInput` replays it. A normal user is allowed to do both.
- **Network:** every PC sends UDP packets to the others on the same port. Windows Firewall treats packets from an address you've already sent to as replies, so no inbound rule is needed.
- **Routing:** the PC whose keyboard you use always does the routing. When the pointer leaves one remote PC, that PC reports which edge it left through, and the routing PC hands control to the next PC in the layout.
- **Two lanes:** each pair of PCs has two numbered, acknowledged, resent-if-lost lanes. One carries key presses and clicks, the other carries clipboard and files. A big file never delays a key press: the self-test sends 300 key messages during a 24 MB transfer and checks they arrive in well under a second.
- **Security:** a key is derived from the pairing code (PBKDF2) and mixed with fresh random values each session, so recorded old traffic can't be replayed.

## Limits

- Admin windows, UAC prompts and the lock screen can't be controlled without the admin install. UAC and the lock screen can't be controlled even with it (see above).
- PCs must reach each other directly (same network, or a VPN). There's no internet relay.
- **Find PCs** uses network broadcast. Without the admin install, the firewall may block it. Typing one address always works.
- Some company networks block traffic between PCs on the same network. Then nothing short of an IT change will connect them.
- Windows only for now (see below).

## Mac and Linux

There are two ways Mac and Linux PCs could join:

1. **Talk to Deskflow (recommended next step).** [Deskflow](https://github.com/deskflow/deskflow) runs on Mac and Linux and its [protocol is documented](https://deskflow.github.io/deskflow/protocol_reference.html): TCP port 24800 with TLS. If KvmLite learned that protocol, a Mac or Linux PC running Deskflow could share with KvmLite PCs.
   - When KvmLite *connects out* to a Deskflow PC, it still needs no admin.
   - When a Deskflow PC connects *in* to a KvmLite PC, that Windows PC needs the firewall rule from the admin install.
   - Text and picture clipboard work through Deskflow. File copy doesn't, because Deskflow doesn't support it.
2. **Native KvmLite for Mac and Linux.** This means rewriting the input parts for each system:
   - **macOS:** needs the user to grant the Accessibility permission (not admin).
   - **Linux on X11:** straightforward.
   - **Linux on Wayland:** depends on desktop portals and libei.

   Much more work, but it would keep all features, including files and the no-admin network trick.

## Self-test

```
KvmLite.exe --selftest
```

What it checks:
- three PCs connecting with 15% simulated packet loss
- input arriving in order and on time during a 24 MB transfer
- a new PC being accepted when it knows only one address
- reconnecting after a restart
- wrong-code refusal
- the layout logic
- clipboard and file packages, including refusing a package that tries to write outside its folder
- the screen-edge logic

Results go to the console and `selftest-result.txt`. The exit code is 0 if everything passes.

To try two copies on one PC (for development), set `KVMLITE_MULTI=1` and run them from different folders on different ports. They'll share one real mouse, so this only shows that they connect, not that switching works.

## License

MIT
