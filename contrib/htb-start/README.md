# htb-start

An optional session launcher for HackTheBox work with Aiszx on Parrot OS. It is not part of the Aiszx core and Aiszx does not need it.

With one command, or automatically when you log in, it:

1. imports your HackTheBox `.ovpn` files into NetworkManager and keeps them in sync with the folder,
2. connects the VPN for the mode you choose (exam, academy, labs or your own) and disconnects any other HTB VPN,
3. opens one maximized terminal with a 2×2 tmux grid:

```
┌──────────────────────────┬──────────────────────────┐
│ VPN status (top left)    │ work shell               │
├──────────────────────────┼──────────────────────────┤
│ work shell               │ work shell               │
└──────────────────────────┴──────────────────────────┘
```

The work shells open in the Aiszx workspace of the mode's engagement, or of a target if you name one. In every pane `$LHOST` is your VPN address, refreshed at each prompt, so it stays right after a reconnect. The grid resizes with the window, so it follows VMware's guest resolution changes.

## Requirements

- Parrot OS (or another Debian-based desktop) running NetworkManager, with a graphical session
- `sudo apt install network-manager-openvpn-gnome tmux`
- tmux 3.0 or newer, Python 3 (already needed by Aiszx)
- A terminal emulator. The default is `mate-terminal`; set `HTB_TERMINAL` for others.

No `sudo` is needed at run time: NetworkManager lets the logged-in desktop user connect VPNs.

## Install

From your Aiszx checkout, inside the Parrot VM (not on a VMware shared folder):

```bash
bash contrib/htb-start/htb-start setup            # add --no-autostart to skip the login autostart
```

Setup:

- links `~/.local/bin/htb-start` to this script, so `git pull` updates it,
- creates `~/.config/aiszx/htb-start.conf` from [htb-start.conf.example](htb-start.conf.example) if you don't have one (mode 600),
- creates the VPN folder (`~/htb-vpn` by default, mode 700),
- adds `~/.config/autostart/htb-start.desktop`, which runs `htb-start --auto` when you log in,
- imports the `.ovpn` files already in the folder.

Then create the Aiszx engagements the modes point to (once):

```bash
python3 pentest.py engagement add htb-exam    --name "HTB exam"
python3 pentest.py engagement add htb-academy --name "HTB Academy"
python3 pentest.py engagement add htb-labs    --name "HTB labs"
```

htb-start never creates engagements, targets or scope rules for you. Scope stays a deliberate choice.

## Use

```bash
htb-start labs                 # connect a labs profile, open the workspace
htb-start labs 10.129.2.15     # same, work panes in that Aiszx target's workspace
htb-start exam                 # switch to the exam VPN (the VPN pane restarts; your shells stay)
htb-start academy-exam.ovpn    # pick one file directly
htb-start                      # the profile you used last
htb-start status               # files, modes, NetworkManager profiles, LHOST
htb-start down                 # disconnect
htb-start sync                 # import/update/remove profiles now
```

- **Modes** map file names to profiles. If several files match a mode, you get a menu once. Your choice is remembered, and so is the last profile, which `--auto` uses at login.
- **New or replaced `.ovpn` files** (after an HTB server switch or key reset) are picked up at the next run, or within a few seconds while the VPN pane is watching. A changed file is re-imported, and a deleted file's profile is removed. Only profiles whose names start with `HTB_NM_PREFIX` (`htb-`) are ever touched.
- **The VPN pane:** Ctrl+C stops the watcher and gives you a shell there. The VPN stays up, because NetworkManager owns it.
- **tmux:** `Ctrl+b z` zooms a pane, and `Ctrl+b d` detaches (the VPN and running scans keep going). `htb-start` reattaches.
- **Aiszx targets** only appear after you register them: `python3 pentest.py -e htb-labs target add <ip> --scope`.

## Configuration and privacy

All personal settings live in `~/.config/aiszx/htb-start.conf`, outside the repository. State (last profile, file checksums) lives in `~/.local/state/aiszx/htb-start/`. The repository only ships the template with neutral defaults, so a fork starts from the same template and its own config.

Never commit `.ovpn` files: they contain your HackTheBox VPN keys. Aiszx's `.gitignore` ignores `*.ovpn`, but keep the VPN folder outside the repository anyway. Note that NetworkManager keeps its own copy of the certificates (under `~/.cert/nm-openvpn/`) for imported profiles.

Set `HTB_START_CONFIG=/path/to/file` to use a different config file.

## Uninstall

```bash
htb-start uninstall    # removes the link, the autostart entry and the htb-* NetworkManager profiles
```

Your config file, state and `.ovpn` folder are kept.

## Running in a VMware VM

- Install and run it inside the guest. Running it from `/mnt/hgfs` works, but the panes re-run the script, so a slow or unmounted share breaks them.
- Connect the HTB VPN only in the guest. HTB allows one connection at a time, and a host connection would kick the guest's.
- `open-vm-tools-desktop` makes the guest resolution follow the VMware window, and tmux keeps the grid in proportion.
- Avoid Ctrl+Alt shortcuts if you bind `htb-start` to a key: VMware uses Ctrl+Alt to release input.
