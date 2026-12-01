# htb-start

An optional HackTheBox VPN helper for Aiszx on Parrot OS. It is not part of the Aiszx core and Aiszx does not need it.

It:

1. imports your HackTheBox `.ovpn` files into NetworkManager and keeps them in sync with the folder,
2. connects the VPN for the mode you choose (exam, academy, labs or your own) and disconnects any other HTB VPN,
3. sets `$LHOST` to your VPN address in every bash terminal, refreshed at each prompt, so it stays right after a reconnect,
4. at login, reconnects the profile you used last and keeps watching the folder in the background.

It opens no windows and runs no terminal multiplexer: use whatever terminals you like.

## Requirements

- Parrot OS (or another Debian-based desktop) running NetworkManager
- `sudo apt install network-manager-openvpn-gnome`
- bash as your shell (for `$LHOST`)

No `sudo` is needed at run time: NetworkManager lets the logged-in desktop user connect VPNs.

## Install

From your Aiszx checkout, inside the Parrot VM (not on a VMware shared folder):

```bash
bash contrib/htb-start/htb-start setup            # --no-autostart / --no-bashrc to skip those parts
```

Setup:

- links `~/.local/bin/htb-start` to this script, so `git pull` updates it,
- creates `~/.config/aiszx/htb-start.conf` from [htb-start.conf.example](htb-start.conf.example) if you don't have one (mode 600),
- creates the VPN folder (`~/htb-vpn` by default, mode 700),
- adds `~/.config/autostart/htb-start.desktop`, which runs `htb-start --auto` when you log in,
- adds a marked block to `~/.bashrc` that sets `$LHOST` (open a new terminal, or `source ~/.bashrc`),
- imports the `.ovpn` files already in the folder.

Running setup again is safe: it keeps your config and replaces its own `~/.bashrc` block instead of adding a second one.

## Use

```bash
htb-start labs                 # connect a labs profile
htb-start exam                 # switch to the exam VPN
htb-start academy-exam.ovpn    # pick one file directly
htb-start                      # the profile you used last
htb-start status               # files, modes, NetworkManager profiles, LHOST
htb-start down                 # disconnect
htb-start sync                 # import/update/remove profiles now
htb-start watch                # keep syncing in this terminal and print VPN/LHOST changes
htb-start lhost                # print the VPN address (exit 1 if down)
```

- **Modes** map file names to profiles. If several files match a mode, you get a menu once and your choice is remembered for that mode until that file is gone.
- **New or replaced `.ovpn` files** (after an HTB server switch or key reset) are picked up at every `htb-start` run, and within a few seconds while the login autostart (or `htb-start watch`) is running. A replaced file is re-imported and, if it was connected, reconnected. A new file is imported but not connected until you ask for it. A deleted file's profile is removed. Only profiles whose names start with `HTB_NM_PREFIX` (`htb-`) are ever touched.
- **Login autostart** runs in the background without a window and logs to `~/.local/state/aiszx/htb-start/auto.log`.
- **Aiszx** is separate: create your engagements and targets with `pentest.py` as usual. htb-start never creates engagements, targets or scope rules. Scope stays a deliberate choice.

## Configuration and privacy

All personal settings live in `~/.config/aiszx/htb-start.conf`, outside the repository. State (last profile, per-mode choices, file checksums, the autostart log) lives in `~/.local/state/aiszx/htb-start/`. The repository only ships the template with neutral defaults, so a fork starts from the same template and its own config.

Never commit `.ovpn` files: they contain your HackTheBox VPN keys. Aiszx's `.gitignore` ignores `*.ovpn`, but keep the VPN folder outside the repository anyway. Note that NetworkManager keeps its own copy of the certificates (under `~/.cert/nm-openvpn/`) for imported profiles.

Set `HTB_START_CONFIG=/path/to/file` to use a different config file.

## Upgrading from the tmux version

Earlier versions opened a terminal with a 2×2 tmux workspace. That is gone. After `git pull`:

```bash
htb-start setup                    # refreshes the autostart entry and adds $LHOST to ~/.bashrc
tmux kill-session -t htb 2>/dev/null   # close the old workspace if it is still running
```

Your existing config keeps working. The old `HTB_ENGAGEMENTS`, `HTB_TERMINAL`, `HTB_TMUX_*`, `HTB_PANE_*`, `HTB_TUN_WAIT`, `HTB_FALLBACK_DIR` and `HTB_AISZX` lines are ignored; delete them when convenient.

## Uninstall

```bash
htb-start uninstall    # removes the link, the autostart entry, the ~/.bashrc block and the htb-* NetworkManager profiles
```

Your config file, state and `.ovpn` folder are kept.

## Running in a VMware VM

- Install and run it inside the guest, not from `/mnt/hgfs`.
- Connect the HTB VPN only in the guest. HTB allows one connection at a time, and a host connection would kick the guest's.
