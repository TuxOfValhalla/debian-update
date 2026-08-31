# debian-update v1.0.0

[![Debian](https://img.shields.io/badge/Debian-Testing%20%7C%20Sid%20%7C%2013-A81D33?logo=debian&logoColor=white)](https://www.debian.org/)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL%203.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-X11%20%7C%20Wayland-brightgreen)]()
[![i18n](https://img.shields.io/badge/Languages-20%20Locales-orange)]()
[![Ko-fi](https://img.shields.io/badge/Support-Ko--fi-F16061?logo=kofi&logoColor=white)](https://ko-fi.com/tuxofvalhalla)

A lightweight, modern system tray indicator and terminal upgrade suite crafted specifically for **Debian GNU/Linux** (Testing, Sid, and Trixie / Debian 13).

`debian-update` bridges the gap between terminal package management and desktop convenience. It silently monitors your software repositories in the background without locking APT, notifies you with smooth animated tray alerts when updates are ready, and provides an interactive, unified CLI tool that handles **APT**, **Flatpak**, and **Snap** updates with full **Secure Boot** kernel & DKMS/NVIDIA signing support.

---

## 📸 Screenshots

### Desktop & System Tray Applet
<p align="center">
  <img src="assets/screenshots/01_debian_update_status_applet.png" width="48%" alt="Debian Update Systray Indicator" />
  <img src="assets/screenshots/02_debian_update_applet_menu.png" width="48%" alt="Debian Update Applet Menu" />
</p>

### Interactive CLI Terminal Suite
<p align="center">
  <img src="assets/screenshots/03_debian_update_CLI.png" width="48%" alt="Debian Update CLI Overview" />
  <img src="assets/screenshots/04_debian_update_CLI.png" width="48%" alt="Debian Update CLI Upgrade Execution" />
</p>

---

## 💡 Why `debian-update` Makes Your Life Easier

Managing a rolling or fast-moving Debian system (Testing/Sid) often means running separate update commands for different package ecosystems, constantly checking if your NVIDIA modules or kernels got unsigned by an update, or forgetting to check for Flatpak updates.

* **Never get APT lock collisions:** Background checks update package lists and Flathub appstream caches cleanly and non-interactively without holding the `dpkg` database lock.
* **Unified Single-Command Upgrades:** Update everything—APT packages, Flatpak applications, and Snap packages—in one structured, interactive CLI run.
* **Zero-Hassle Secure Boot Signing:** If UEFI Secure Boot is active, newly installed kernels and DKMS/NVIDIA modules are automatically detected and signed using system MOK keys.
* **Smooth, Non-Intrusive Tray Notifications:** 30 FPS pulsing animation alerts you when updates arrive, and settles back smoothly to 100% resting size.
* **Full Autostart Out of the Box:** Systemd timer and desktop applet automatically configure themselves for all desktop environments (KDE Plasma, GNOME, XFCE, etc.).
* **Native in 20 Languages:** Automatic locale detection and real-time language switching directly from the tray menu.

---

## ✨ Features

* **🖥️ System Tray Indicator & Notifications:**
  * **Qt-based Status Applet:** Native Freedesktop StatusNotifierItem applet supporting both Wayland and X11 sessions.
  * **Smooth 30 FPS Pulse Alert:** Visually pulses when new updates arrive before cleanly resting.
  * **Rich Context Menu:** Categorized breakdown of APT, Flatpak, and Snap updates, time since last check, next scheduled check, and direct triggers.

* **📦 Unified Package Management:**
  * **APT Integration:** Interactive package simulation and upgrade workflow adhering strictly to Debian Policy.
  * **Flatpak Upgrades:** Automatically refreshes AppStream metadata in the background and upgrades user & system Flatpaks.
  * **Snap Integration:** Automatically includes Snap package refreshes if `snapd` is present.
  * **Service Health & Memory Checks:** Integrated with `needrestart` to detect and safely restart services running outdated in-memory libraries.

* **🔐 Automated Secure Boot & NVIDIA Verification:**
  * **Passive Sysfs Detection:** 100% passive UEFI status check (`/sys/firmware/efi/efivars/`) with zero intrusive commands.
  * **Automatic Kernel & DKMS Signing:** Automatically signs kernels (`sbsign`) and DKMS/NVIDIA modules with system MOK keys (`/var/lib/dkms/`, `/var/lib/shim-signed/mok/`).
  * **Intelligent Signature Caching:** Validated signatures are cached to keep checking instantaneous.

* **🌐 20 Languages Supported (i18n):**
  * English, Norwegian Bokmål, Norwegian Nynorsk, Northern Sami, Danish, Swedish, Finnish, Icelandic, German, French, Spanish, Portuguese, Italian, Dutch, Polish, Russian, Chinese, Japanese, Korean, and Hindi.

---

## 🚀 Installation

### Option 1: Install Pre-built `.deb` Package (Recommended)

Download `debian-update.deb` from the [Releases](https://github.com/TuxOfValhalla/debian-update/releases) page:

```bash
sudo apt install ./debian-update.deb
```

All background timers and autostart services will activate automatically.

### Option 2: Build and Install from Source

```bash
# Clone the repository
git clone https://github.com/TuxOfValhalla/debian-update.git
cd debian-update

# Build the Debian package
./build_deb.sh

# Install the built package
sudo apt install ./debian-update.deb
```

---

## 📋 System Requirements & Dependencies

* **Supported OS:** Debian GNU/Linux 13 (Trixie / Testing / Sid)
* **Required (`Depends`):** `python3:any`, `python3-pyqt5`, `python3-pyqt5.qtsvg`
* **Recommended (`Recommends`):** `needrestart`, `flatpak`, `apt-listbugs`, `sbsigntool`
* **Optional (`Suggests`):** `snapd`

---

## 🤖 AI Tooling & Engineering Transparency

`debian-update` was created with the assistance of advanced agentic AI coding tooling. However, every single line of code, bash script, systemd unit, and Qt component has been **meticulously engineered, architected, debugged, rigorously tested on real hardware, and verified by a human developer ([TuxOfValhalla](https://github.com/TuxOfValhalla))**. It is designed with uncompromising focus on stability, strict Debian policy compliance, and user safety.

---

## 📜 License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See the [LICENSE](LICENSE) file for full details.

---

## ⚖️ Disclaimer & Trademark Notice

`debian-update` is an independent open-source project and is **not** an official part of, endorsed by, or affiliated with the **Debian Project** or **Software in the Public Interest, Inc. (SPI)**. 

The use of the Debian name and the Debian Open Use swirl logo is solely for nominative fair use to identify software platform compatibility with Debian GNU/Linux systems.

---

## ☕ Support This Project

If `debian-update` makes maintaining your Debian system smoother and more enjoyable, consider supporting future development:

<p align="center">
  <a href="https://ko-fi.com/tuxofvalhalla" target="_blank">
    <img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Buy Me a Coffee at ko-fi.com" height="38" />
  </a>
</p>
