# debian-update

A lightweight system tray indicator and terminal upgrade suite designed for Debian GNU/Linux systems (Stable, Testing, and Sid).

`debian-update` provides passive background update monitoring and an interactive, structured upgrade workflow for APT, Flatpak, and Snap packages, with built-in Secure Boot module and kernel verification.

---

## Previews

### System Tray Interface
<p float="left">
  <img src="assets/systray_preview01.png" width="230" alt="System Tray Preview" />
  <img src="assets/systray_dropdown_menu.png" width="230" alt="System Tray Menu" />
  <img src="assets/systray_updates_submenu.png" width="230" alt="Updates Submenu" />
</p>

### Command Line Interface
<p float="left">
  <img src="assets/CLI_tool.png" width="680" alt="CLI Tool Overview" />
</p>

---

## Features

* **Update Monitoring & Desktop Integration:**
  * **Non-intrusive Background Checker:** Evaluates pending upgrades on an hourly schedule via a systemd timer without locking the APT database.
  * **System Tray Indicator:** Qt-based status applet displaying real-time counts and categorized lists of pending packages.
  * **Desktop Notifications:** Standards-compliant notifications on Freedesktop-compatible desktop environments (KDE Plasma, GNOME, XFCE, etc.).

* **Package Management:**
  * **APT Packages:** Safe upgrade simulation and interactive execution. Respects Debian's package manager policies and prompts before modifying packages.
  * **Flatpak Applications:** Detects and updates system-wide and user-installed Flatpak applications and runtimes.
  * **Snap Packages (Optional):** Detects and refreshes Snap packages if snapd is installed.
  * **Service Inspection:** Integrated `needrestart` checks to identify and restart daemons using outdated in-memory libraries.

* **Secure Boot Support:**
  * **Passive Verification:** Detects UEFI Secure Boot status directly from Linux sysfs (`/sys/firmware/efi/efivars/`).
  * **Automated Signing:** Automatically signs newly installed kernels (`sbsign`) and DKMS/NVIDIA modules (`sign-file`/`kmodsign`) using authorized system MOK keys (`/var/lib/dkms/`, `/var/lib/shim-signed/mok/`).
  * **Zero Interference:** On systems where Secure Boot is disabled or unsupported, the signing subsystem remains completely silent and inactive.

* **Internationalization (i18n):**
  * Full native interface support for 20 languages: English, Norwegian (Bokmål & Nynorsk), Northern Sami, Danish, Swedish, Icelandic, Finnish, German, French, Spanish, Portuguese, Italian, Dutch, Polish, Russian, Chinese, Japanese, Korean, and Hindi.

---

## Installation

### Method 1: Pre-built Debian Package
Download the latest `debian-update.deb` from the [Releases](https://github.com/TuxOfValhalla/debian-update/releases) page and install:

```bash
sudo apt install ./debian-update.deb
```

### Method 2: Build from Source
Building the package requires standard Debian packaging utilities:

```bash
# Clone the repository
git clone https://github.com/TuxOfValhalla/debian-update.git
cd debian-update

# Build the .deb package
./build_deb.sh

# Install the built package
sudo apt install ./debian-update.deb
```

---

## Dependencies

* **Required (`Depends`):** `python3:any`, `python3-pyqt5`, `python3-pyqt5.qtsvg`
* **Recommended (`Recommends`):** `needrestart`, `flatpak`, `apt-listbugs`, `sbsigntool`
* **Optional (`Suggests`):** `snapd`

---

## License & Disclaimer

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) for details.

### Notice
`debian-update` is an independent open-source project and is not affiliated with, maintained by, or endorsed by the Debian Project. The Debian name and logo are trademarks of Software in the Public Interest, Inc.
