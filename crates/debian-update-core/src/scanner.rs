//! Driverless & SANE document scanning, lossless pixel rotation, and PNG / JPEG / multi-page PDF
//! export for Debian 13/Sid (`sane-utils` + `sane-airscan` + SANE vendor plugins).
//!
//! Safety & architecture invariants:
//! - Zero `unsafe` code (`unsafe_code = "forbid"`).
//! - Unprivileged scanning: `scanimage` runs as the normal user; only installing missing Debian
//!   packages (`sane-utils`, `sane-airscan`) goes through the Polkit helper (`scanner-setup`).
//! - Strict device ID validation against flag smuggling and shell metacharacters.
//! - PNG/JPEG/PDF codecs are gated behind the optional `scanner-export` feature so hardened root
//!   binaries (`debian-update-check`, `debian-update-helper`) never link image crates.

use crate::apt;
use crate::printers::parse_dpkg_status_installed;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Official Debian 13/Sid packages required for driverless eSCL/WSD + SANE document scanning.
pub const SCANNER_STACK_PACKAGES: [&str; 2] = ["sane-utils", "sane-airscan"];

/// Absolute path to SANE's `scanimage` CLI binary on Debian 13/Sid.
pub const SCANIMAGE_BIN: &str = "/usr/bin/scanimage";

/// Maximum length of a validated SANE device identifier.
pub const MAX_SCANNER_DEVICE_LEN: usize = 256;

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "scanner-export")]
const SCAN_TIMEOUT: Duration = Duration::from_secs(90);

// ------------------------------------------------------------------ stack status & setup planner

/// Installation readiness of Debian's SANE + driverless AirScan (`sane-airscan`) stack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScannerStackStatus {
    pub sane_utils_installed: bool,
    pub sane_airscan_installed: bool,
    pub epsonscan2_installed: bool,
    pub scanimage_available: bool,
}

impl ScannerStackStatus {
    /// Returns official Debian packages from [`SCANNER_STACK_PACKAGES`] not yet installed.
    #[must_use]
    pub fn missing_packages(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.sane_utils_installed {
            out.push("sane-utils");
        }
        if !self.sane_airscan_installed {
            out.push("sane-airscan");
        }
        out
    }

    /// True when `scanimage` is usable (either Debian packages installed or binary present).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        (self.sane_utils_installed && self.sane_airscan_installed) || self.scanimage_available
    }

    #[must_use]
    pub fn needs_setup(&self) -> bool {
        !(self.sane_utils_installed && self.sane_airscan_installed)
    }
}

/// Inspects SANE / `sane-airscan` / `epsonscan2` installation from `/var/lib/dpkg/status`.
#[must_use]
pub fn inspect_scanner_stack(root: &SysRoot) -> ScannerStackStatus {
    let status_path = root.path("/var/lib/dpkg/status");
    let installed = fs::read_to_string(&status_path)
        .map(|s| parse_dpkg_status_installed(&s))
        .unwrap_or_default();

    let scanimage_available = root.path(SCANIMAGE_BIN).exists();
    ScannerStackStatus {
        sane_utils_installed: installed.contains("sane-utils"),
        sane_airscan_installed: installed.contains("sane-airscan"),
        epsonscan2_installed: installed.contains("epsonscan2")
            || installed.contains("epsonscan2-non-free-plugin"),
        scanimage_available,
    }
}

/// Plans the privileged `apt-get install` command to install missing SANE + AirScan packages.
#[must_use]
pub fn plan_setup_scanner(stack: &ScannerStackStatus) -> Vec<Cmd> {
    let missing = stack.missing_packages();
    if missing.is_empty() {
        return Vec::new();
    }
    vec![
        Cmd::new(apt::APT_GET)
            .args([
                "install",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "--",
            ])
            .args(missing)
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("NEEDRESTART_SUSPEND", "1"),
    ]
}

// ------------------------------------------------------------------ scanner discovery & options

/// One SANE scanner discovered via `scanimage -L`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredScanner {
    pub device_id: String,
    pub label: String,
    pub backend: String,
}

/// Capabilities parsed from `scanimage -d <dev> -A`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannerCapabilities {
    pub modes: Vec<String>,
    pub resolutions: Vec<u32>,
    pub sources: Vec<String>,
}

impl Default for ScannerCapabilities {
    fn default() -> Self {
        Self {
            modes: vec!["Color".to_owned(), "Gray".to_owned(), "Lineart".to_owned()],
            resolutions: vec![150, 300, 600],
            sources: vec!["Flatbed".to_owned()],
        }
    }
}

/// User-facing color mode selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanColorMode {
    #[default]
    Color,
    Gray,
    Lineart,
}

impl ScanColorMode {
    pub const ALL: [Self; 3] = [Self::Color, Self::Gray, Self::Lineart];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Color => "Color",
            Self::Gray => "Grayscale",
            Self::Lineart => "Black & White",
        }
    }

    /// Resolves the best matching SANE `--mode` value advertised by a scanner's options.
    #[must_use]
    pub fn resolve_sane_mode(self, advertised: &[String]) -> String {
        let wanted: &[&str] = match self {
            Self::Color => &["color", "24bit color", "truecolor"],
            Self::Gray => &["gray", "grayscale", "grey", "8bit gray"],
            Self::Lineart => &["lineart", "monochrome", "binary", "black & white", "b&w"],
        };
        for cand in wanted {
            if let Some(found) = advertised.iter().find(|m| m.eq_ignore_ascii_case(cand)) {
                return found.clone();
            }
        }
        match self {
            Self::Color => "Color".to_owned(),
            Self::Gray => "Gray".to_owned(),
            Self::Lineart => "Lineart".to_owned(),
        }
    }
}

/// User-facing scan source selector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanSource {
    #[default]
    Flatbed,
    Adf,
    AdfDuplex,
}

impl ScanSource {
    pub const ALL: [Self; 3] = [Self::Flatbed, Self::Adf, Self::AdfDuplex];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Flatbed => "Flatbed",
            Self::Adf => "ADF",
            Self::AdfDuplex => "ADF Duplex",
        }
    }

    #[must_use]
    pub fn resolve_sane_source(self, advertised: &[String]) -> Option<String> {
        let wanted: &[&str] = match self {
            Self::Flatbed => &["flatbed", "platen", "normal"],
            Self::Adf => &["adf", "adf front", "automatic document feeder", "feeder"],
            Self::AdfDuplex => &["adf duplex", "duplex"],
        };
        for cand in wanted {
            if let Some(found) = advertised.iter().find(|s| s.eq_ignore_ascii_case(cand)) {
                return Some(found.clone());
            }
        }
        None
    }
}

/// Export file format for scanned documents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanFormat {
    #[default]
    Pdf,
    Jpeg,
    Png,
}

impl ScanFormat {
    pub const ALL: [Self; 3] = [Self::Pdf, Self::Jpeg, Self::Png];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pdf => "PDF",
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Jpeg => "jpg",
            Self::Png => "png",
        }
    }
}

/// Strictly validates a SANE device identifier against flag smuggling and shell metacharacters.
pub fn validate_scanner_device_id(device_id: &str) -> Result<(), String> {
    if device_id.is_empty() || device_id.len() > MAX_SCANNER_DEVICE_LEN {
        return Err(format!(
            "scanner device ID must be 1..={MAX_SCANNER_DEVICE_LEN} characters"
        ));
    }
    if device_id.starts_with('-') {
        return Err("scanner device ID must not start with '-'".to_owned());
    }
    for b in device_id.bytes() {
        if !(0x20..=0x7e).contains(&b) {
            return Err("scanner device ID must contain printable ASCII only".to_owned());
        }
        if matches!(
            b,
            b';' | b'|' | b'&' | b'$' | b'`' | b'\\' | b'"' | b'\'' | b'<' | b'>'
        ) {
            return Err(format!(
                "scanner device ID contains forbidden character '{}'",
                b as char
            ));
        }
    }
    Ok(())
}

/// Parses `scanimage -L` output into [`DiscoveredScanner`] records.
///
/// Example line:
/// ``device `airscan:e0:EPSON ET-2810 Series' is a eSCL EPSON ET-2810 Series ip=192.168.50.222``
#[must_use]
pub fn parse_scanimage_list(text: &str) -> Vec<DiscoveredScanner> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("device `") else {
            continue;
        };
        let Some((dev_id, after)) = rest.split_once('\'') else {
            continue;
        };
        let dev_id = dev_id.trim();
        if validate_scanner_device_id(dev_id).is_err() {
            continue;
        }
        let desc = after
            .trim()
            .strip_prefix("is a ")
            .unwrap_or(after.trim())
            .trim();
        let backend = dev_id.split(':').next().unwrap_or("sane").to_owned();
        let label = if desc.is_empty() {
            dev_id.to_owned()
        } else {
            desc.to_owned()
        };
        out.push(DiscoveredScanner {
            device_id: dev_id.to_owned(),
            label,
            backend,
        });
    }
    out
}

/// Parses `scanimage -d <dev> -A` option listing for supported modes, DPIs, and sources.
#[must_use]
pub fn parse_scanimage_options(text: &str) -> ScannerCapabilities {
    let mut modes = Vec::new();
    let mut resolutions = Vec::new();
    let mut sources = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("--mode ") {
            let spec = rest.split('[').next().unwrap_or(rest).trim();
            for item in spec.split('|') {
                let s = item.trim();
                if !s.is_empty() && !modes.iter().any(|m: &String| m.eq_ignore_ascii_case(s)) {
                    modes.push(s.to_owned());
                }
            }
        } else if let Some(rest) = line.strip_prefix("--source ") {
            let spec = rest.split('[').next().unwrap_or(rest).trim();
            for item in spec.split('|') {
                let s = item.trim();
                if !s.is_empty() && !sources.iter().any(|x: &String| x.eq_ignore_ascii_case(s)) {
                    sources.push(s.to_owned());
                }
            }
        } else if let Some(rest) = line.strip_prefix("--resolution ") {
            let spec = rest
                .split('[')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_end_matches("dpi")
                .trim();
            if let Some((lo_s, hi_s)) = spec.split_once("..") {
                let lo = lo_s.trim().parse::<u32>().unwrap_or(75);
                let hi = hi_s
                    .split_whitespace()
                    .next()
                    .unwrap_or("600")
                    .trim_end_matches("dpi")
                    .parse::<u32>()
                    .unwrap_or(600);
                for std_dpi in [75u32, 150, 300, 600, 1200] {
                    if std_dpi >= lo && std_dpi <= hi {
                        resolutions.push(std_dpi);
                    }
                }
            } else {
                for tok in spec.split('|') {
                    if let Ok(v) = tok.trim().trim_end_matches("dpi").trim().parse::<u32>()
                        && (50..=2400).contains(&v)
                        && !resolutions.contains(&v)
                    {
                        resolutions.push(v);
                    }
                }
            }
        }
    }

    let defaults = ScannerCapabilities::default();
    if modes.is_empty() {
        modes = defaults.modes;
    }
    if resolutions.is_empty() {
        resolutions = defaults.resolutions;
    } else {
        resolutions.sort_unstable();
    }
    if sources.is_empty() {
        sources = defaults.sources;
    }
    ScannerCapabilities {
        modes,
        resolutions,
        sources,
    }
}

/// Discovers available SANE scanners by running `scanimage -L` as the normal user.
pub fn discover_scanners(runner: &dyn CommandRunner) -> Result<Vec<DiscoveredScanner>, String> {
    if !Path::new(SCANIMAGE_BIN).exists() {
        return Err("scanimage is not installed (install sane-utils + sane-airscan)".to_owned());
    }
    let cmd = Cmd::new(SCANIMAGE_BIN)
        .arg("-L")
        .env("LC_ALL", "C")
        .timeout(DISCOVERY_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) if !out.timed_out && out.success() => Ok(parse_scanimage_list(&out.stdout_text())),
        Ok(out) if out.timed_out => Err("scanner discovery timed out".to_owned()),
        Ok(out) => Err(format!("scanimage -L failed: {}", out.stderr_text().trim())),
        Err(e) => Err(format!("failed to run scanimage: {e}")),
    }
}

/// Queries a specific scanner's supported modes, DPIs, and sources via `scanimage -d <dev> -A`.
#[must_use]
pub fn query_scanner_capabilities(
    runner: &dyn CommandRunner,
    device_id: &str,
) -> ScannerCapabilities {
    if validate_scanner_device_id(device_id).is_err() || !Path::new(SCANIMAGE_BIN).exists() {
        return ScannerCapabilities::default();
    }
    let cmd = Cmd::new(SCANIMAGE_BIN)
        .args(["-d", device_id, "-A"])
        .env("LC_ALL", "C")
        .timeout(DISCOVERY_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) if !out.timed_out && out.success() => parse_scanimage_options(&out.stdout_text()),
        _ => ScannerCapabilities::default(),
    }
}

// ------------------------------------------------------------------ lossless in-memory image & rotation

/// Uncompressed lossless RGBA8 scanned page in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanImage {
    pub width: u32,
    pub height: u32,
    /// `width * height * 4` RGBA8 bytes.
    pub rgba: Vec<u8>,
    pub dpi: u32,
}

impl ScanImage {
    /// Lossless 90-degree clockwise rotation (pure safe Rust).
    #[must_use]
    pub fn rotate_90_cw(&self) -> Self {
        let w = self.width as usize;
        let h = self.height as usize;
        let mut out = vec![0u8; w.saturating_mul(h).saturating_mul(4)];
        for y in 0..h {
            for x in 0..w {
                let src = (y * w + x) * 4;
                let nx = h - 1 - y;
                let ny = x;
                let dst = (ny * h + nx) * 4;
                if src + 4 <= self.rgba.len() && dst + 4 <= out.len() {
                    out[dst..dst + 4].copy_from_slice(&self.rgba[src..src + 4]);
                }
            }
        }
        Self {
            width: self.height,
            height: self.width,
            rgba: out,
            dpi: self.dpi,
        }
    }

    /// Lossless 90-degree counter-clockwise rotation (pure safe Rust).
    #[must_use]
    pub fn rotate_90_ccw(&self) -> Self {
        let w = self.width as usize;
        let h = self.height as usize;
        let mut out = vec![0u8; w.saturating_mul(h).saturating_mul(4)];
        for y in 0..h {
            for x in 0..w {
                let src = (y * w + x) * 4;
                let nx = y;
                let ny = w - 1 - x;
                let dst = (ny * h + nx) * 4;
                if src + 4 <= self.rgba.len() && dst + 4 <= out.len() {
                    out[dst..dst + 4].copy_from_slice(&self.rgba[src..src + 4]);
                }
            }
        }
        Self {
            width: self.height,
            height: self.width,
            rgba: out,
            dpi: self.dpi,
        }
    }

    /// Lossless 180-degree rotation (pure safe Rust).
    #[must_use]
    pub fn rotate_180(&self) -> Self {
        let total = (self.width as usize).saturating_mul(self.height as usize);
        let mut out = vec![0u8; total.saturating_mul(4)];
        for i in 0..total {
            let src = i * 4;
            let dst = (total - 1 - i) * 4;
            if src + 4 <= self.rgba.len() && dst + 4 <= out.len() {
                out[dst..dst + 4].copy_from_slice(&self.rgba[src..src + 4]);
            }
        }
        Self {
            width: self.width,
            height: self.height,
            rgba: out,
            dpi: self.dpi,
        }
    }
}

/// Default output file path in `~/Documents/Scan-<epoch>.<ext>` (falling back to `~/`).
#[must_use]
pub fn default_scan_output_path(format: ScanFormat, epoch: u64) -> PathBuf {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let docs = home.join("Documents");
    let dir = if docs.is_dir() { docs } else { home };
    let stamp = crate::printer_maint::format_epoch_utc(epoch)
        .replace(' ', "_")
        .replace(':', "")
        .replace("_UTC", "");
    dir.join(format!("Scan-{stamp}.{}", format.extension()))
}

// ------------------------------------------------------------------ PNG / JPEG / multi-page PDF codecs

#[cfg(feature = "scanner-export")]
pub mod export {
    use super::*;
    use std::io::Cursor;

    /// Decodes a PNG image (RGB, RGBA, Grayscale, Indexed, or 1-bit) into a lossless [`ScanImage`].
    pub fn decode_png_bytes(bytes: &[u8], dpi: u32) -> Result<ScanImage, String> {
        let mut decoder = png::Decoder::new(Cursor::new(bytes));
        decoder.set_transformations(
            png::Transformations::EXPAND
                | png::Transformations::STRIP_16
                | png::Transformations::ALPHA,
        );
        let mut reader = decoder
            .read_info()
            .map_err(|e| format!("PNG decode header: {e}"))?;
        let buf_len = reader
            .output_buffer_size()
            .ok_or_else(|| "PNG output size overflow".to_owned())?;
        let mut buf = vec![0u8; buf_len];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|e| format!("PNG decode frame: {e}"))?;
        let raw = &buf[..info.buffer_size()];
        let pixels = (info.width as usize).saturating_mul(info.height as usize);
        let mut rgba = Vec::with_capacity(pixels.saturating_mul(4));

        match info.color_type {
            png::ColorType::Rgba => rgba.extend_from_slice(raw),
            png::ColorType::Rgb => {
                for px in raw.as_chunks::<3>().0 {
                    rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
            }
            png::ColorType::GrayscaleAlpha => {
                for px in raw.as_chunks::<2>().0 {
                    rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
                }
            }
            png::ColorType::Grayscale => {
                for &g in raw {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            other => {
                return Err(format!("unsupported decoded PNG color type: {other:?}"));
            }
        }

        Ok(ScanImage {
            width: info.width,
            height: info.height,
            rgba,
            dpi: dpi.max(72),
        })
    }

    /// Encodes a [`ScanImage`] as a lossless RGB PNG.
    pub fn encode_png_bytes(img: &ScanImage) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, img.width, img.height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder
                .write_header()
                .map_err(|e| format!("PNG write header: {e}"))?;
            let rgb = rgba_to_rgb(&img.rgba);
            writer
                .write_image_data(&rgb)
                .map_err(|e| format!("PNG write data: {e}"))?;
        }
        Ok(out)
    }

    /// Encodes a [`ScanImage`] as JPEG using pure safe Rust (`jpeg-encoder`, zero `unsafe`).
    pub fn encode_jpeg_bytes(img: &ScanImage, quality: u8) -> Result<Vec<u8>, String> {
        let w = u16::try_from(img.width)
            .map_err(|_| "image width exceeds JPEG u16 maximum (65535)".to_owned())?;
        let h = u16::try_from(img.height)
            .map_err(|_| "image height exceeds JPEG u16 maximum (65535)".to_owned())?;
        let rgb = rgba_to_rgb(&img.rgba);
        let mut out = Vec::new();
        let mut encoder = jpeg_encoder::Encoder::new(&mut out, quality.clamp(50, 98));
        encoder.set_density(jpeg_encoder::Density::Inch {
            x: u16::try_from(img.dpi.clamp(72, 2400)).unwrap_or(300),
            y: u16::try_from(img.dpi.clamp(72, 2400)).unwrap_or(300),
        });
        encoder
            .encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb)
            .map_err(|e| format!("JPEG encode failed: {e}"))?;
        Ok(out)
    }

    /// Encodes one or more [`ScanImage`] pages into a valid multi-page PDF 1.4 document with
    /// embedded `/Filter /DCTDecode` JPEG image XObjects and accurate physical page dimensions
    /// calculated from each page's DPI (`width_pt = px * 72.0 / dpi`).
    pub fn encode_multipage_pdf(pages: &[ScanImage], jpeg_quality: u8) -> Result<Vec<u8>, String> {
        if pages.is_empty() {
            return Err("cannot export PDF with zero scanned pages".to_owned());
        }

        // Object layout:
        //   1: Catalog
        //   2: Pages
        //   For each page i (0..N):
        //     page_obj = 3 + i*3
        //     img_obj  = 4 + i*3
        //     cnt_obj  = 5 + i*3
        let mut page_refs = Vec::with_capacity(pages.len());
        let mut page_objs: Vec<Vec<u8>> = Vec::with_capacity(pages.len() * 3);

        for (idx, page) in pages.iter().enumerate() {
            let page_id = 3 + idx * 3;
            let img_id = 4 + idx * 3;
            let cnt_id = 5 + idx * 3;
            page_refs.push(format!("{page_id} 0 R"));

            let jpeg = encode_jpeg_bytes(page, jpeg_quality)?;
            let dpi = f64::from(page.dpi.max(72));
            let w_pt = f64::from(page.width) * 72.0 / dpi;
            let h_pt = f64::from(page.height) * 72.0 / dpi;

            let page_obj = format!(
                "{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w_pt:.2} {h_pt:.2}] \
                 /Resources << /XObject << /Im0 {img_id} 0 R >> >> /Contents {cnt_id} 0 R >>\nendobj\n"
            )
            .into_bytes();

            let mut img_obj = format!(
                "{img_id} 0 obj\n<< /Type /XObject /Subtype /Image /Width {} /Height {} \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                page.width,
                page.height,
                jpeg.len()
            )
            .into_bytes();
            img_obj.extend_from_slice(&jpeg);
            img_obj.extend_from_slice(b"\nendstream\nendobj\n");

            let content_stream = format!("q\n{w_pt:.2} 0 0 {h_pt:.2} 0 0 cm\n/Im0 Do\nQ\n");
            let cnt_obj = format!(
                "{cnt_id} 0 obj\n<< /Length {} >>\nstream\n{content_stream}endstream\nendobj\n",
                content_stream.len()
            )
            .into_bytes();

            page_objs.push(page_obj);
            page_objs.push(img_obj);
            page_objs.push(cnt_obj);
        }

        let catalog_obj = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec();
        let pages_obj = format!(
            "2 0 obj\n<< /Type /Pages /Kids [{}] /Count {} >>\nendobj\n",
            page_refs.join(" "),
            pages.len()
        )
        .into_bytes();

        let mut all_objs = Vec::with_capacity(2 + page_objs.len());
        all_objs.push(catalog_obj);
        all_objs.push(pages_obj);
        all_objs.extend(page_objs);

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets = vec![0usize];
        for obj in &all_objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj);
        }
        let xref_pos = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", all_objs.len() + 1).as_bytes(),
        );
        for &off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                all_objs.len() + 1
            )
            .as_bytes(),
        );
        Ok(pdf)
    }

    /// Saves one or more scanned pages in the requested format (`PDF`, `JPEG`, or `PNG`).
    /// For `PDF`, all pages are written into one multi-page PDF at `dest_path`.
    /// For `JPEG`/`PNG` with multiple pages, each page is written with a `-p<N>` suffix.
    pub fn save_scanned_document(
        pages: &[ScanImage],
        format: ScanFormat,
        dest_path: &Path,
        jpeg_quality: u8,
    ) -> Result<Vec<PathBuf>, String> {
        if pages.is_empty() {
            return Err("no scanned pages to save".to_owned());
        }
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create output directory: {e}"))?;
        }

        match format {
            ScanFormat::Pdf => {
                let bytes = encode_multipage_pdf(pages, jpeg_quality)?;
                fs::write(dest_path, bytes).map_err(|e| format!("write PDF: {e}"))?;
                Ok(vec![dest_path.to_owned()])
            }
            ScanFormat::Jpeg | ScanFormat::Png => {
                let mut written = Vec::with_capacity(pages.len());
                for (i, page) in pages.iter().enumerate() {
                    let target = if pages.len() == 1 {
                        dest_path.to_owned()
                    } else {
                        let stem = dest_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Scan");
                        let ext = format.extension();
                        dest_path.with_file_name(format!("{stem}-p{}.{ext}", i + 1))
                    };
                    let bytes = match format {
                        ScanFormat::Jpeg => encode_jpeg_bytes(page, jpeg_quality)?,
                        ScanFormat::Png => encode_png_bytes(page)?,
                        ScanFormat::Pdf => unreachable!(),
                    };
                    fs::write(&target, bytes).map_err(|e| format!("write image: {e}"))?;
                    written.push(target);
                }
                Ok(written)
            }
        }
    }

    /// Executes an unprivileged `scanimage` single-page capture into a private temp PNG and
    /// decodes it into a lossless [`ScanImage`].
    pub fn scan_single_page(
        runner: &dyn CommandRunner,
        device_id: &str,
        caps: &ScannerCapabilities,
        mode: ScanColorMode,
        dpi: u32,
        source: ScanSource,
    ) -> Result<ScanImage, String> {
        validate_scanner_device_id(device_id)?;
        if !Path::new(SCANIMAGE_BIN).exists() {
            return Err("scanimage is not installed".to_owned());
        }
        let mode_arg = mode.resolve_sane_mode(&caps.modes);
        let dpi_clamped = dpi.clamp(75, 1200);
        let dpi_str = dpi_clamped.to_string();

        let tmp_path = std::env::temp_dir().join(format!(
            "debian-update-scan-{}-{}.png",
            std::process::id(),
            crate::printer_maint::now_epoch_secs()
        ));
        let tmp_str = tmp_path.to_string_lossy().into_owned();

        let mut args = vec![
            "-d".to_owned(),
            device_id.to_owned(),
            "--format=png".to_owned(),
            format!("--mode={mode_arg}"),
            "--resolution".to_owned(),
            dpi_str,
        ];
        if let Some(src_arg) = source.resolve_sane_source(&caps.sources) {
            args.push(format!("--source={src_arg}"));
        }
        args.push("-o".to_owned());
        args.push(tmp_str);

        let cmd = Cmd::new(SCANIMAGE_BIN)
            .args(args)
            .env("LC_ALL", "C")
            .timeout(SCAN_TIMEOUT);

        let res = runner.run(&cmd);
        let bytes_res = match res {
            Ok(out) if !out.timed_out && out.success() => {
                fs::read(&tmp_path).map_err(|e| format!("read scanned PNG: {e}"))
            }
            Ok(out) if out.timed_out => Err("scanner operation timed out".to_owned()),
            Ok(out) => Err(format!("scanimage failed: {}", out.stderr_text().trim())),
            Err(e) => Err(format!("failed to run scanimage: {e}")),
        };
        let _ = fs::remove_file(&tmp_path);

        let png_bytes = bytes_res?;
        decode_png_bytes(&png_bytes, dpi_clamped)
    }

    fn rgba_to_rgb(rgba: &[u8]) -> Vec<u8> {
        let mut rgb = Vec::with_capacity((rgba.len() / 4) * 3);
        for px in rgba.as_chunks::<4>().0 {
            rgb.extend_from_slice(&[px[0], px[1], px[2]]);
        }
        rgb
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scanimage_list_and_rejects_malicious_ids() {
        let sample = "\
            device `airscan:e0:EPSON ET-2810 Series' is a eSCL EPSON ET-2810 Series ip=192.168.50.222\n\
            device `epsonscan2:network:192.168.50.222' is a Epson ET-2810 Series flatbed scanner\n\
            device `-evil;rm' is a Bad Device\n";
        let list = parse_scanimage_list(sample);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].backend, "airscan");
        assert_eq!(list[1].backend, "epsonscan2");
    }

    #[test]
    fn parses_scanimage_options_for_modes_resolutions_and_sources() {
        let sample = "\
            All options specific to device `airscan:e0:Test':\n\
              Standard:\n\
                --resolution 75|150|300|600dpi [300]\n\
                --mode Color|Gray|Lineart [Color]\n\
                --source Flatbed|ADF|ADF Duplex [Flatbed]\n";
        let caps = parse_scanimage_options(sample);
        assert_eq!(caps.resolutions, vec![75, 150, 300, 600]);
        assert_eq!(caps.modes, vec!["Color", "Gray", "Lineart"]);
        assert_eq!(caps.sources, vec!["Flatbed", "ADF", "ADF Duplex"]);
        assert_eq!(
            ScanColorMode::Lineart.resolve_sane_mode(&caps.modes),
            "Lineart"
        );
    }

    #[test]
    fn lossless_rotation_roundtrips_back_to_original() {
        // 2x3 image with unique pixels
        let mut rgba = Vec::new();
        for i in 0u8..6 {
            rgba.extend_from_slice(&[i * 40, i * 20, i * 10, 255]);
        }
        let img = ScanImage {
            width: 2,
            height: 3,
            rgba,
            dpi: 300,
        };
        let r1 = img.rotate_90_cw();
        assert_eq!((r1.width, r1.height), (3, 2));
        let back = r1.rotate_90_ccw();
        assert_eq!(back, img);
        assert_eq!(img.rotate_180().rotate_180(), img);
        assert_eq!(img.rotate_90_cw().rotate_90_cw(), img.rotate_180());
    }

    #[cfg(feature = "scanner-export")]
    #[test]
    fn png_jpeg_and_multipage_pdf_export_work_without_unsafe() {
        let page1 = ScanImage {
            width: 16,
            height: 24,
            rgba: [120, 200, 240, 255].repeat(16 * 24),
            dpi: 300,
        };
        let page2 = page1.rotate_90_cw();

        let png_bytes = export::encode_png_bytes(&page1).expect("encode png");
        let decoded = export::decode_png_bytes(&png_bytes, 300).expect("decode png");
        assert_eq!(decoded.width, 16);
        assert_eq!(decoded.height, 24);
        assert_eq!(decoded.rgba[0..3], [120, 200, 240]);

        let jpg_bytes = export::encode_jpeg_bytes(&page1, 85).expect("encode jpeg");
        assert_eq!(&jpg_bytes[0..2], &[0xff, 0xd8]); // JPEG SOI

        let pdf_bytes = export::encode_multipage_pdf(&[page1, page2], 85).expect("encode pdf");
        let pdf_str = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_str.starts_with("%PDF-1.4\n"));
        assert!(pdf_str.contains("/Count 2"));
        assert!(pdf_str.contains("/Filter /DCTDecode"));
        assert!(pdf_str.contains("%%EOF"));
    }
}
