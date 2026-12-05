//! Where system files are read from. Production code reads `/proc/stat`, `/sys/module/nvidia/version`,
//! `/lib/modules/*` and the Secure Boot efivar through a [`SysRoot`], never through a bare path, so the
//! tests can point it at a [`FakeRoot`](crate::testkit::FakeRoot) filled from the fixtures.

use std::path::{Path, PathBuf};

/// The Secure Boot efivar. Its fifth byte (index 4, after the 4-byte attribute header) is 1 when
/// Secure Boot is on (fixture `sb_efivar.out`).
pub const SECURE_BOOT_EFIVAR: &str =
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// The root of the file system the probes look at: `/` on a real system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysRoot {
    base: PathBuf,
}

impl SysRoot {
    /// The real system.
    pub fn real() -> Self {
        SysRoot {
            base: PathBuf::from("/"),
        }
    }

    /// A root somewhere else (tests).
    pub fn at(base: impl Into<PathBuf>) -> Self {
        SysRoot { base: base.into() }
    }

    /// The base folder.
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// Maps an absolute system path (`/proc/stat`) into this root. A relative path is taken as
    /// relative to the root as well.
    pub fn path(&self, system_path: impl AsRef<Path>) -> PathBuf {
        let p = system_path.as_ref();
        let rel = p.strip_prefix("/").unwrap_or(p);
        self.base.join(rel)
    }
}

impl Default for SysRoot {
    fn default() -> Self {
        SysRoot::real()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_root_keeps_paths() {
        assert_eq!(
            SysRoot::real().path("/proc/stat"),
            PathBuf::from("/proc/stat")
        );
    }

    #[test]
    fn other_root_prefixes_paths() {
        let r = SysRoot::at("/tmp/x");
        assert_eq!(r.path("/proc/stat"), PathBuf::from("/tmp/x/proc/stat"));
        assert_eq!(
            r.path("etc/os-release"),
            PathBuf::from("/tmp/x/etc/os-release")
        );
    }
}
