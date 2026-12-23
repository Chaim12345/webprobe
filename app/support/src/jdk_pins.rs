//! The pinned Java builds the jdk module downloads: one Eclipse Temurin
//! JDK 21 per platform, from the Adoptium API on 2026-12-22. A JDK and not a
//! JRE, because Bambdas and script rules need javac. A module of its own so
//! that the lookup in the paths module knows the pinned version without
//! depending on the module that downloads it (which depends on the lookup).

/// One pinned JDK archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    /// linux, mac or windows.
    pub os: &'static str,
    /// x64 or aarch64.
    pub arch: &'static str,
    /// Also the name of the directory the archive is unpacked into.
    pub version: &'static str,
    /// Size of the archive in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 of the archive.
    pub sha256: &'static str,
    pub url: &'static str,
}

/// Every platform WebProbe can download Java for.
pub const PINS: [Pin; 6] = [
    Pin {
        os: "linux",
        arch: "aarch64",
        version: "21.0.13+100000002.0.LTS",
        size: 206_031_041,
        sha256: "8c72816a6b308842d5ed1f13e5826b69c567da4784f7238d7e800efa71fe54b1",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.13.1_2.tar.gz",
    },
    Pin {
        os: "linux",
        arch: "x64",
        version: "21.0.13+100000002.0.LTS",
        size: 207_869_899,
        sha256: "bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz",
    },
    Pin {
        os: "mac",
        arch: "aarch64",
        version: "21.0.13+100000002.0.LTS",
        size: 199_772_678,
        sha256: "48067f2b7c958ed104a9d8a5749be7d25220b0a356b4d2d1bcfaab3e16ad0b14",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_aarch64_mac_hotspot_21.0.13.1_2.tar.gz",
    },
    Pin {
        os: "mac",
        arch: "x64",
        version: "21.0.13+100000002.0.LTS",
        size: 193_986_883,
        sha256: "1b5eff1741bb83d32e2e19aade71452bb42e40f047c01d3e178d438304c9a26d",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_mac_hotspot_21.0.13.1_2.tar.gz",
    },
    Pin {
        os: "windows",
        arch: "aarch64",
        version: "21.0.12+101.0.LTS",
        size: 192_680_862,
        sha256: "ccf2e51f527d542a70ba5794a600d3aac04b4e967950e227834c7566cb1bec7b",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_aarch64_windows_hotspot_21.0.12.1_1.zip",
    },
    Pin {
        os: "windows",
        arch: "x64",
        version: "21.0.13+100000002.0.LTS",
        size: 205_447_663,
        sha256: "bbebea1469996b276683c9299c227b294f85c847039c82633218186a4ad4fbf2",
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_windows_hotspot_21.0.13.1_2.zip",
    },
];

/// The pin for an operating system and architecture, named as
/// `std::env::consts::{OS, ARCH}` name them.
pub fn pin_for(os: &str, arch: &str) -> Option<&'static Pin> {
    let os = if os == "macos" { "mac" } else { os };
    let arch = if arch == "x86_64" { "x64" } else { arch };
    PINS.iter().find(|p| p.os == os && p.arch == arch)
}

/// The pin for this machine, when there is one.
pub fn pin() -> Option<&'static Pin> {
    pin_for(std::env::consts::OS, std::env::consts::ARCH)
}
