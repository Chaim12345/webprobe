//! Help > Check for updates (#1774): asks GitHub for the newest release, only
//! when the user presses it. Nothing is downloaded or installed.

use webprobe_core::curl;
use webprobe_core::notice::{Level, toast};

/// The page with the releases, for the user's browser.
pub const PAGE: &str = "https://github.com/Chaim12345/webprobe/releases";
const LIST: &str = "https://api.github.com/repos/Chaim12345/webprobe/releases?per_page=20";

type Version = (u64, u64, u64);

/// Look for a newer release and say what came of it.
pub fn start() {
    toast(Level::Info, "Looking for a newer WebProbe");
    webprobe_core::util::spawn_contained("update-check", || {
        let limit = curl::Limit {
            bytes: 4 << 20,
            seconds: 30,
        };
        let list = curl::get(LIST, limit).map_err(|e| e.to_string());
        match list.and_then(|list| answer(env!("CARGO_PKG_VERSION"), &list)) {
            Ok(said) => toast(Level::Success, said),
            Err(e) => toast(Level::Warn, format!("Could not check for updates: {e}")),
        }
    });
}

/// `v1.2.3` or `1.2.3`. A pre-release (`1.2.3-rc1`) is no version to offer.
fn version(tag: &str) -> Option<Version> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let mut next = || parts.next()?.parse().ok();
    let version = (next()?, next()?, next()?);
    parts.next().is_none().then_some(version)
}

/// What to tell the user of version `mine`, from GitHub's list of releases.
fn answer(mine: &str, list: &[u8]) -> Result<String, String> {
    let list: Vec<serde_json::Value> =
        serde_json::from_slice(list).map_err(|_| "the answer is not a list of releases")?;
    let newest = list
        .iter()
        .filter(|r| r["draft"] != true && r["prerelease"] != true)
        .filter_map(|r| version(r["tag_name"].as_str()?))
        .max();
    Ok(match newest {
        None => "No release of WebProbe has been published yet".into(),
        Some(newest) if Some(newest) > version(mine) => format!(
            "WebProbe {}.{}.{} is available; this is {mine}. Help > Download other installers opens its page",
            newest.0, newest.1, newest.2
        ),
        Some(_) => format!("WebProbe {mine} is the newest version"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_published_release_is_compared_as_numbers() {
        let list = br#"[
            {"tag_name": "v0.11.0", "draft": true},
            {"tag_name": "v0.10.1-rc1"},
            {"tag_name": "v0.10.2", "prerelease": true},
            {"tag_name": "v0.9.0"},
            {"tag_name": "v0.10.0", "draft": false, "prerelease": false},
            {"tag_name": "nightly"}
        ]"#;
        let said = answer("0.9.0", list).unwrap();
        assert!(said.starts_with("WebProbe 0.10.0 is available; this is 0.9.0"));
        for mine in ["0.10.0", "0.12.0"] {
            assert!(
                answer(mine, list)
                    .unwrap()
                    .ends_with("is the newest version")
            );
        }
        assert!(answer("0.1.0", b"[]").unwrap().contains("No release"));
        assert!(answer("0.1.0", br#"{"message": "rate limit"}"#).is_err());
    }
}
