// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The pure part of "open a link": which links the agent accepts, and the command line that
//! opens one. Plain Rust, tested on Linux.

#[cfg(any(windows, test))]
use super::Browser;

/// The longest link accepted (characters).
const MAX_URL_CHARS: usize = 2048;

/// Is `url` a link the agent opens? http(s) only, no quote, backslash, blank or control
/// character (it goes into a command line, never through a shell). The server checks too.
pub fn valid_url(url: &str) -> bool {
    let scheme = |s: &str| url.get(..s.len()).is_some_and(|head| head.eq_ignore_ascii_case(s));
    let rest = if scheme("https://") {
        &url[8..]
    } else if scheme("http://") {
        &url[7..]
    } else {
        return false;
    };
    url.chars().count() <= MAX_URL_CHARS
        && !rest.is_empty()
        && !url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\')
}

/// The program to start and its full command line, for a valid `url`. `installed("chrome.exe")`
/// gives the full path of a browser that is installed (None: it is not); `windows_dir` is
/// e.g. `C:\Windows`. A browser that isn't installed, and "default", open the link through
/// Explorer, which uses the user's default browser.
#[cfg(any(windows, test))] // only Windows opens links
pub fn launch_for(browser: Browser, url: &str, installed: impl Fn(&str) -> Option<String>, windows_dir: &str) -> (String, String) {
    let chosen = match browser {
        Browser::Default => None,
        Browser::Edge => installed("msedge.exe"),
        Browser::Chrome => installed("chrome.exe"),
        Browser::Firefox => installed("firefox.exe"),
    };
    let exe = chosen.unwrap_or_else(|| format!(r"{}\explorer.exe", windows_dir.trim_end_matches('\\')));
    let command_line = format!("\"{exe}\" \"{url}\"");
    (exe, command_line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_http_and_https_links() {
        assert!(valid_url("https://example.com/a?b=c#d"));
        assert!(valid_url("HTTP://example.com"));
        assert!(valid_url("hTtPs://példa.hu/út"));
    }

    #[test]
    fn rejects_other_schemes_and_dangerous_characters() {
        for bad in [
            "",
            "https://",
            "ftp://example.com",
            "file:///c:/windows/system32/calc.exe",
            "javascript:alert(1)",
            "example.com",
            "https://exa mple.com",
            "https://example.com/\"x",
            "https://example.com/\nx",
            "https://example.com/\u{7f}",
            "https://example.com/a\\",
            "https://example.com/\u{a0}x",
            "é",
        ] {
            assert!(!valid_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn rejects_too_long_links() {
        let long = format!("https://a.hu/{}", "x".repeat(2048));
        assert!(!valid_url(&long));
        let max = format!("https://a.hu/{}", "x".repeat(2048 - "https://a.hu/".len()));
        assert!(valid_url(&max));
    }

    fn installed(name: &str) -> Option<String> {
        match name {
            "chrome.exe" => Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
            "msedge.exe" => Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".into()),
            _ => None,
        }
    }

    #[test]
    fn installed_browser_gets_its_own_command_line() {
        let (exe, cmd) = launch_for(Browser::Chrome, "https://a.hu/x", installed, r"C:\Windows");
        assert_eq!(exe, r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        assert_eq!(cmd, r#""C:\Program Files\Google\Chrome\Application\chrome.exe" "https://a.hu/x""#);
        let (exe, _) = launch_for(Browser::Edge, "https://a.hu", installed, r"C:\Windows");
        assert!(exe.ends_with("msedge.exe"));
    }

    #[test]
    fn default_and_missing_browsers_use_explorer() {
        let want = r#""C:\Windows\explorer.exe" "https://a.hu""#;
        assert_eq!(launch_for(Browser::Default, "https://a.hu", installed, r"C:\Windows").1, want);
        // Firefox isn't installed in `installed`; a trailing backslash in the Windows dir is fine
        let (exe, cmd) = launch_for(Browser::Firefox, "https://a.hu", installed, r"C:\Windows\");
        assert_eq!(exe, r"C:\Windows\explorer.exe");
        assert_eq!(cmd, want);
    }
}
