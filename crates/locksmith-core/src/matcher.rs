//! Cross-platform path normalization and case-insensitive NT kernel / DOS path matching.

/// Strips Windows extended-length path prefixes (`\\?\` and `\\?\UNC\`) for readable display.
pub fn strip_extended_prefix(path: &str) -> String {
    if let Some(unc_rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc_rest}");
    }
    if let Some(unc_rest) = path.strip_prefix(r"\\?\unc\") {
        return format!(r"\\{unc_rest}");
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    path.to_string()
}

/// Normalizes path separators to `\` and removes redundant trailing backslashes
/// (while preserving drive roots like `C:\` and device volume roots).
pub fn normalize_windows_path(path: &str) -> String {
    let stripped = strip_extended_prefix(path).replace('/', "\\");
    let trimmed = stripped.trim_end_matches('\\');

    if trimmed.is_empty() {
        return if stripped.starts_with('\\') {
            "\\".to_string()
        } else {
            String::new()
        };
    }

    // Preserve trailing slash for drive roots such as `C:` -> `C:\`.
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return format!("{trimmed}\\");
    }

    trimmed.to_string()
}

/// Normalizes an NT kernel object path (e.g., `\Device\HarddiskVolume3\Foo\Bar\`)
/// by stripping trailing backslashes unless it is just `\`.
pub fn normalize_kernel_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    if trimmed.is_empty() {
        if normalized.starts_with('\\') {
            "\\".to_string()
        } else {
            String::new()
        }
    } else {
        trimmed.to_string()
    }
}

/// Case-insensitive Unicode-safe prefix strip that returns the exact remaining slice
/// from `haystack` without panicking on multi-byte UTF-8 case-folding differences.
pub fn strip_prefix_case_insensitive<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    let mut h_indices = haystack.char_indices();
    let mut p_chars = prefix.chars();

    loop {
        match p_chars.next() {
            None => {
                // Matched the entire prefix; return the remaining slice of haystack.
                return match h_indices.next() {
                    Some((idx, _)) => Some(&haystack[idx..]),
                    None => Some(""),
                };
            }
            Some(pc) => {
                let (_, hc) = h_indices.next()?;
                if !chars_eq_ignore_case(hc, pc) {
                    return None;
                }
            }
        }
    }
}

#[inline]
fn chars_eq_ignore_case(a: char, b: char) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    a.to_lowercase().eq(b.to_lowercase())
}

#[inline]
fn eq_ignore_case(a: &str, b: &str) -> bool {
    matches!(strip_prefix_case_insensitive(a, b), Some(""))
}

#[derive(Debug, Clone)]
pub struct TargetEntry {
    /// Clean DOS/display path (e.g. `C:\Users\Demo\Docs` or `C:\`).
    pub display_path: String,
    /// Canonical NT kernel path if resolved (e.g. `\Device\HarddiskVolume3\Users\Demo\Docs`).
    pub kernel_path: Option<String>,
    /// True if this target is a directory (matches self and all nested descendants).
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
struct CompiledTarget {
    entry: TargetEntry,
    display_dir_prefix: Option<String>,
    kernel_dir_prefix: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct PathMatcher {
    targets: Vec<CompiledTarget>,
}

impl PathMatcher {
    pub fn new(entries: Vec<TargetEntry>) -> Self {
        let targets = entries
            .into_iter()
            .map(|mut e| {
                e.display_path = normalize_windows_path(&e.display_path);
                e.kernel_path = e
                    .kernel_path
                    .map(|k| normalize_kernel_path(&k))
                    .filter(|k| !k.is_empty());

                let display_dir_prefix =
                    e.is_dir.then(|| ensure_trailing_backslash(&e.display_path));
                let kernel_dir_prefix = if e.is_dir {
                    e.kernel_path.as_deref().map(ensure_trailing_backslash)
                } else {
                    None
                };

                CompiledTarget {
                    entry: e,
                    display_dir_prefix,
                    kernel_dir_prefix,
                }
            })
            .collect();
        Self { targets }
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Matches an NT kernel path (e.g. `\Device\HarddiskVolume3\Temp\sub\file.txt`) against targets.
    /// Returns the reconstructed user-friendly display path (e.g. `C:\Temp\sub\file.txt`).
    pub fn match_kernel_path(&self, kernel_path: &str) -> Option<String> {
        let normalized = normalize_kernel_path(kernel_path);
        if normalized.is_empty() {
            return None;
        }

        for compiled in &self.targets {
            let target = &compiled.entry;
            let Some(target_kernel) = target.kernel_path.as_deref() else {
                continue;
            };

            if eq_ignore_case(&normalized, target_kernel) {
                return Some(target.display_path.clone());
            }

            if let Some(prefix_with_sep) = compiled.kernel_dir_prefix.as_deref()
                && let Some(rel) = strip_prefix_case_insensitive(&normalized, prefix_with_sep)
            {
                return Some(join_display_path(&target.display_path, rel));
            }
        }

        None
    }

    /// Matches a DOS / Win32 path (e.g. from loaded modules or Restart Manager) against targets.
    pub fn match_dos_path(&self, dos_path: &str) -> Option<String> {
        let normalized = normalize_windows_path(dos_path);
        if normalized.is_empty() {
            return None;
        }

        for compiled in &self.targets {
            let target = &compiled.entry;
            if eq_ignore_case(&normalized, &target.display_path) {
                return Some(target.display_path.clone());
            }

            if let Some(prefix_with_sep) = compiled.display_dir_prefix.as_deref()
                && let Some(rel) = strip_prefix_case_insensitive(&normalized, prefix_with_sep)
            {
                return Some(join_display_path(&target.display_path, rel));
            }
        }

        None
    }
}

fn ensure_trailing_backslash(path: &str) -> String {
    if path.ends_with('\\') {
        path.to_string()
    } else {
        format!("{path}\\")
    }
}

fn join_display_path(base: &str, relative: &str) -> String {
    let rel = relative.trim_start_matches('\\');
    if rel.is_empty() {
        return base.to_string();
    }
    if base.ends_with('\\') {
        format!("{base}{rel}")
    } else {
        format!("{base}\\{rel}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_extended_and_trailing_slashes() {
        assert_eq!(
            normalize_windows_path(r"\\?\C:\Temp\Demo\"),
            r"C:\Temp\Demo"
        );
        assert_eq!(normalize_windows_path(r"\\?\C:\"), r"C:\");
        assert_eq!(normalize_windows_path(r"C:/Users/Test/"), r"C:\Users\Test");
        assert_eq!(
            normalize_windows_path(r"\\?\UNC\server\share\dir\"),
            r"\\server\share\dir"
        );
    }

    #[test]
    fn matches_exact_file_case_insensitively() {
        let matcher = PathMatcher::new(vec![TargetEntry {
            display_path: r"C:\Projects\App\data.db".into(),
            kernel_path: Some(r"\Device\HarddiskVolume3\Projects\App\data.db".into()),
            is_dir: false,
        }]);

        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume3\projects\app\DATA.DB"),
            Some(r"C:\Projects\App\data.db".to_string())
        );
        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume3\Projects\App\data.db.bak"),
            None
        );
    }

    #[test]
    fn matches_directory_and_nested_children_without_sibling_false_positives() {
        let matcher = PathMatcher::new(vec![TargetEntry {
            display_path: r"D:\Work\LockDir\".into(),
            kernel_path: Some(r"\Device\HarddiskVolume4\Work\LockDir\".into()),
            is_dir: true,
        }]);

        // Exact directory handle (e.g. Explorer view or CWD)
        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume4\work\lockdir"),
            Some(r"D:\Work\LockDir".to_string())
        );

        // Nested file inside directory
        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume4\work\lockdir\Sub\Tài liệu.docx"),
            Some(r"D:\Work\LockDir\Sub\Tài liệu.docx".to_string())
        );

        // Sibling directory with same prefix MUST NOT match
        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume4\Work\LockDir2\file.txt"),
            None
        );
    }

    #[test]
    fn matches_drive_root_directory_cleanly() {
        let matcher = PathMatcher::new(vec![TargetEntry {
            display_path: r"E:\".into(),
            kernel_path: Some(r"\Device\HarddiskVolume5\".into()),
            is_dir: true,
        }]);

        assert_eq!(
            matcher.match_kernel_path(r"\Device\HarddiskVolume5\folder\video.mp4"),
            Some(r"E:\folder\video.mp4".to_string())
        );
    }

    #[test]
    fn matches_dos_paths_with_vietnamese_unicode() {
        let matcher = PathMatcher::new(vec![TargetEntry {
            display_path: r"C:\Tài Liệu\Dự Án".into(),
            kernel_path: None,
            is_dir: true,
        }]);

        assert_eq!(
            matcher.match_dos_path(r"\\?\c:\tài liệu\dự án\BáoCáo.xlsx"),
            Some(r"C:\Tài Liệu\Dự Án\BáoCáo.xlsx".to_string())
        );
    }
}
