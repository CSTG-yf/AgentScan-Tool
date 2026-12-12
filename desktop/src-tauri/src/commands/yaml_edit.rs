//! Minimal line-oriented YAML editing for the desktop-owned config keys.
//!
//! The desktop home's `config.yaml` is shared: the desktop generates it on first
//! launch, but the Gateway and the settings pages keep writing into it afterwards
//! (alert channels, notification rules, privacy switches, scan intervals). A
//! whole-file rewrite on every start would silently delete everything the user
//! saved through the UI, so startup now edits only the keys the desktop owns and
//! leaves every other line untouched.
//!
//! This is deliberately not a YAML parser. It understands exactly the shape the
//! generator emits — block mappings indented by two spaces — which keeps the
//! desktop free of a YAML dependency and makes "unknown key" a preserved line
//! rather than a parse error.

/// Finds the line range of the block mapping at `path`.
///
/// Returns `(start, end)` where `start` is the `key:` line and `end` is one past
/// the last line that belongs to the block. `None` when the key is absent.
fn block_range(lines: &[&str], path: &[&str]) -> Option<(usize, usize)> {
    let mut start = 0usize;
    let mut end = lines.len();
    for (depth, key) in path.iter().enumerate() {
        let indent = depth * 2;
        // The parent's own `key:` line sits one level shallower, so scanning
        // must begin after it — otherwise the depth check stops on the parent.
        let scan_from = if depth == 0 { start } else { start + 1 };
        let mut found = None;
        for (index, line) in lines.iter().enumerate().take(end).skip(scan_from) {
            let trimmed = line.trim_end();
            if trimmed.is_empty() || trimmed.trim_start().starts_with('#') {
                continue;
            }
            let line_indent = trimmed.len() - trimmed.trim_start().len();
            if line_indent < indent {
                break;
            }
            if line_indent != indent {
                continue;
            }
            if let Some((name, _)) = trimmed.trim_start().split_once(':') {
                if name.trim() == *key {
                    found = Some(index);
                    break;
                }
            }
        }
        let key_line = found?;
        start = key_line;
        end = block_end(lines, key_line, indent);
    }
    Some((start, end))
}

/// One past the last line of the block opened at `key_line`.
fn block_end(lines: &[&str], key_line: usize, indent: usize) -> usize {
    for (index, line) in lines.iter().enumerate().skip(key_line + 1) {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        let line_indent = trimmed.len() - trimmed.trim_start().len();
        // A sibling key (or a shallower one) closes the block; comments and
        // deeper lines stay inside it.
        if line_indent <= indent && !trimmed.trim_start().starts_with('#') {
            return index;
        }
    }
    lines.len()
}

/// Replaces (or inserts) the scalar at `path`, keeping the surrounding file
/// byte-identical. Missing parent blocks are created so the result stays valid
/// YAML instead of appending an indented orphan line.
pub(crate) fn set_scalar(text: &str, path: &[&str], value: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    ensure_parent(&mut lines, path);
    let indent = (path.len() - 1) * 2;
    let key = path[path.len() - 1];
    let replacement = format!("{}{}: {}", " ".repeat(indent), key, value);

    let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
    if let Some((start, _)) = block_range(&borrowed, path) {
        lines[start] = replacement;
        return join(&lines);
    }
    let insert_at = match path.len() {
        1 => lines.len(),
        _ => match block_range(&borrowed, &path[..path.len() - 1]) {
            Some((_, end)) => end,
            None => lines.len(),
        },
    };
    lines.insert(insert_at, replacement);
    join(&lines)
}

/// Replaces (or inserts) the block mapping at `path` with `block`.
///
/// `block` is emitted verbatim, so it must already carry the indentation of its
/// position (two spaces per path segment).
pub(crate) fn replace_block(text: &str, path: &[&str], block: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let block_lines: Vec<String> = block.lines().map(str::to_owned).collect();
    ensure_parent(&mut lines, path);

    let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
    let (start, end) = match block_range(&borrowed, path) {
        Some(range) => range,
        None => {
            let insert_at = match path.len() {
                1 => lines.len(),
                _ => match block_range(&borrowed, &path[..path.len() - 1]) {
                    Some((_, end)) => end,
                    None => lines.len(),
                },
            };
            lines.splice(insert_at..insert_at, block_lines);
            return join(&lines);
        }
    };
    lines.splice(start..end, block_lines);
    join(&lines)
}

/// Creates every ancestor block of `path` that is still missing.
fn ensure_parent(lines: &mut Vec<String>, path: &[&str]) {
    for depth in 0..path.len().saturating_sub(1) {
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        if block_range(&borrowed, &path[..=depth]).is_some() {
            continue;
        }
        let insert_at = if depth == 0 {
            lines.len()
        } else {
            match block_range(&borrowed, &path[..depth]) {
                Some((_, end)) => end,
                None => lines.len(),
            }
        };
        lines.insert(
            insert_at,
            format!("{}{}:", " ".repeat(depth * 2), path[depth]),
        );
    }
}

fn join(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// The raw text of the block at `path`, including its own `key:` line.
pub(crate) fn block_text(text: &str, path: &[&str]) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let (start, end) = block_range(&lines, path)?;
    Some(lines[start..end].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
config_version: 7
data_dir: \"C:\\\\home\"
webhooks:
  - name: 飞书 安全群
    type: feishu
    enabled: true
notifications:
  enabled: true
  dedup_window: 30s
guardrail:
  enabled: true
  mode: observe
  retain_judge_bodies: true
gateway:
  api_port: 18970
  watcher:
    enabled: true
    skill:
      enabled: true
";

    #[test]
    fn scalar_edit_keeps_unrelated_blocks() {
        let edited = set_scalar(SAMPLE, &["guardrail", "mode"], "action");
        assert!(edited.contains("  mode: action"));
        assert!(edited.contains("  - name: 飞书 安全群"));
        assert!(edited.contains("  dedup_window: 30s"));
        assert!(edited.contains("  retain_judge_bodies: true"));
    }

    #[test]
    fn nested_scalar_edit_targets_the_right_block() {
        let edited = set_scalar(SAMPLE, &["gateway", "api_port"], "18971");
        assert!(edited.contains("  api_port: 18971"));
        assert!(edited.contains("  watcher:"));
        assert!(edited.contains("    enabled: true"));
    }

    #[test]
    fn missing_scalar_is_inserted_inside_its_parent() {
        let edited = set_scalar(SAMPLE, &["gateway", "fleet_mode"], "disabled");
        let gateway = edited.split("gateway:").nth(1).expect("gateway block");
        assert!(gateway.contains("  fleet_mode: disabled"));
        // `gateway` is the last block, so the new key lands at its end rather
        // than after the file as an orphan.
        assert!(edited.trim_end().ends_with("fleet_mode: disabled"));
    }

    #[test]
    fn block_replace_drops_only_its_own_lines() {
        let block = "watch:\n  realtime_enabled: false\n  rescan_enabled: true";
        let edited = replace_block(SAMPLE, &["watch"], block);
        assert!(edited.contains("watch:\n  realtime_enabled: false"));
        // SAMPLE has no `watch` block, so it is appended and nothing else moves.
        assert!(edited.contains("  - name: 飞书 安全群"));
        assert!(edited.contains("  retain_judge_bodies: true"));
        assert!(edited.contains("  mode: observe"));
    }

    #[test]
    fn block_replace_removes_only_the_old_block() {
        let existing = "\
guardrail:
  mode: observe
  retain_judge_bodies: true
watch:
  realtime_enabled: true
  rescan_enabled: true
gateway:
  api_port: 18970
";
        let block = "watch:\n  realtime_enabled: false";
        let edited = replace_block(existing, &["watch"], block);
        assert!(edited.contains("  mode: observe"));
        assert!(edited.contains("  retain_judge_bodies: true"));
        assert!(edited.contains("watch:\n  realtime_enabled: false"));
        assert!(!edited.contains("rescan_enabled: true"));
        assert!(edited.contains("  api_port: 18970"));
    }

    #[test]
    fn nested_block_replace_keeps_sibling_keys() {
        let block = "  watcher:\n    enabled: false\n    skill:\n      enabled: false";
        let edited = replace_block(SAMPLE, &["gateway", "watcher"], block);
        assert!(edited.contains("    enabled: false"));
        assert!(edited.contains("  api_port: 18970"));
        assert!(edited.contains("  - name: 飞书 安全群"));
        // The old `skill:` subtree is gone; only the replacement remains.
        assert_eq!(edited.matches("skill:").count(), 1);
        assert!(!edited.contains("    skill:\n      enabled: true"));
    }

    #[test]
    fn absent_top_level_block_is_appended() {
        let edited = replace_block(SAMPLE, &["privacy"], "privacy:\n  disable_redaction: false");
        assert!(edited.contains("privacy:\n  disable_redaction: false"));
        assert!(edited.contains("  - name: 飞书 安全群"));
    }

    #[test]
    fn repeated_edits_are_stable() {
        let once = set_scalar(SAMPLE, &["guardrail", "mode"], "action");
        let twice = set_scalar(&once, &["guardrail", "mode"], "action");
        assert_eq!(once, twice);
        assert_eq!(once.matches("  mode: action").count(), 1);
    }
}
