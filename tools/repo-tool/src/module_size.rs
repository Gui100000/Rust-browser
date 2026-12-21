//! Enforces the `< 1,000` production lines per Rust module invariant across
//! `crates/*/src/` and `tools/*/src/` with a temporary ratchet allowlist for
//! legacy crate modules awaiting modularization.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Strict maximum production lines allowed for any non-allowlisted Rust module.
/// Any file with `>= 1,000` production lines (`> MAX_PROD_LINES`) fails the gate.
pub const MAX_PROD_LINES: usize = 999;

/// Minimum production lines that trigger a non-blocking watchlist warning.
pub const WATCHLIST_MIN_LINES: usize = 950;

/// Temporary legacy ratchet ceilings for currently oversized `crates/*/src/**`
/// production modules (measured live at HEAD).
///
/// Rules:
/// - Never add new files or any `tools/repo-tool/src/**` file here.
/// - If a listed file grows above its recorded ceiling, the gate fails.
/// - If a listed file drops below 1,000 production lines (or is split/deleted),
///   the gate fails until its stale entry is removed from this table.
pub const LEGACY_MODULE_CEILINGS: &[(&str, usize)] = &[
    ("crates/browser-app/src/updater.rs", 1620),
    ("crates/file-normalizer/src/audio.rs", 1021),
    ("crates/web-engine/src/dom/css.rs", 1226),
    ("crates/web-engine/src/net/client.rs", 1382),
    ("crates/web-engine/src/net/codec.rs", 1221),
    ("crates/web-engine/src/net/cookies.rs", 1187),
];

/// Options for running `check-module-size`.
#[derive(Debug, Clone)]
pub struct ModuleSizeOptions {
    pub repo_root: PathBuf,
}

/// Summary report produced by [`check_module_sizes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleSizeReport {
    pub scanned_files: usize,
    pub skipped_test_files: usize,
    pub allowlisted_ok: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Classification of a Rust source file's production line count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileLineAnalysis {
    /// The file is `#[cfg(test)]`-only (via `#![cfg(test)]` or all items gated
    /// by `#[cfg(test)]`) and should be skipped.
    TestOnly,
    /// Production line count before any trailing `#[cfg(test)] mod` block.
    Production(usize),
}

/// CLI entrypoint for `repo-tool check-module-size`.
pub fn run_check_module_size(opts: ModuleSizeOptions) -> i32 {
    let report = check_module_sizes(&opts.repo_root, LEGACY_MODULE_CEILINGS);

    for warning in &report.warnings {
        eprintln!("WARNING: {warning}");
    }

    if !report.errors.is_empty() {
        for err in &report.errors {
            eprintln!("ERROR: {err}");
        }
        eprintln!(
            "check-module-size: FAILED ({} error(s), {} watchlist warning(s), {} production module(s) checked, {} test-only file(s) skipped).",
            report.errors.len(),
            report.warnings.len(),
            report.scanned_files,
            report.skipped_test_files,
        );
        return 1;
    }

    println!(
        "check-module-size: OK ({} production module(s) checked, {} legacy ratchet file(s) within ceiling, {} watchlist warning(s), {} test-only file(s) skipped).",
        report.scanned_files,
        report.allowlisted_ok,
        report.warnings.len(),
        report.skipped_test_files,
    );
    0
}

/// Scans `crates/*/src/` and `tools/*/src/` under `repo_root` and validates
/// every production Rust module against the `< 1,000` line limit and the
/// provided temporary legacy ratchet table.
pub fn check_module_sizes(repo_root: &Path, legacy_ceilings: &[(&str, usize)]) -> ModuleSizeReport {
    let mut report = ModuleSizeReport::default();

    let mut ceilings: BTreeMap<String, usize> = BTreeMap::new();
    for &(rel_path, ceiling) in legacy_ceilings {
        let normalized = normalize_rel_path(rel_path);
        if ceiling <= MAX_PROD_LINES {
            report.errors.push(format!(
                "`{normalized}` has a ratchet ceiling of {ceiling} lines, which is already below the 1,000-line limit. Remove `{normalized}` from LEGACY_MODULE_CEILINGS in tools/repo-tool/src/module_size.rs."
            ));
        }
        if ceilings.insert(normalized.clone(), ceiling).is_some() {
            report.errors.push(format!(
                "`{normalized}` appears more than once in LEGACY_MODULE_CEILINGS. Keep at most one entry per file."
            ));
        }
    }

    let mut files = Vec::new();
    for top_dir in ["crates", "tools"] {
        collect_package_src_rs_files(&repo_root.join(top_dir), &mut files);
    }
    files.sort();

    let mut seen_allowlisted: BTreeMap<String, bool> =
        ceilings.keys().map(|k| (k.clone(), false)).collect();

    for abs_path in files {
        let rel_path = match abs_path.strip_prefix(repo_root) {
            Ok(rel) => normalize_path_to_posix(rel),
            Err(_) => normalize_path_to_posix(&abs_path),
        };

        if is_test_only_filename(&abs_path) {
            report.skipped_test_files += 1;
            continue;
        }

        let content = match fs::read_to_string(&abs_path) {
            Ok(text) => text,
            Err(err) => {
                report.errors.push(format!(
                    "Failed to read `{rel_path}`: {err}. Verify the file is readable UTF-8."
                ));
                continue;
            }
        };

        let prod_lines = match analyze_rust_production_lines(&content) {
            FileLineAnalysis::TestOnly => {
                report.skipped_test_files += 1;
                continue;
            }
            FileLineAnalysis::Production(lines) => lines,
        };

        report.scanned_files += 1;

        if let Some(&ceiling) = ceilings.get(&rel_path) {
            seen_allowlisted.insert(rel_path.clone(), true);
            if prod_lines > ceiling {
                report.errors.push(format!(
                    "`{rel_path}` has {prod_lines} production lines, exceeding its temporary ratchet ceiling of {ceiling} lines. Reduce it to <= {ceiling} lines or split it into cohesive submodules (< 1,000 lines each)."
                ));
            } else if prod_lines <= MAX_PROD_LINES {
                report.errors.push(format!(
                    "`{rel_path}` now has {prod_lines} production lines (< 1,000), so its legacy ratchet entry (ceiling {ceiling}) is stale. Remove `{rel_path}` from LEGACY_MODULE_CEILINGS in tools/repo-tool/src/module_size.rs."
                ));
            } else {
                report.allowlisted_ok += 1;
            }
        } else if prod_lines > MAX_PROD_LINES {
            report.errors.push(format!(
                "`{rel_path}` has {prod_lines} production lines, exceeding the strict < 1,000-line limit (max {MAX_PROD_LINES}). Split this module into cohesive submodules under 1,000 production lines each."
            ));
        } else if prod_lines >= WATCHLIST_MIN_LINES {
            report.warnings.push(format!(
                "`{rel_path}` has {prod_lines} production lines (watchlist threshold: {WATCHLIST_MIN_LINES}..={MAX_PROD_LINES}, limit: < 1,000). Plan a submodule split before adding more production code."
            ));
        }
    }

    for (rel_path, seen) in seen_allowlisted {
        if !seen {
            let ceiling = ceilings.get(&rel_path).copied().unwrap_or(0);
            report.errors.push(format!(
                "`{rel_path}` is listed in LEGACY_MODULE_CEILINGS (ceiling {ceiling}) but no matching production module exists on disk. Remove the stale entry from tools/repo-tool/src/module_size.rs."
            ));
        }
    }

    report
}

/// Returns `true` when `path` uses a test-only filename convention (`tests.rs`
/// or `*_tests.rs`).
pub fn is_test_only_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name == "tests.rs" || name.ends_with("_tests.rs")
}

/// Counts production lines in a Rust source file before its trailing
/// `#[cfg(test)] mod` block, ignoring inline `#[cfg(test)]` helper items
/// inside production code and ignoring `#[cfg(test)]` text inside comments or
/// string literals.
pub fn analyze_rust_production_lines(src: &str) -> FileLineAnalysis {
    let total_lines = src.lines().count();
    let scan = scan_top_level_items(src);

    if scan.has_inner_cfg_test {
        return FileLineAnalysis::TestOnly;
    }

    if !scan.items.is_empty() && scan.items.iter().all(|item| item.is_cfg_test) {
        return FileLineAnalysis::TestOnly;
    }

    let mut trailing_test_mod_start: Option<usize> = None;
    for item in scan.items.iter().rev() {
        if item.is_cfg_test && item.is_mod {
            trailing_test_mod_start = Some(item.start_line);
        } else {
            break;
        }
    }

    let prod_lines = match trailing_test_mod_start {
        Some(start_line) => start_line.saturating_sub(1),
        None => total_lines,
    };

    FileLineAnalysis::Production(prod_lines)
}

#[derive(Debug, Clone, Copy)]
struct TopLevelItem {
    start_line: usize,
    is_cfg_test: bool,
    is_mod: bool,
}

#[derive(Debug, Default)]
struct TopLevelScan {
    has_inner_cfg_test: bool,
    items: Vec<TopLevelItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Hash,
    Bang,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Semi,
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

fn scan_top_level_items(src: &str) -> TopLevelScan {
    let tokens = tokenize_rust(src);
    let mut scan = TopLevelScan::default();
    let mut idx = 0;

    while idx < tokens.len() {
        // Inner attribute: `#![...]`
        if matches!(tokens[idx].kind, TokenKind::Hash)
            && matches!(tokens.get(idx + 1).map(|t| &t.kind), Some(TokenKind::Bang))
            && matches!(
                tokens.get(idx + 2).map(|t| &t.kind),
                Some(TokenKind::LBracket)
            )
        {
            let (end_idx, is_cfg_test) = consume_attribute(&tokens, idx + 2);
            if is_cfg_test {
                scan.has_inner_cfg_test = true;
            }
            idx = end_idx;
            continue;
        }

        // Skip stray semicolons at top level.
        if matches!(tokens[idx].kind, TokenKind::Semi) {
            idx += 1;
            continue;
        }

        // Collect outer attributes `#[...]` attached to the next top-level item.
        let mut attr_start_line: Option<usize> = None;
        let mut is_cfg_test = false;
        while idx < tokens.len()
            && matches!(tokens[idx].kind, TokenKind::Hash)
            && matches!(
                tokens.get(idx + 1).map(|t| &t.kind),
                Some(TokenKind::LBracket)
            )
        {
            if attr_start_line.is_none() {
                attr_start_line = Some(tokens[idx].line);
            }
            let (end_idx, attr_is_cfg_test) = consume_attribute(&tokens, idx + 1);
            if attr_is_cfg_test {
                is_cfg_test = true;
            }
            idx = end_idx;
        }

        if idx >= tokens.len() {
            break;
        }

        let item_start_line = attr_start_line.unwrap_or(tokens[idx].line);

        // Parse optional visibility (`pub`, `pub(crate)`, etc.) and item modifiers.
        let mut probe = idx;
        if let Some(TokenKind::Ident(ident)) = tokens.get(probe).map(|t| &t.kind)
            && ident == "pub"
        {
            probe += 1;
            if matches!(tokens.get(probe).map(|t| &t.kind), Some(TokenKind::LParen)) {
                probe = skip_balanced(&tokens, probe, TokenKind::LParen, TokenKind::RParen);
            }
        }

        while let Some(TokenKind::Ident(ident)) = tokens.get(probe).map(|t| &t.kind) {
            if matches!(
                ident.as_str(),
                "default" | "unsafe" | "async" | "const" | "extern"
            ) {
                probe += 1;
                if ident == "extern"
                    && matches!(tokens.get(probe).map(|t| &t.kind), Some(TokenKind::Other))
                {
                    // Skip ABI string literal (e.g. `extern "C"`).
                    probe += 1;
                }
            } else {
                break;
            }
        }

        let keyword = match tokens.get(probe).map(|t| &t.kind) {
            Some(TokenKind::Ident(s)) => Some(s.as_str()),
            _ => None,
        };
        let is_mod = keyword == Some("mod");
        let semicolon_terminated = matches!(
            keyword,
            Some("use" | "const" | "static" | "type" | "extern")
        );

        scan.items.push(TopLevelItem {
            start_line: item_start_line,
            is_cfg_test,
            is_mod,
        });

        // Advance past the entire top-level item.
        idx = advance_past_item(&tokens, idx, semicolon_terminated);
    }

    scan
}

fn consume_attribute(tokens: &[Token], lbracket_idx: usize) -> (usize, bool) {
    let end_idx = skip_balanced(
        tokens,
        lbracket_idx,
        TokenKind::LBracket,
        TokenKind::RBracket,
    );
    let inner = &tokens[(lbracket_idx + 1)..end_idx.saturating_sub(1)];
    let is_cfg_test = is_cfg_test_tokens(inner);
    (end_idx, is_cfg_test)
}

fn is_cfg_test_tokens(inner: &[Token]) -> bool {
    if inner.len() < 4 {
        return false;
    }
    let matches_exact_cfg_test = matches!(&inner[0].kind, TokenKind::Ident(s) if s == "cfg")
        && matches!(inner[1].kind, TokenKind::LParen)
        && matches!(&inner[2].kind, TokenKind::Ident(s) if s == "test")
        && matches!(inner[3].kind, TokenKind::RParen)
        && inner.len() == 4;
    if matches_exact_cfg_test {
        return true;
    }

    // Also match `cfg(all(test, ...))` or `cfg(all(..., test))`.
    matches!(&inner[0].kind, TokenKind::Ident(s) if s == "cfg")
        && matches!(inner[1].kind, TokenKind::LParen)
        && matches!(&inner[2].kind, TokenKind::Ident(s) if s == "all")
        && matches!(inner.get(3).map(|t| &t.kind), Some(TokenKind::LParen))
        && inner[4..]
            .iter()
            .any(|t| matches!(&t.kind, TokenKind::Ident(s) if s == "test"))
}

fn skip_balanced(tokens: &[Token], open_idx: usize, open: TokenKind, close: TokenKind) -> usize {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < tokens.len() {
        if tokens[i].kind == open {
            depth += 1;
        } else if tokens[i].kind == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    tokens.len()
}

fn advance_past_item(tokens: &[Token], start_idx: usize, semicolon_terminated: bool) -> usize {
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut i = start_idx;

    while i < tokens.len() {
        match tokens[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                if !semicolon_terminated
                    && brace_depth == 0
                    && paren_depth == 0
                    && bracket_depth == 0
                {
                    return i + 1;
                }
            }
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokenKind::Semi if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                return i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    tokens.len()
}

/// Lightweight Rust lexer that skips comments, string/raw-string literals, and
/// char/byte literals while preserving 1-based line numbers for structural
/// tokens.
fn tokenize_rust(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment `//...`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Raw string literals: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
        if let Some(raw_start) = detect_raw_string_prefix(bytes, i) {
            let start_line = line;
            let (next_i, added_lines) = skip_raw_string(bytes, raw_start);
            line += added_lines;
            i = next_i;
            out.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }

        // Byte/C string literals: `b"..."`, `c"..."`
        if matches!(b, b'b' | b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            let start_line = line;
            let (next_i, added_lines) = skip_quoted_string(bytes, i + 1);
            line += added_lines;
            i = next_i;
            out.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }

        // Normal string literal: `"..."`
        if b == b'"' {
            let start_line = line;
            let (next_i, added_lines) = skip_quoted_string(bytes, i);
            line += added_lines;
            i = next_i;
            out.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }

        // Byte literal `b'x'` or `b'\n'`
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            let start_line = line;
            let (next_i, added_lines) = skip_char_literal(bytes, i + 1);
            line += added_lines;
            i = next_i;
            out.push(Token {
                kind: TokenKind::Other,
                line: start_line,
            });
            continue;
        }

        // Char literal `'x'` vs lifetime `'a`
        if b == b'\'' {
            if is_char_literal_start(bytes, i) {
                let start_line = line;
                let (next_i, added_lines) = skip_char_literal(bytes, i);
                line += added_lines;
                i = next_i;
                out.push(Token {
                    kind: TokenKind::Other,
                    line: start_line,
                });
            } else {
                // Lifetime token: advance past `'` and optional identifier.
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            continue;
        }

        // Raw identifier `r#ident`
        if b == b'r'
            && i + 2 < len
            && bytes[i + 1] == b'#'
            && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
        {
            let start_line = line;
            let start = i + 2;
            i = start;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            out.push(Token {
                kind: TokenKind::Ident(ident),
                line: start_line,
            });
            continue;
        }

        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start_line = line;
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            out.push(Token {
                kind: TokenKind::Ident(ident),
                line: start_line,
            });
            continue;
        }

        let kind = match b {
            b'#' => TokenKind::Hash,
            b'!' => TokenKind::Bang,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b';' => TokenKind::Semi,
            _ => TokenKind::Other,
        };
        out.push(Token { kind, line });
        i += 1;
    }

    out
}

fn detect_raw_string_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let r_pos = if bytes[i] == b'r' {
        i
    } else if matches!(bytes[i], b'b' | b'c') && i + 1 < len && bytes[i + 1] == b'r' {
        i + 1
    } else {
        return None;
    };

    let mut j = r_pos + 1;
    while j < len && bytes[j] == b'#' {
        j += 1;
    }
    if j < len && bytes[j] == b'"' {
        Some(r_pos)
    } else {
        None
    }
}

fn skip_raw_string(bytes: &[u8], r_pos: usize) -> (usize, usize) {
    let len = bytes.len();
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    // Advance past opening `"`
    if j < len && bytes[j] == b'"' {
        j += 1;
    }

    let mut added_lines = 0usize;
    while j < len {
        if bytes[j] == b'\n' {
            added_lines += 1;
            j += 1;
            continue;
        }
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while matched < hashes && k < len && bytes[k] == b'#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return (k, added_lines);
            }
        }
        j += 1;
    }
    (len, added_lines)
}

fn skip_quoted_string(bytes: &[u8], quote_pos: usize) -> (usize, usize) {
    let len = bytes.len();
    let mut i = quote_pos + 1;
    let mut added_lines = 0usize;
    while i < len {
        match bytes[i] {
            b'\\' => {
                if i + 1 < len && bytes[i + 1] == b'\n' {
                    added_lines += 1;
                }
                i = (i + 2).min(len);
            }
            b'\n' => {
                added_lines += 1;
                i += 1;
            }
            b'"' => return (i + 1, added_lines),
            _ => i += 1,
        }
    }
    (len, added_lines)
}

fn is_char_literal_start(bytes: &[u8], quote_pos: usize) -> bool {
    let len = bytes.len();
    if quote_pos + 1 >= len {
        return false;
    }
    if bytes[quote_pos + 1] == b'\\' {
        return true;
    }
    // Decode up to 4 UTF-8 bytes for a single char followed by `'`.
    let rest = &bytes[(quote_pos + 1)..];
    let Some(ch) = std::str::from_utf8(rest)
        .ok()
        .and_then(|s| s.chars().next())
    else {
        return quote_pos + 2 < len && bytes[quote_pos + 2] == b'\'';
    };
    let close_pos = quote_pos + 1 + ch.len_utf8();
    close_pos < len && bytes[close_pos] == b'\''
}

fn skip_char_literal(bytes: &[u8], quote_pos: usize) -> (usize, usize) {
    let len = bytes.len();
    let mut i = quote_pos + 1;
    let mut added_lines = 0usize;
    while i < len {
        match bytes[i] {
            b'\\' => {
                if i + 1 < len && bytes[i + 1] == b'\n' {
                    added_lines += 1;
                }
                i = (i + 2).min(len);
            }
            b'\n' => {
                added_lines += 1;
                i += 1;
            }
            b'\'' => return (i + 1, added_lines),
            _ => i += 1,
        }
    }
    (len, added_lines)
}

fn collect_package_src_rs_files(parent_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(parent_dir) else {
        return;
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();
    for pkg_dir in dirs {
        let src_dir = pkg_dir.join("src");
        if src_dir.is_dir() {
            collect_rs_files_recursive(&src_dir, out);
        }
    }
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files_recursive(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn normalize_path_to_posix(path: &Path) -> String {
    normalize_rel_path(&path.to_string_lossy())
}

fn normalize_rel_path(raw: &str) -> String {
    raw.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_temp_repo(label: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "repo_tool_module_size_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp repo");
        TempDirGuard(dir)
    }

    fn write_file(root: &Path, rel: &str, content: &str) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write test file");
    }

    fn generate_prod_lines(count: usize) -> String {
        let mut out = String::new();
        for i in 0..count {
            out.push_str(&format!("pub const LINE_{i}: usize = {i};\n"));
        }
        out
    }

    #[test]
    fn excludes_trailing_cfg_test_mod_and_ignores_strings_and_comments() {
        let src = r##"
pub fn production_a() -> &'static str {
    // #[cfg(test)]
    // mod fake_comment_tests {}
    r#"
#[cfg(test)]
mod fake_string_tests {
    fn not_real() {}
}
"#
}

pub fn production_b() -> usize {
    42
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works() {
        assert_eq!(production_b(), 42);
    }
}
"##;
        // Trailing `#[cfg(test)]` is on line 17, so 16 production lines precede it.
        assert_eq!(
            analyze_rust_production_lines(src),
            FileLineAnalysis::Production(16)
        );
    }

    #[test]
    fn does_not_truncate_on_inline_cfg_test_helpers_in_production_code() {
        let src = "\
pub fn first() {}

#[cfg(test)]
fn helper_only_for_tests() {}

#[cfg(test)]
impl CopyMarker {
    fn test_only_method() {}
}

pub struct CopyMarker;

pub fn last_prod() {}

#[cfg(test)]
mod tests {
    #[test]
    fn dummy() {}
}
";
        // Trailing `#[cfg(test)] mod tests` begins on line 15 -> 14 production lines.
        assert_eq!(
            analyze_rust_production_lines(src),
            FileLineAnalysis::Production(14)
        );
    }

    #[test]
    fn skips_test_only_filenames_and_cfg_test_only_modules() {
        let repo = make_temp_repo("skip_test_only");

        let huge_plain = generate_prod_lines(1_250);
        write_file(&repo.0, "crates/demo/src/tests.rs", &huge_plain);
        write_file(&repo.0, "crates/demo/src/feature_tests.rs", &huge_plain);

        let inner_cfg_test = format!("#![cfg(test)]\n{huge_plain}");
        write_file(
            &repo.0,
            "crates/demo/src/inner_test_only.rs",
            &inner_cfg_test,
        );

        let mod_cfg_test = format!("#[cfg(test)]\nmod only_tests {{\n{huge_plain}}}\n");
        write_file(&repo.0, "crates/demo/src/mod_test_only.rs", &mod_cfg_test);

        write_file(&repo.0, "crates/demo/src/lib.rs", "pub fn ok() {}\n");

        let report = check_module_sizes(&repo.0, &[]);
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.skipped_test_files, 4);
    }

    #[test]
    fn enforces_999_vs_1000_boundary_and_watchlist_warnings() {
        let repo = make_temp_repo("boundary");

        write_file(
            &repo.0,
            "crates/demo/src/under_watch.rs",
            &generate_prod_lines(949),
        );
        write_file(
            &repo.0,
            "crates/demo/src/at_watch.rs",
            &generate_prod_lines(950),
        );
        write_file(
            &repo.0,
            "crates/demo/src/max_ok.rs",
            &generate_prod_lines(999),
        );
        write_file(
            &repo.0,
            "crates/demo/src/too_big.rs",
            &generate_prod_lines(1_000),
        );

        let report = check_module_sizes(&repo.0, &[]);
        assert_eq!(report.scanned_files, 4);
        assert_eq!(report.warnings.len(), 2, "warnings: {:?}", report.warnings);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("crates/demo/src/at_watch.rs") && w.contains("950"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("crates/demo/src/max_ok.rs") && w.contains("999"))
        );

        assert_eq!(report.errors.len(), 1, "errors: {:?}", report.errors);
        assert!(report.errors[0].contains("crates/demo/src/too_big.rs"));
        assert!(report.errors[0].contains("1000"));
    }

    #[test]
    fn enforces_ratchet_ceiling_and_detects_stale_allowlist_entries() {
        let repo = make_temp_repo("ratchet");

        write_file(
            &repo.0,
            "crates/demo/src/at_ceiling.rs",
            &generate_prod_lines(1_100),
        );
        write_file(
            &repo.0,
            "crates/demo/src/over_ceiling.rs",
            &generate_prod_lines(1_101),
        );
        write_file(
            &repo.0,
            "crates/demo/src/shrunk_stale.rs",
            &generate_prod_lines(999),
        );

        let ceilings = &[
            ("crates/demo/src/at_ceiling.rs", 1_100),
            ("crates/demo/src/over_ceiling.rs", 1_100),
            ("crates/demo/src/shrunk_stale.rs", 1_050),
            ("crates/demo/src/deleted_stale.rs", 1_020),
        ];

        let report = check_module_sizes(&repo.0, ceilings);
        assert_eq!(report.allowlisted_ok, 1);
        assert_eq!(report.errors.len(), 3, "errors: {:?}", report.errors);
        assert!(
            report.errors.iter().any(|e| {
                e.contains("crates/demo/src/over_ceiling.rs")
                    && e.contains("1101")
                    && e.contains("1100")
            }),
            "missing ratchet ceiling violation: {:?}",
            report.errors
        );
        assert!(
            report.errors.iter().any(|e| {
                e.contains("crates/demo/src/shrunk_stale.rs")
                    && e.contains("999")
                    && e.contains("stale")
            }),
            "missing shrunk stale allowlist error: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| { e.contains("crates/demo/src/deleted_stale.rs") && e.contains("stale") }),
            "missing deleted stale allowlist error: {:?}",
            report.errors
        );
    }
}
