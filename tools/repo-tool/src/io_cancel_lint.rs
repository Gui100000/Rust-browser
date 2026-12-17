//! Pure-Rust static lint preventing `ErrorKind::Interrupted` in cancellable `Read`/`Write` wrappers.
//!
//! Rust's `std::io` helpers (`Write::write_all`, `Read::read_exact`, `Read::read_to_end`,
//! `BufRead::read_until`) automatically retry `io::ErrorKind::Interrupted` in an unbounded loop.
//! Returning `ErrorKind::Interrupted` from a cancellation helper (e.g. `cancelled_io_error`) or
//! from an `impl Read` / `impl Write` block turns cancellation into a 100% CPU infinite spin-loop.

use std::fs;
use std::path::{Path, PathBuf};

/// Scans `crates/*/src/**/*.rs` under `repo_root` and reports any violation where
/// `ErrorKind::Interrupted` is constructed/returned in a cancellation helper or `impl Read`/`Write`.
pub fn check_cancellable_io_interrupted(repo_root: &Path) -> Vec<String> {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.is_dir() {
        return Vec::new();
    }

    let mut rs_files = Vec::new();
    collect_crate_src_rs_files(&crates_dir, &mut rs_files);
    rs_files.sort();

    let mut errors = Vec::new();
    for path in rs_files {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        if !src.contains("Interrupted") {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        errors.extend(scan_source_for_interrupted_io(&rel, &src));
    }
    errors
}

fn collect_crate_src_rs_files(crates_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(crates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let src_dir = entry.path().join("src");
        if src_dir.is_dir() {
            collect_rs_recursive(&src_dir, out);
        }
    }
}

fn collect_rs_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_recursive(&path, out);
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e == "rs")
        {
            out.push(path);
        }
    }
}

#[derive(Debug, Clone)]
struct TargetScope {
    kind: ScopeKind,
    label: String,
    body_start: usize,
    body_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    CancelHelperFn,
    IoTraitImpl,
}

/// Scans a single Rust source string for disallowed `ErrorKind::Interrupted` construction
/// in cancellation helper functions and `impl Read` / `impl Write` blocks.
pub fn scan_source_for_interrupted_io(rel_path: &str, src: &str) -> Vec<String> {
    let cleaned = strip_comments_and_literals(src);
    let skip_ranges = find_cfg_test_ranges(&cleaned);
    let scopes = extract_target_scopes(&cleaned, &skip_ranges);

    let mut findings = Vec::new();
    for scope in scopes {
        for (offset, detail) in scan_scope_for_interrupted(&cleaned, &scope) {
            let line_no = line_number_at(&cleaned, offset);
            findings.push(format!(
                "Cancellable I/O spin-loop risk in {rel_path}:{line_no} ({}): {detail}. \
                 Never return `ErrorKind::Interrupted` from cancellable `Read`/`Write` wrappers \
                 (`write_all`/`read_exact`/`read_to_end` retry `Interrupted` forever); \
                 use `ErrorKind::ConnectionAborted` instead.",
                scope.label
            ));
        }
    }
    findings
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// Replaces comments, string literals, and char literals with spaces while preserving
/// exact byte length (ASCII) and all `\n` characters so line numbers remain exact.
fn strip_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        // Line comment: // ...
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // Nested block comment: /* ... */
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if let Some((prefix_len, hashes)) = detect_raw_string_start(bytes, i) {
            out.extend(std::iter::repeat_n(b' ', prefix_len));
            i += prefix_len;
            while i < bytes.len() {
                if bytes[i] == b'"'
                    && i + hashes < bytes.len()
                    && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
                {
                    out.extend(std::iter::repeat_n(b' ', 1 + hashes));
                    i += 1 + hashes;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }

        // Standard / byte / C string literal: "...", b"...", c"..."
        if bytes[i] == b'"'
            || ((bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'"'
                && (i == 0 || !is_ident_continue(bytes[i - 1])))
        {
            if bytes[i] != b'"' {
                out.push(b' ');
                i += 1;
            }
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                let ch = bytes[i];
                out.push(if ch == b'\n' { b'\n' } else { b' ' });
                i += 1;
                if ch == b'"' {
                    break;
                }
            }
            continue;
        }

        // Char / byte literal (distinguished from lifetimes like `'a` or `'_`)
        if bytes[i] == b'\''
            && let Some(lit_len) = detect_char_literal_len(bytes, i)
        {
            for &b in &bytes[i..i + lit_len] {
                out.push(if b == b'\n' { b'\n' } else { b' ' });
            }
            i += lit_len;
            continue;
        }

        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn detect_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let prev_ok = i == 0 || !is_ident_continue(bytes[i - 1]);
    if !prev_ok {
        return None;
    }
    let mut j = i;
    if (bytes[j] == b'b' || bytes[j] == b'c') && j + 1 < bytes.len() && bytes[j + 1] == b'r' {
        j += 2;
    } else if bytes[j] == b'r' {
        j += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        Some((j - i + 1, hashes))
    } else {
        None
    }
}

fn detect_char_literal_len(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len() || bytes[i] != b'\'' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        // Escaped char literal like `'\''`, `'\n'`, `'\x7f'`, `'\u{1F600}'`
        let mut j = i + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && j - i <= 16 {
            if bytes[j] == b'\'' {
                return Some(j - i + 1);
            }
            if bytes[j] == b'\n' {
                return None;
            }
            j += 1;
        }
        None
    } else if bytes[i + 1] != b'\'' && bytes[i + 1] != b'\n' && bytes[i + 2] == b'\'' {
        Some(3)
    } else {
        None
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_matching_delim(bytes: &[u8], open_pos: usize, open: u8, close: u8) -> Option<usize> {
    if bytes.get(open_pos) != Some(&open) {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_pos + 1;
    while i < bytes.len() {
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_cfg_test_ranges(cleaned: &str) -> Vec<(usize, usize)> {
    let bytes = cleaned.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0;

    while i + 2 < bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1] == b'[' {
            let Some(attr_end) = find_matching_delim(bytes, i + 1, b'[', b']') else {
                i += 2;
                continue;
            };
            let attr_inner = &cleaned[i + 2..attr_end];
            if is_cfg_test_attr(attr_inner) {
                // Advance past any chained attributes (`#[allow(...)]`, etc.) to the item body.
                let mut cursor = attr_end + 1;
                loop {
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor + 1 < bytes.len()
                        && bytes[cursor] == b'#'
                        && bytes[cursor + 1] == b'['
                        && let Some(next_end) = find_matching_delim(bytes, cursor + 1, b'[', b']')
                    {
                        cursor = next_end + 1;
                        continue;
                    }
                    break;
                }
                // Find the item's opening `{` or terminating `;`.
                let mut scan = cursor;
                while scan < bytes.len() {
                    if bytes[scan] == b'{' {
                        if let Some(close) = find_matching_delim(bytes, scan, b'{', b'}') {
                            ranges.push((cursor, close + 1));
                            i = close + 1;
                        } else {
                            i = scan + 1;
                        }
                        break;
                    }
                    if bytes[scan] == b';' {
                        ranges.push((cursor, scan + 1));
                        i = scan + 1;
                        break;
                    }
                    scan += 1;
                }
                if scan >= bytes.len() {
                    break;
                }
                continue;
            }
            i = attr_end + 1;
            continue;
        }
        i += 1;
    }

    ranges
}

fn is_cfg_test_attr(attr_inner: &str) -> bool {
    let compact: String = attr_inner
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact == "cfg(test)" {
        return true;
    }
    if let Some(inner) = compact
        .strip_prefix("cfg(all(")
        .and_then(|s| s.strip_suffix("))"))
    {
        return inner.split(',').any(|part| part == "test");
    }
    false
}

fn is_in_ranges(offset: usize, ranges: &[(usize, usize)]) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| offset >= start && offset < end)
}

fn extract_target_scopes(cleaned: &str, skip_ranges: &[(usize, usize)]) -> Vec<TargetScope> {
    let bytes = cleaned.as_bytes();
    let mut scopes = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if !is_ident_start(bytes[i]) || (i > 0 && is_ident_continue(bytes[i - 1])) {
            i += 1;
            continue;
        }
        let word_start = i;
        while i < bytes.len() && is_ident_continue(bytes[i]) {
            i += 1;
        }
        let word = &cleaned[word_start..i];

        if is_in_ranges(word_start, skip_ranges) {
            continue;
        }

        if word == "fn" {
            if let Some(scope) = try_parse_cancel_fn_scope(cleaned, i) {
                scopes.push(scope);
            }
        } else if word == "impl"
            && let Some(scope) = try_parse_io_trait_impl_scope(cleaned, i)
        {
            scopes.push(scope);
        }
    }

    scopes
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn try_parse_cancel_fn_scope(cleaned: &str, after_fn: usize) -> Option<TargetScope> {
    let bytes = cleaned.as_bytes();
    let name_start = skip_ws(bytes, after_fn);
    if name_start >= bytes.len() || !is_ident_start(bytes[name_start]) {
        return None;
    }
    let mut name_end = name_start;
    while name_end < bytes.len() && is_ident_continue(bytes[name_end]) {
        name_end += 1;
    }
    let fn_name = &cleaned[name_start..name_end];
    if !fn_name.to_ascii_lowercase().contains("cancel") {
        return None;
    }

    // Find opening `{` of function body (stop if `;` appears first, e.g. trait method decl).
    let mut j = name_end;
    while j < bytes.len() {
        match bytes[j] {
            b'{' => {
                let body_end = find_matching_delim(bytes, j, b'{', b'}')?;
                return Some(TargetScope {
                    kind: ScopeKind::CancelHelperFn,
                    label: format!("fn {fn_name}"),
                    body_start: j + 1,
                    body_end,
                });
            }
            b';' => return None,
            _ => j += 1,
        }
    }
    None
}

fn try_parse_io_trait_impl_scope(cleaned: &str, after_impl: usize) -> Option<TargetScope> {
    let bytes = cleaned.as_bytes();
    let mut j = skip_ws(bytes, after_impl);

    // Optional generic parameters: `impl<'a, T: Read>`
    if j < bytes.len() && bytes[j] == b'<' {
        j = find_matching_delim(bytes, j, b'<', b'>')? + 1;
        j = skip_ws(bytes, j);
    }

    // Read trait path up to whitespace, `<`, or `{`.
    let path_start = j;
    while j < bytes.len()
        && (is_ident_continue(bytes[j]) || bytes[j] == b':' || bytes[j].is_ascii_whitespace())
    {
        // Stop at the `for` keyword (if we hit whitespace followed by `for `)
        if bytes[j].is_ascii_whitespace() {
            let next = skip_ws(bytes, j);
            if cleaned[next..].starts_with("for")
                && next + 3 < bytes.len()
                && !is_ident_continue(bytes[next + 3])
            {
                break;
            }
            // Also allow `io :: Read` with spaces, otherwise stop.
            if next < bytes.len() && bytes[next] != b':' {
                break;
            }
        }
        j += 1;
    }
    let trait_path: String = cleaned[path_start..j]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();

    let is_io_trait = matches!(
        trait_path.as_str(),
        "Read" | "io::Read" | "std::io::Read" | "Write" | "io::Write" | "std::io::Write"
    );
    if !is_io_trait {
        return None;
    }

    // Must be followed by `for` (trait impl, not inherent impl).
    j = skip_ws(bytes, j);
    if !cleaned[j..].starts_with("for") || j + 3 >= bytes.len() || is_ident_continue(bytes[j + 3]) {
        return None;
    }
    j += 3;

    // Find opening `{` of impl block.
    while j < bytes.len() {
        match bytes[j] {
            b'{' => {
                let body_end = find_matching_delim(bytes, j, b'{', b'}')?;
                let target_type = cleaned[path_start..j]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                return Some(TargetScope {
                    kind: ScopeKind::IoTraitImpl,
                    label: format!("impl {target_type}"),
                    body_start: j + 1,
                    body_end,
                });
            }
            b';' => return None,
            _ => j += 1,
        }
    }
    None
}

fn scan_scope_for_interrupted(cleaned: &str, scope: &TargetScope) -> Vec<(usize, String)> {
    let body = &cleaned[scope.body_start..scope.body_end];
    let bytes = body.as_bytes();
    let needle = "ErrorKind::Interrupted";
    let mut hits = Vec::new();
    let mut search_from = 0;

    while let Some(rel) = body[search_from..].find(needle) {
        let pos = search_from + rel;
        let end = pos + needle.len();
        search_from = end;

        let next_ok = end == bytes.len() || !is_ident_continue(bytes[end]);
        if !next_ok {
            continue;
        }

        // Walk backward over optional `io::` / `std::io::` prefix.
        let mut expr_start = pos;
        loop {
            let trimmed_prefix = body[..expr_start].trim_end();
            if let Some(before_colons) = trimmed_prefix.strip_suffix("::") {
                let mut ident_start = before_colons.len();
                let b = before_colons.as_bytes();
                while ident_start > 0 && is_ident_continue(b[ident_start - 1]) {
                    ident_start -= 1;
                }
                if ident_start < before_colons.len() {
                    expr_start = ident_start;
                    continue;
                }
            }
            break;
        }

        // Pattern 1: `Error::new(ErrorKind::Interrupted, ...)` or `Error::from(ErrorKind::Interrupted)`
        if let Some(callee) = preceding_error_constructor(&body[..expr_start]) {
            hits.push((
                scope.body_start + pos,
                format!("constructs `{callee}(ErrorKind::Interrupted, ...)`"),
            ));
            continue;
        }

        // Pattern 2: `ErrorKind::Interrupted.into()`
        let after = body[end..].trim_start();
        if let Some(after_dot) = after.strip_prefix('.') {
            let after_dot = after_dot.trim_start();
            if let Some(after_into) = after_dot.strip_prefix("into") {
                let after_into = after_into.trim_start();
                if after_into.starts_with('(') {
                    hits.push((
                        scope.body_start + pos,
                        "converts `ErrorKind::Interrupted.into()` into an `io::Error`".to_string(),
                    ));
                    continue;
                }
            }
        }

        // Pattern 3: Inside a cancellation helper fn, returning `ErrorKind::Interrupted` directly.
        if scope.kind == ScopeKind::CancelHelperFn {
            let before = body[..expr_start].trim_end();
            if before.is_empty()
                || before.ends_with("return")
                || before.ends_with("=>")
                || before.ends_with('{')
                || before.ends_with('(')
            {
                hits.push((
                    scope.body_start + pos,
                    "returns `ErrorKind::Interrupted` from cancellation helper".to_string(),
                ));
            }
        }
    }

    hits
}

fn preceding_error_constructor(prefix: &str) -> Option<&'static str> {
    let trimmed = prefix.trim_end();
    let before_paren = trimmed.strip_suffix('(')?.trim_end();
    // Extract trailing path segment(s) like `std::io::Error::new` or `Error::from`.
    let bytes = before_paren.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (is_ident_continue(bytes[start - 1]) || bytes[start - 1] == b':') {
        start -= 1;
    }
    let path = &before_paren[start..];
    if path == "Error::new" || path.ends_with("::Error::new") {
        Some("Error::new")
    } else if path == "Error::from" || path.ends_with("::Error::from") {
        Some("Error::from")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_connection_aborted_and_retry_matching() {
        let src = r#"
            use std::io::{self, Read, Write};

            /// Must NEVER use [`io::ErrorKind::Interrupted`]:
            /// io::Error::new(io::ErrorKind::Interrupted, "bad")
            fn cancelled_io_error() -> io::Error {
                io::Error::new(io::ErrorKind::ConnectionAborted, "HTTP request cancelled")
            }

            impl Read for CancellableTcpStream<'_> {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    match self.stream.read(buf) {
                        Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                            if self.is_cancelled() {
                                return Err(cancelled_io_error());
                            }
                            Ok(0)
                        }
                        other => other,
                    }
                }
            }

            impl Write for CancellableTcpStream<'_> {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    match self.stream.write(buf) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(0),
                        other => other,
                    }
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
        "#;

        let findings = scan_source_for_interrupted_io("crates/web-engine/src/net/client.rs", src);
        assert!(
            findings.is_empty(),
            "expected clean cancellable wrapper to pass, got: {findings:?}"
        );
    }

    #[test]
    fn flags_cancelled_io_error_returning_interrupted_single_and_multiline() {
        let src = r#"
            use std::io;

            fn cancelled_io_error() -> io::Error {
                io::Error::new(
                    io::ErrorKind::Interrupted,
                    "HTTP request cancelled",
                )
            }
        "#;

        let findings = scan_source_for_interrupted_io("crates/web-engine/src/net/client.rs", src);
        assert_eq!(findings.len(), 1, "expected 1 finding, got: {findings:?}");
        assert!(
            findings[0].contains("fn cancelled_io_error") && findings[0].contains("Error::new"),
            "unexpected diagnostic: {}",
            findings[0]
        );
    }

    #[test]
    fn flags_impl_read_and_write_returning_interrupted() {
        let src = r#"
            use std::io::{self, ErrorKind};

            impl io::Read for MyStream {
                fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                    if self.cancelled {
                        return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                    }
                    Ok(0)
                }
            }

            impl std::io::Write for MyStream {
                fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                    if self.cancelled {
                        return Err(ErrorKind::Interrupted.into());
                    }
                    Ok(0)
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
        "#;

        let findings = scan_source_for_interrupted_io("crates/web-engine/src/net/client.rs", src);
        assert_eq!(findings.len(), 2, "expected 2 findings, got: {findings:?}");
        assert!(findings[0].contains("Error::from"));
        assert!(findings[1].contains(".into()"));
    }

    #[test]
    fn ignores_cfg_test_fixtures_and_string_literals() {
        let src = r#"
            use std::io::{self, Read};

            fn cancelled_io_error() -> io::Error {
                let _msg = "io::Error::new(io::ErrorKind::Interrupted, \"simulated\")";
                io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled")
            }

            #[cfg(test)]
            mod tests {
                use super::*;

                impl Read for FakeEintrReader {
                    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                        Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"))
                    }
                }
            }
        "#;

        let findings = scan_source_for_interrupted_io("crates/agent-mcp/src/ws.rs", src);
        assert!(
            findings.is_empty(),
            "expected #[cfg(test)] and string literals to be ignored, got: {findings:?}"
        );
    }

    #[test]
    fn live_workspace_crates_pass_cancellable_io_lint() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root");
        let findings = check_cancellable_io_interrupted(repo_root);
        assert!(
            findings.is_empty(),
            "expected live workspace crates to pass cancellable I/O lint, got: {findings:?}"
        );
    }
}
