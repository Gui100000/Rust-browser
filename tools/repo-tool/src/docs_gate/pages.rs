//! Pure-Rust SEO rustdoc GitHub Pages generator and artifact validator (`build-docs-pages`).
//!
//! Replaces the inline Python Pages generator and validator blocks in `.github/workflows/docs.yml`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

const DEFAULT_HOMEPAGE: &str = "https://gui100000.github.io/Rust-browser/";
const DEFAULT_REPO_URL: &str = "https://github.com/Gui100000/Rust-browser";

/// CLI options for `repo-tool build-docs-pages`.
#[derive(Debug, Clone)]
pub struct DocsPagesOptions {
    pub repo_root: PathBuf,
    pub doc_root: PathBuf,
}

#[derive(Debug, Clone)]
struct CrateDocMeta {
    pkg_name: String,
    doc_dir: String,
    description: String,
}

/// Generates and validates `index.html`, `robots.txt`, `sitemap.xml`, and `social-preview.png`
/// inside `opts.doc_root`.
pub fn run_build_docs_pages(opts: DocsPagesOptions) -> i32 {
    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or(opts.repo_root);
    let doc_root = if opts.doc_root.is_absolute() {
        opts.doc_root
    } else {
        repo_root.join(opts.doc_root)
    };

    match generate_and_validate_docs_pages(&repo_root, &doc_root) {
        Ok((crate_count, base_url)) => {
            println!(
                "Generated and validated rustdoc Pages artifacts in `{}` (index.html, robots.txt, sitemap.xml, social-preview.png, and {crate_count} workspace crate doc directories for {base_url}).",
                doc_root.display()
            );
            0
        }
        Err(errors) => {
            eprintln!("ERROR: Rustdoc Pages artifact generation/validation FAILED:");
            for err in errors {
                eprintln!("  - {err}");
            }
            1
        }
    }
}

/// Generates SEO Pages artifacts under `doc_root` and immediately validates all outputs.
pub fn generate_and_validate_docs_pages(
    repo_root: &Path,
    doc_root: &Path,
) -> Result<(usize, String), Vec<String>> {
    if !doc_root.is_dir() {
        return Err(vec![format!(
            "Rustdoc output directory `{}` does not exist. Run `cargo doc --workspace --no-deps` first.",
            doc_root.display()
        )]);
    }

    let metadata_path = repo_root.join(".github/repo-metadata.json");
    let metadata_raw = fs::read_to_string(&metadata_path)
        .map_err(|e| vec![format!("Failed to read `{}`: {e}", metadata_path.display())])?;
    let metadata = parse_json(&metadata_raw)
        .map_err(|e| vec![format!("Invalid JSON in `.github/repo-metadata.json`: {e}")])?;

    let description = metadata
        .get("description")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if description.is_empty() {
        return Err(vec![
            "Missing non-empty `description` in `.github/repo-metadata.json`.".to_string(),
        ]);
    }

    let raw_homepage = metadata
        .get("homepage")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let homepage = if raw_homepage.is_empty() {
        DEFAULT_HOMEPAGE
    } else {
        raw_homepage
    };
    if !homepage.starts_with("https://") && !homepage.starts_with("http://") {
        return Err(vec![format!(
            "Invalid `homepage` URL in `.github/repo-metadata.json`: `{homepage}` (must start with `https://` or `http://`)."
        )]);
    }
    let base_url = format!("{}/", homepage.trim_end_matches('/'));
    let image_url = format!("{base_url}social-preview.png");
    let sitemap_url = format!("{base_url}sitemap.xml");

    let (repo_url, crates) = load_workspace_crate_docs(repo_root)?;

    let social_preview_src = repo_root.join(".github/social-preview.png");
    fs::copy(&social_preview_src, doc_root.join("social-preview.png")).map_err(|e| {
        vec![format!(
            "Failed to copy `.github/social-preview.png` into `{}`: {e}",
            doc_root.display()
        )]
    })?;

    let index_html = render_index_html(description, &base_url, &image_url, &repo_url, &crates);
    fs::write(doc_root.join("index.html"), &index_html)
        .map_err(|e| vec![format!("Failed to write `index.html`: {e}")])?;

    let robots_txt = format!("User-agent: *\nAllow: /\n\nSitemap: {sitemap_url}\n");
    fs::write(doc_root.join("robots.txt"), &robots_txt)
        .map_err(|e| vec![format!("Failed to write `robots.txt`: {e}")])?;

    let sitemap_xml = render_sitemap_xml(&base_url, &crates);
    fs::write(doc_root.join("sitemap.xml"), &sitemap_xml)
        .map_err(|e| vec![format!("Failed to write `sitemap.xml`: {e}")])?;

    let validation_errors = validate_pages_artifacts(doc_root, &base_url, &crates);
    if !validation_errors.is_empty() {
        return Err(validation_errors);
    }

    Ok((crates.len(), base_url))
}

fn load_workspace_crate_docs(repo_root: &Path) -> Result<(String, Vec<CrateDocMeta>), Vec<String>> {
    let cargo_path = repo_root.join("Cargo.toml");
    let cargo_raw = fs::read_to_string(&cargo_path)
        .map_err(|e| vec![format!("Failed to read root `Cargo.toml`: {e}")])?;
    let root_toml = parse_toml(&cargo_raw)
        .map_err(|e| vec![format!("Failed to parse root `Cargo.toml`: {e}")])?;

    let repo_url = root_toml
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("repository"))
        .and_then(TomlValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_REPO_URL)
        .to_string();

    let members = root_toml
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(TomlValue::as_array)
        .ok_or_else(|| vec!["No `[workspace].members` found in root `Cargo.toml`.".to_string()])?;

    let mut crates = Vec::new();
    for member in members {
        let Some(member_rel) = member.as_str() else {
            continue;
        };
        let member_toml_path = repo_root.join(member_rel).join("Cargo.toml");
        let raw = fs::read_to_string(&member_toml_path)
            .map_err(|e| vec![format!("Failed to read `{member_rel}/Cargo.toml`: {e}")])?;
        let parsed = parse_toml(&raw)
            .map_err(|e| vec![format!("Failed to parse `{member_rel}/Cargo.toml`: {e}")])?;
        let pkg = parsed.get("package").ok_or_else(|| {
            vec![format!(
                "Missing `[package]` section in `{member_rel}/Cargo.toml`."
            )]
        })?;
        let pkg_name = pkg
            .get("name")
            .and_then(TomlValue::as_str)
            .ok_or_else(|| {
                vec![format!(
                    "Missing `[package].name` in `{member_rel}/Cargo.toml`."
                )]
            })?
            .to_string();
        let doc_dir = parsed
            .get("lib")
            .and_then(|l| l.get("name"))
            .and_then(TomlValue::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| pkg_name.replace('-', "_"));
        let description = pkg
            .get("description")
            .and_then(TomlValue::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        crates.push(CrateDocMeta {
            pkg_name,
            doc_dir,
            description,
        });
    }

    if crates.is_empty() {
        return Err(vec![
            "No workspace crates discovered in root `Cargo.toml`.".to_string(),
        ]);
    }

    Ok((repo_url, crates))
}

fn validate_pages_artifacts(
    doc_root: &Path,
    base_url: &str,
    crates: &[CrateDocMeta],
) -> Vec<String> {
    let mut errors = Vec::new();

    if crates.len() != 9 {
        errors.push(format!(
            "Expected 9 workspace crates in root `Cargo.toml`, found {}.",
            crates.len()
        ));
    }

    for rel_file in [
        "index.html",
        "robots.txt",
        "sitemap.xml",
        "social-preview.png",
    ] {
        let target = doc_root.join(rel_file);
        match fs::metadata(&target) {
            Ok(meta) if target.is_file() && meta.len() > 0 => {}
            _ => errors.push(format!(
                "Missing or empty Pages artifact: `{}`",
                target.display()
            )),
        }
    }

    for krate in crates {
        let crate_index = doc_root.join(&krate.doc_dir).join("index.html");
        if !crate_index.is_file() {
            errors.push(format!(
                "Missing rustdoc entrypoint for crate `{}`: `{}`",
                krate.pkg_name,
                crate_index.display()
            ));
        }
    }

    if !errors.is_empty() {
        return errors;
    }

    if let Ok(index_html) = fs::read_to_string(doc_root.join("index.html")) {
        let required_snippets = [
            "<meta name=\"description\"".to_string(),
            format!("<link rel=\"canonical\" href=\"{base_url}\""),
            "property=\"og:title\"".to_string(),
            "property=\"og:description\"".to_string(),
            format!("property=\"og:url\" content=\"{base_url}\""),
            format!("property=\"og:image\" content=\"{base_url}social-preview.png\""),
            "name=\"twitter:card\" content=\"summary_large_image\"".to_string(),
            format!("name=\"twitter:image\" content=\"{base_url}social-preview.png\""),
        ];
        for snippet in required_snippets {
            if !index_html.contains(&snippet) {
                errors.push(format!(
                    "`index.html` is missing required SEO tag: `{snippet}`"
                ));
            }
        }
        for krate in crates {
            let link_snippet = format!("href=\"{}/index.html\"", krate.doc_dir);
            if !index_html.contains(&link_snippet) {
                errors.push(format!(
                    "`index.html` is missing crate link: `{link_snippet}`"
                ));
            }
        }
    }

    if let Ok(robots_txt) = fs::read_to_string(doc_root.join("robots.txt")) {
        let expected_sitemap = format!("Sitemap: {base_url}sitemap.xml");
        if !robots_txt.contains("User-agent: *") || !robots_txt.contains("Allow: /") {
            errors.push("`robots.txt` is missing `User-agent: *` or `Allow: /` directives.".into());
        }
        if !robots_txt.contains(&expected_sitemap) {
            errors.push(format!(
                "`robots.txt` is missing expected Sitemap directive: `{expected_sitemap}`"
            ));
        }
    }

    if let Ok(sitemap_xml) = fs::read_to_string(doc_root.join("sitemap.xml")) {
        let locs = extract_sitemap_locs(&sitemap_xml);
        let mut expected_locs = BTreeSet::new();
        expected_locs.insert(base_url.to_string());
        for krate in crates {
            expected_locs.insert(format!("{base_url}{}/index.html", krate.doc_dir));
        }
        let missing: Vec<&String> = expected_locs.difference(&locs).collect();
        if !missing.is_empty() {
            errors.push(format!(
                "`sitemap.xml` is missing expected URLs: {missing:?}"
            ));
        }
    }

    errors
}

fn extract_sitemap_locs(xml: &str) -> BTreeSet<String> {
    let mut locs = BTreeSet::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<loc>") {
        rest = &rest[start + "<loc>".len()..];
        let Some(end) = rest.find("</loc>") else {
            break;
        };
        let url = rest[..end].trim();
        if !url.is_empty() {
            locs.insert(url.to_string());
        }
        rest = &rest[end + "</loc>".len()..];
    }
    locs
}

fn render_sitemap_xml(base_url: &str, crates: &[CrateDocMeta]) -> String {
    let mut entries = Vec::with_capacity(crates.len() + 1);
    entries.push(format!(
        "  <url>\n    <loc>{}</loc>\n  </url>",
        escape_xml(base_url)
    ));
    for krate in crates {
        let url = format!("{base_url}{}/index.html", krate.doc_dir);
        entries.push(format!(
            "  <url>\n    <loc>{}</loc>\n  </url>",
            escape_xml(&url)
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n\
         {}\n\
         </urlset>\n",
        entries.join("\n")
    )
}

fn render_index_html(
    description: &str,
    base_url: &str,
    image_url: &str,
    repo_url: &str,
    crates: &[CrateDocMeta],
) -> String {
    let esc_title = escape_html("Rust-browser — API Documentation");
    let esc_desc = escape_html(description);
    let esc_base_url = escape_html(base_url);
    let esc_image_url = escape_html(image_url);
    let esc_repo_url = escape_html(repo_url);

    let mut cards = Vec::with_capacity(crates.len());
    for krate in crates {
        let href = escape_html(&format!("{}/index.html", krate.doc_dir));
        let esc_pkg = escape_html(&krate.pkg_name);
        let esc_mod = escape_html(&krate.doc_dir);
        let esc_crate_desc = escape_html(&krate.description);
        cards.push(format!(
            "      <li class=\"card\">\n\
             \x20       <a href=\"{href}\">\n\
             \x20         <h2>{esc_pkg}</h2>\n\
             \x20         <p class=\"module\"><code>{esc_mod}</code></p>\n\
             \x20         <p class=\"summary\">{esc_crate_desc}</p>\n\
             \x20       </a>\n\
             \x20     </li>"
        ));
    }
    let crate_cards_html = cards.join("\n");

    format!(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
  <meta charset=\"utf-8\">\n\
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
  <title>{esc_title}</title>\n\
  <meta name=\"description\" content=\"{esc_desc}\">\n\
  <link rel=\"canonical\" href=\"{esc_base_url}\">\n\
  <meta property=\"og:type\" content=\"website\">\n\
  <meta property=\"og:site_name\" content=\"Rust-browser\">\n\
  <meta property=\"og:title\" content=\"{esc_title}\">\n\
  <meta property=\"og:description\" content=\"{esc_desc}\">\n\
  <meta property=\"og:url\" content=\"{esc_base_url}\">\n\
  <meta property=\"og:image\" content=\"{esc_image_url}\">\n\
  <meta property=\"og:image:width\" content=\"1280\">\n\
  <meta property=\"og:image:height\" content=\"640\">\n\
  <meta property=\"og:image:alt\" content=\"Rust-browser — 100% Pure-Rust AI-native hybrid browser\">\n\
  <meta name=\"twitter:card\" content=\"summary_large_image\">\n\
  <meta name=\"twitter:title\" content=\"{esc_title}\">\n\
  <meta name=\"twitter:description\" content=\"{esc_desc}\">\n\
  <meta name=\"twitter:image\" content=\"{esc_image_url}\">\n\
  <style>\n\
    :root {{ color-scheme: light dark; --bg: #f8fafc; --surface: #ffffff; --text: #0f172a; --muted: #475569; --border: #cbd5e1; --accent: #b45309; --accent-hover: #92400e; }}\n\
    @media (prefers-color-scheme: dark) {{ :root {{ --bg: #0f172a; --surface: #1e293b; --text: #f8fafc; --muted: #cbd5e1; --border: #334155; --accent: #f59e0b; --accent-hover: #fbbf24; }} }}\n\
    * {{ box-sizing: border-box; }}\n\
    body {{ margin: 0; font-family: system-ui, -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }}\n\
    .container {{ max-width: 1080px; margin: 0 auto; padding: 2.5rem 1.5rem 3.5rem; }}\n\
    header {{ margin-bottom: 2rem; }}\n\
    h1 {{ margin: 0 0 0.75rem; font-size: clamp(1.75rem, 3vw, 2.4rem); line-height: 1.2; }}\n\
    .lead {{ margin: 0 0 1.25rem; color: var(--muted); max-width: 72ch; font-size: 1.05rem; }}\n\
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.75rem; }}\n\
    .btn {{ display: inline-block; padding: 0.55rem 1rem; border-radius: 0.5rem; border: 1px solid var(--border); background: var(--surface); color: var(--text); text-decoration: none; font-weight: 600; }}\n\
    .btn-primary {{ background: var(--accent); border-color: var(--accent); color: #ffffff; }}\n\
    .btn-primary:hover {{ background: var(--accent-hover); border-color: var(--accent-hover); }}\n\
    .grid {{ list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 1rem; }}\n\
    .card a {{ display: block; height: 100%; padding: 1.15rem 1.25rem; border-radius: 0.75rem; border: 1px solid var(--border); background: var(--surface); color: inherit; text-decoration: none; transition: border-color 0.15s ease, transform 0.15s ease; }}\n\
    .card a:hover, .card a:focus-visible {{ border-color: var(--accent); transform: translateY(-1px); }}\n\
    .card h2 {{ margin: 0 0 0.25rem; font-size: 1.1rem; color: var(--accent); }}\n\
    .module {{ margin: 0 0 0.5rem; font-size: 0.85rem; color: var(--muted); }}\n\
    .summary {{ margin: 0; font-size: 0.92rem; color: var(--muted); }}\n\
    footer {{ margin-top: 2.5rem; padding-top: 1.25rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.9rem; }}\n\
    footer a {{ color: var(--accent); }}\n\
  </style>\n\
</head>\n\
<body>\n\
  <div class=\"container\">\n\
    <header>\n\
      <h1>Rust-browser API Documentation</h1>\n\
      <p class=\"lead\">{esc_desc}</p>\n\
      <nav class=\"actions\" aria-label=\"Primary links\">\n\
        <a class=\"btn btn-primary\" href=\"browser_app/index.html\">Start with browser_app</a>\n\
        <a class=\"btn\" href=\"{esc_repo_url}\">GitHub Repository</a>\n\
        <a class=\"btn\" href=\"sitemap.xml\">Sitemap</a>\n\
      </nav>\n\
    </header>\n\
    <main>\n\
      <ul class=\"grid\">\n\
{crate_cards_html}\n\
      </ul>\n\
    </main>\n\
    <footer>\n\
      Generated with <code>cargo doc --workspace --no-deps</code> for all {} Pure-Rust workspace crates.\n\
      <a href=\"{esc_repo_url}\">View source on GitHub</a>.\n\
    </footer>\n\
  </div>\n\
</body>\n\
</html>\n",
        crates.len()
    )
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
