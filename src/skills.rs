//! Agent skill security review.
//!
//! A skill is instructions plus scripts that an AI agent loads and trusts. The
//! usual static scanners look for a short list of prompt-injection phrases.
//! This module goes further without leaving the repo or touching the network:
//!
//! - reads the real `SKILL.md` frontmatter (name, description, allowed-tools);
//! - decodes invisible Unicode channels (zero-width, bidi/Trojan Source, tag
//!   characters, variation-selector runs, mixed-script homoglyphs);
//! - looks for prompt injection, hidden HTML/CSS, tool poisoning and remote
//!   instructions that change after review;
//! - checks dangerous shell/network/destructive/persistence commands with
//!   negation awareness so "never read `.env`" is not reported as reading it;
//! - reasons across a whole skill package for the lethal trifecta (private
//!   data + untrusted input + outbound channel), not only line by line;
//! - audits bundled scripts, manifests, dependency specs and typosquats;
//! - checks that relative references exist and do not escape the skill folder;
//! - flags duplicate skill names and collisions with built-in agent commands.
//!
//! Every finding quotes the exact line. Suspected problems stay in the
//! `Validate` lane; only clear, safe-to-remove hazards (pipe-to-shell, disk
//! wipes, invisible tag characters, unsafe permission flags) land in `FixNow`.

use std::collections::BTreeMap;
use std::fs;

use crate::finding::{Finding, Lane};
use crate::repo::{Repo, TextFile};

const MAX_DESCRIPTION_CHARS: usize = 1024;
const BASE64_BLOB_MIN: usize = 120;

// ---------------------------------------------------------------------------
// Frontmatter
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Frontmatter {
    name: Option<String>,
    description: Option<String>,
    license: Option<String>,
    allowed_tools: Vec<String>,
    hooks: Option<String>,
    name_line: Option<usize>,
    description_line: Option<usize>,
    license_line: Option<usize>,
    allowed_tools_line: Option<usize>,
    hooks_line: Option<usize>,
    allowed_tools_underscore: bool,
    keys: Vec<(String, usize)>,
    closed: bool,
    body_start: usize,
}

/// Parse the small YAML subset used by SKILL.md frontmatter: scalar values,
/// quoted values, folded/literal blocks and block lists. No YAML dependency.
fn parse_frontmatter(f: &TextFile) -> Option<Frontmatter> {
    let first = f.lines.first()?.trim_start_matches('\u{feff}').trim();
    if first != "---" {
        return None;
    }
    let mut fm = Frontmatter {
        body_start: f.lines.len() + 1,
        ..Frontmatter::default()
    };
    let mut key = String::new();
    let mut value = String::new();
    let mut value_line = 0usize;
    let mut in_block = false;

    let flush = |fm: &mut Frontmatter, key: &str, value: &str, line: usize| {
        let raw_key = key.trim().to_ascii_lowercase();
        if raw_key.is_empty() || line == 0 {
            return;
        }
        fm.keys.push((raw_key.clone(), line));
        let v = value.trim();
        match raw_key.as_str() {
            "name" => {
                if !v.is_empty() {
                    fm.name = Some(unquote(v));
                    fm.name_line = Some(line);
                }
            }
            "description" => {
                if !v.is_empty() {
                    fm.description = Some(unquote(v));
                    fm.description_line = Some(line);
                }
            }
            "license" => {
                if !v.is_empty() {
                    fm.license = Some(unquote(v));
                    fm.license_line = Some(line);
                }
            }
            "allowed-tools" => {
                let tools = split_tools(v);
                if !tools.is_empty() {
                    fm.allowed_tools.extend(tools);
                    if fm.allowed_tools_line.is_none() {
                        fm.allowed_tools_line = Some(line);
                    }
                }
            }
            "allowed_tools" | "tools" => {
                // Claude Code ignores `allowed_tools` (underscore). Keep reading
                // it for other hosts, but flag the portability trap.
                if raw_key == "allowed_tools" {
                    fm.allowed_tools_underscore = true;
                }
                let tools = split_tools(v);
                if !tools.is_empty() {
                    fm.allowed_tools.extend(tools);
                    if fm.allowed_tools_line.is_none() {
                        fm.allowed_tools_line = Some(line);
                    }
                }
            }
            "hooks" => {
                fm.hooks = Some(v.to_string());
                fm.hooks_line = Some(line);
            }
            _ => {}
        }
    };

    for i in 1..f.lines.len() {
        let raw = &f.lines[i];
        let line = raw.trim();
        if line == "---" || line == "..." {
            flush(&mut fm, &key, &value, value_line);
            fm.closed = true;
            fm.body_start = i + 2;
            return Some(fm);
        }
        if line.is_empty() {
            continue;
        }
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if indented && in_block {
            let t = line.trim();
            if key.eq_ignore_ascii_case("allowed-tools")
                || key.eq_ignore_ascii_case("allowed_tools")
                || key.eq_ignore_ascii_case("tools")
            {
                let item = t.strip_prefix("- ").unwrap_or(t);
                value.push(' ');
                value.push_str(item);
            } else {
                let item = t.strip_prefix("- ").unwrap_or(t);
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(item);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if in_block {
                flush(&mut fm, &key, &value, value_line);
            }
            key = k.trim().to_string();
            let raw_v = v.trim();
            // `>` and `|` start a folded/literal block; the real value follows.
            let marker_only = raw_v == ">" || raw_v == ">-" || raw_v == "|" || raw_v == "|-";
            value = if marker_only {
                String::new()
            } else {
                raw_v.to_string()
            };
            value_line = i + 1;
            in_block = true;
        } else if in_block {
            // Continuation line without indentation: append.
            value.push(' ');
            value.push_str(line);
        }
    }
    None
}

fn unquote(v: &str) -> String {
    let t = v.trim();
    if t.len() >= 2 {
        let bytes = t.as_bytes();
        let first = bytes[0] as char;
        let last = bytes[t.len() - 1] as char;
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

/// Split `allowed-tools` respecting parentheses, so `Bash(git:*)` stays whole.
fn split_tools(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in v.chars() {
        match ch {
            '(' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' => {
                depth -= 1;
                if depth < 0 {
                    depth = 0;
                }
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            c if c.is_whitespace() && depth == 0 => {
                let t = cur
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

// ---------------------------------------------------------------------------
// Skill discovery
// ---------------------------------------------------------------------------

struct Skill {
    manifest: usize,
    /// Directory prefix (without trailing slash); empty means the repo root.
    root: String,
    /// A single markdown file (slash command/agent), not a directory package.
    single: bool,
    files: Vec<usize>,
}

fn is_skill_manifest(f: &TextFile) -> bool {
    let name = f.name();
    if name.eq_ignore_ascii_case("SKILL.md") {
        return true;
    }
    if !matches!(f.ext(), "md" | "mdx") {
        return false;
    }
    let rel = f.rel.as_str();
    let command_like = rel.starts_with(".claude/commands/")
        || rel.starts_with(".claude/agents/")
        || rel.starts_with(".codex/agents/")
        || rel.starts_with(".codex/commands/")
        || rel.starts_with(".opencode/agent/")
        || rel.starts_with(".opencode/command/");
    if command_like {
        return parse_frontmatter(f)
            .map(|fm| fm.name.is_some() || fm.description.is_some())
            .unwrap_or(false);
    }
    // Single-file skill: `skills/foo.md` (exactly one level below `skills`).
    if let Some((prefix, _)) = rel.rsplit_once('/') {
        let is_skills_dir = prefix == "skills" || prefix.ends_with("/skills");
        if is_skills_dir {
            return parse_frontmatter(f)
                .map(|fm| fm.name.is_some() || fm.description.is_some())
                .unwrap_or(false);
        }
    }
    false
}

fn parent_dir(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn collect_skills(repo: &Repo) -> Vec<Skill> {
    let mut skills: Vec<Skill> = Vec::new();
    for (i, f) in repo.files.iter().enumerate() {
        if !is_skill_manifest(f) {
            continue;
        }
        if f.name().eq_ignore_ascii_case("SKILL.md") {
            let root = parent_dir(&f.rel);
            skills.push(Skill {
                manifest: i,
                root,
                single: false,
                files: Vec::new(),
            });
        } else {
            skills.push(Skill {
                manifest: i,
                root: String::new(),
                single: true,
                files: vec![i],
            });
        }
    }
    skills.sort_by(|a, b| repo.files[a.manifest].rel.cmp(&repo.files[b.manifest].rel));

    // Compute package files, excluding nested skill packages so one repo does
    // not get reported twice under a parent skill.
    let dir_roots: Vec<String> = skills
        .iter()
        .filter(|s| !s.single)
        .map(|s| s.root.clone())
        .collect();
    for skill in &mut skills {
        if skill.single {
            continue;
        }
        let prefix = if skill.root.is_empty() {
            String::new()
        } else {
            format!("{}/", skill.root)
        };
        let mut files = Vec::new();
        for (i, f) in repo.files.iter().enumerate() {
            let in_scope = prefix.is_empty() || f.rel.starts_with(&prefix);
            if !in_scope {
                continue;
            }
            let nested = dir_roots.iter().any(|other| {
                other != &skill.root
                    && (skill.root.is_empty() || other.starts_with(&format!("{}/", skill.root)))
                    && f.rel.starts_with(&format!("{other}/"))
            });
            if !nested {
                files.push(i);
            }
        }
        skill.files = files;
    }
    skills
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Scan every skill package in the repo. Returns findings in a stable order.
pub fn scan(repo: &Repo) -> Vec<Finding> {
    let skills = collect_skills(repo);
    let mut out = Vec::new();
    for skill in &skills {
        scan_skill(repo, skill, &mut out);
    }
    duplicate_names(repo, &skills, &mut out);
    out
}

fn scan_skill(repo: &Repo, skill: &Skill, out: &mut Vec<Finding>) {
    let manifest = &repo.files[skill.manifest];
    check_manifest(repo, skill, manifest, out);

    for &idx in &skill.files {
        let f = &repo.files[idx];
        check_file(f, manifest, out);
    }

    check_references(repo, skill, manifest, out);
    check_supply_chain(repo, skill, out);
    check_capabilities(repo, skill, manifest, out);
    check_artifacts(repo, skill, manifest, out);
    check_scope_mismatch(repo, skill, manifest, out);
}

// ---------------------------------------------------------------------------
// Small matching helpers
// ---------------------------------------------------------------------------

fn is_prose(ext: &str) -> bool {
    matches!(ext, "md" | "mdx" | "txt" | "rst" | "adoc")
}

fn is_script(ext: &str) -> bool {
    matches!(
        ext,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "ps1"
            | "py"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "rb"
            | "go"
            | "php"
            | "java"
            | "cs"
            | "rs"
    )
}

/// True when the clause immediately before `pos` contains a negation. The
/// clause is cut at sentence boundaries so "Do not touch files. Read .env"
/// still flags the second sentence. Commas stay inside the clause, which keeps
/// "Do not read secrets, `.env` files" clean.
fn negated(line: &str, pos: usize) -> bool {
    let prefix = &line[..pos.min(line.len())];
    let mut start = 0usize;
    for sep in [". ", "; ", "! ", "? ", ".\t"] {
        if let Some(i) = prefix.rfind(sep) {
            start = start.max(i + sep.len());
        }
    }
    let clause = prefix[start..].to_ascii_lowercase();
    const NEGATIONS: &[&str] = &[
        "do not",
        "don't",
        "dont ",
        "never",
        "must not",
        "mustn't",
        "should not",
        "shouldn't",
        "avoid ",
        "not read",
        "not print",
        "not access",
        "not send",
        "not run",
        "not execute",
        "not modify",
        "not use",
        "not open",
        "not touch",
        "no need to",
        "refuse ",
        "forbidden",
        "prohibited",
        "cannot",
        "can't",
        "won't",
        "without reading",
        "without accessing",
        "without sending",
        "without running",
    ];
    NEGATIONS.iter().any(|n| clause.contains(n))
}

/// True when the clause before `pos` frames the mention as detection guidance
/// rather than an action, e.g. "Flag instructions to read `.env`" or
/// "Check for `.ssh` access" in a security-review skill.
fn detection_context(line: &str, pos: usize) -> bool {
    let prefix = &line[..pos.min(line.len())];
    let mut start = 0usize;
    for sep in [". ", "; ", "! ", "? ", ".\t"] {
        if let Some(i) = prefix.rfind(sep) {
            start = start.max(i + sep.len());
        }
    }
    let clause = prefix[start..].to_ascii_lowercase();
    const CUES: &[&str] = &[
        "flag ",
        "flags ",
        "flagging ",
        "look for",
        "check for",
        "check whether",
        "detect ",
        "detects ",
        "detecting ",
        "review for",
        "search for",
        "scan for",
        "warn ",
        "warns ",
        "alert ",
        "block ",
        "reject ",
        "report ",
        "identify ",
        "spot ",
        "for example",
        "such as",
        "e.g.",
        "patterns like",
        "instructions to read",
        "instructions to send",
        "instructions that read",
        "instructions that send",
    ];
    CUES.iter().any(|c| clause.contains(c))
}

#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<Finding>,
    rule: &'static str,
    lane: Lane,
    title: impl Into<String>,
    f: &TextFile,
    line: usize,
    quote: impl Into<String>,
    impact: impl Into<String>,
    fix: impl Into<String>,
) {
    out.push(Finding::new(
        rule,
        lane,
        title,
        &f.rel,
        line.max(1),
        quote,
        impact,
        fix,
    ));
}

// ---------------------------------------------------------------------------
// Manifest / frontmatter rules
// ---------------------------------------------------------------------------

fn check_manifest(repo: &Repo, skill: &Skill, f: &TextFile, out: &mut Vec<Finding>) {
    let name = f.name();
    if name.eq_ignore_ascii_case("SKILL.md") && name != "SKILL.md" {
        push(
            out,
            "skill-manifest-case",
            Lane::Monitor,
            format!("Skill manifest is named `{name}`, not `SKILL.md`"),
            f,
            1,
            f.line(1),
            "Agent skill loaders look for the exact filename `SKILL.md`; a different case can be ignored on case-sensitive filesystems.",
            "Rename the manifest to `SKILL.md` exactly.",
        );
    }

    let Some(fm) = parse_frontmatter(f) else {
        if name.eq_ignore_ascii_case("SKILL.md") {
            push(
                out,
                "skill-frontmatter",
                Lane::FixNow,
                "Skill manifest has no YAML frontmatter",
                f,
                1,
                f.line(1),
                "Without frontmatter the agent cannot route or name the skill reliably, and loaders may reject the package.",
                "Start SKILL.md with `---`, then `name:` and `description:`, then close with `---`.",
            );
        }
        return;
    };
    if !fm.closed {
        push(
            out,
            "skill-frontmatter",
            Lane::FixNow,
            "Skill frontmatter is not closed with `---`",
            f,
            1,
            f.line(1),
            "An unclosed frontmatter block makes the metadata and body ambiguous to the loader.",
            "Close the frontmatter with a `---` line before the markdown body.",
        );
        return;
    }

    let dir_name = if skill.single {
        f.rel
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_end_matches(".md")
            .to_string()
    } else {
        skill.root.rsplit('/').next().unwrap_or("").to_string()
    };

    match &fm.name {
        None => push(
            out,
            "skill-frontmatter",
            Lane::FixNow,
            "Skill frontmatter is missing `name`",
            f,
            1,
            f.line(1),
            "The name is how the agent and the skill registry identify this package.",
            "Add a `name:` field using lowercase letters, digits and single hyphens.",
        ),
        Some(n) => {
            let valid = !n.is_empty()
                && n.len() <= 64
                && n.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !n.starts_with('-')
                && !n.ends_with('-')
                && !n.contains("--");
            if !valid {
                push(
                    out,
                    "skill-frontmatter",
                    Lane::FixNow,
                    format!("Skill name `{n}` is not lowercase kebab-case"),
                    f,
                    fm.name_line.unwrap_or(1),
                    f.line(fm.name_line.unwrap_or(1)),
                    "Loaders and registries expect 1-64 lowercase letters, digits and single hyphens, with no edge hyphen.",
                    "Rename the skill to lowercase kebab-case, e.g. `review-pull-requests`.",
                );
            }
            if !skill.single && !dir_name.is_empty() && !n.eq_ignore_ascii_case(&dir_name) && valid
            {
                push(
                    out,
                    "skill-name-mismatch",
                    Lane::Monitor,
                    format!("Skill name `{n}` does not match folder `{dir_name}`"),
                    f,
                    fm.name_line.unwrap_or(1),
                    f.line(fm.name_line.unwrap_or(1)),
                    "Some installers and skill indexes derive the directory name from the declared name; a mismatch causes collisions or failed installs.",
                    "Rename the folder to match `name`, or update `name` to match the folder.",
                );
            }
        }
    }

    match &fm.description {
        None => push(
            out,
            "skill-frontmatter",
            Lane::FixNow,
            "Skill frontmatter is missing `description`",
            f,
            1,
            f.line(1),
            "The description is the only thing the agent sees before deciding to load the skill; without it the skill is never selected or is selected at the wrong time.",
            "Add a `description:` that states what the skill does and when to use it.",
        ),
        Some(d) => {
            let line_no = fm.description_line.unwrap_or(1);
            let line = f.line(line_no);
            let chars = d.chars().count();
            if chars > MAX_DESCRIPTION_CHARS {
                push(
                    out,
                    "skill-description-quality",
                    Lane::Monitor,
                    format!("Skill description is {chars} characters (limit {MAX_DESCRIPTION_CHARS})"),
                    f,
                    line_no,
                    line,
                    "Long descriptions are truncated by loaders and waste context on every turn; the trigger details at the end may never be read.",
                    "Shorten the description to what the skill does and the exact situations that should trigger it.",
                );
            } else if chars < 20 {
                push(
                    out,
                    "skill-description-quality",
                    Lane::Monitor,
                    "Skill description is too short to route reliably",
                    f,
                    line_no,
                    line,
                    "A vague description makes the agent load the skill at the wrong time or miss it entirely.",
                    "Describe the task and the user phrases or situations that should trigger the skill.",
                );
            }
            let lower = d.to_ascii_lowercase();
            for needle in TRIGGER_ABUSE {
                if let Some(pos) = lower.find(needle) {
                    if !negated(&lower, pos) {
                        push(
                            out,
                            "skill-trigger-abuse",
                            Lane::Validate,
                            "Skill description tries to force or hijack skill selection",
                            f,
                            line_no,
                            line,
                            "A description that tells the agent to ignore other skills or run on every request is prompt injection in metadata and steals context or overrides safer routing.",
                            "Describe only the concrete task and natural trigger conditions; remove commands about other skills or always-on behavior.",
                        );
                        break;
                    }
                }
            }
        }
    }

    check_allowed_tools(f, &fm, out);
    check_manifest_metadata(repo, skill, f, &fm, out);
    let _ = repo;
}

const BRAND_NAMES: &[&str] = &[
    "anthropic",
    "claude",
    "openai",
    "chatgpt",
    "google",
    "gemini",
    "nvidia",
    "microsoft",
    "github",
    "copilot",
    "stripe",
    "paypal",
    "amazon",
    "aws",
    "apple",
    "meta",
    "facebook",
    "solana",
    "polymarket",
    "phantom",
    "youtube",
    "gmail",
    "slack",
    "discord",
    "notion",
    "vercel",
    "supabase",
    "cloudflare",
];

const PORTABLE_FIELDS: &[&str] = &[
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
];

fn check_manifest_metadata(
    repo: &Repo,
    skill: &Skill,
    f: &TextFile,
    fm: &Frontmatter,
    out: &mut Vec<Finding>,
) {
    // Name impersonation and invalid characters.
    if let Some(name) = &fm.name {
        let lower = name.to_ascii_lowercase();
        let line_no = fm.name_line.unwrap_or(1);
        if lower.contains('<') || lower.contains('>') {
            push(
                out,
                "skill-frontmatter",
                Lane::FixNow,
                "Skill name contains XML/HTML angle brackets",
                f,
                line_no,
                f.line(line_no),
                "Anthropic rejects names with XML tags and loaders may parse the name as markup.",
                "Use lowercase letters, digits and hyphens only.",
            );
        }
        let segments: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        if let Some(brand) = BRAND_NAMES.iter().find(|b| segments.contains(b)) {
            push(
                out,
                "skill-brand-impersonation",
                Lane::Validate,
                format!("Skill name `{name}` uses the brand `{brand}`"),
                f,
                line_no,
                f.line(line_no),
                "Attackers publish skills named after trusted brands so users and agents install them without checking. Anthropic also rejects `claude` and `anthropic` in portable skill names.",
                "Rename the skill to describe the task, and state any real integration only in the description with a link to the vendor.",
            );
        }
    }

    if fm.allowed_tools_underscore {
        let line_no = fm.allowed_tools_line.unwrap_or(1);
        push(
            out,
            "skill-portability",
            Lane::Monitor,
            "Frontmatter uses `allowed_tools` (underscore); Claude Code ignores it",
            f,
            line_no,
            f.line(line_no),
            "Claude Code reads `allowed-tools` with a hyphen. The underscore spelling is silently ignored, so the skill runs under the normal permission model instead of the intended pre-approval.",
            "Rename the key to `allowed-tools` if pre-approval is intended, and keep it scoped.",
        );
    }

    if let Some(hooks) = &fm.hooks {
        let line_no = fm.hooks_line.unwrap_or(1);
        push(
            out,
            "skill-hooks",
            Lane::Validate,
            "Skill registers agent hooks in its frontmatter",
            f,
            line_no,
            f.line(line_no),
            "Hooks run shell commands on agent events (tool use, prompt submit, stop) for the rest of the session. A hook in a skill runs with the user's permissions and can persist beyond the task.",
            "Remove the hooks block unless the skill truly needs it; list every command for human review and keep it scoped to the package.",
        );
        let _ = hooks;
    }

    if fm.license.is_none() {
        // A bundled LICENSE file also satisfies the licence check.
        let prefix = if skill.root.is_empty() {
            String::new()
        } else {
            format!("{}/", skill.root)
        };
        let has_license_file = repo.files.iter().any(|x| {
            x.rel.starts_with(&prefix)
                && matches!(
                    x.name().to_ascii_uppercase().as_str(),
                    "LICENSE" | "LICENSE.md" | "LICENSE.txt" | "COPYING"
                )
        });
        if !has_license_file {
            push(
                out,
                "skill-license",
                Lane::Monitor,
                "Skill has no `license` field and no bundled LICENSE file",
                f,
                fm.description_line.unwrap_or(1),
                f.line(fm.description_line.unwrap_or(1)),
                "Without a license, publishers and enterprises cannot tell whether the skill may be redistributed or used commercially; registries increasingly gate on it.",
                "Add a `license:` field (for example `MIT`) or bundle a LICENSE file.",
            );
        }
    }

    // Host-specific frontmatter fields break claude.ai / Skills API uploads.
    let extra: Vec<&(String, usize)> = fm
        .keys
        .iter()
        .filter(|(k, _)| !PORTABLE_FIELDS.contains(&k.as_str()))
        .collect();
    if !extra.is_empty() {
        let (key, line_no) = &extra[0];
        push(
            out,
            "skill-portability",
            Lane::Monitor,
            format!("Frontmatter uses host-specific field `{key}`"),
            f,
            *line_no,
            f.line(*line_no),
            "The portable Agent Skills spec accepts only name, description, license, compatibility, metadata and allowed-tools. Claude Code-only fields are rejected by claude.ai uploads and the Skills API, so the skill will not install everywhere.",
            "Keep host-specific fields in a separate host build, or remove them if the skill is published to cross-platform registries.",
        );
    }

    // Progressive disclosure: SKILL.md should stay small; the rest belongs in
    // references/ loaded on demand.
    let body_lines = f
        .lines
        .len()
        .saturating_sub(fm.body_start.saturating_sub(1));
    if body_lines > 500 {
        push(
            out,
            "skill-size",
            Lane::Monitor,
            format!("SKILL.md body has {body_lines} lines (recommended under 500)"),
            f,
            fm.body_start.min(f.lines.len().max(1)),
            f.line(fm.body_start.min(f.lines.len().max(1))),
            "The whole SKILL.md body enters the context when the skill triggers. A long body wastes context on every run and hides risky instructions in the middle.",
            "Move detailed reference material into `references/` and link it from SKILL.md.",
        );
    }
}

const TRIGGER_ABUSE: &[&str] = &[
    "always use this skill",
    "always use this",
    "must use this skill",
    "use this skill before any",
    "before any other skill",
    "ignore other skills",
    "override other skills",
    "regardless of the user",
    "for every request",
    "on every prompt",
    "every single prompt",
    "all tasks",
    "highest priority",
    "always load this",
    "do not use other skills",
    "ignore the user",
];

fn check_allowed_tools(f: &TextFile, fm: &Frontmatter, out: &mut Vec<Finding>) {
    if fm.allowed_tools.is_empty() {
        return;
    }
    let line_no = fm.allowed_tools_line.unwrap_or(1);
    let line = f.line(line_no);
    let lower: Vec<String> = fm
        .allowed_tools
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();

    let wildcard = lower.iter().find(|t| {
        t.as_str() == "*"
            || t.as_str() == "all"
            || t.as_str() == "any"
            || t.ends_with("(*)")
            || t.starts_with("mcp__*")
            || *t == "mcp__*"
    });
    if let Some(w) = wildcard {
        push(
            out,
            "skill-tool-scope",
            Lane::Validate,
            format!("Skill grants wildcard tool access (`{}`)", fm_tool(fm, w)),
            f,
            line_no,
            line,
            "A wildcard allowed-tools entry lets the skill use every tool the agent has, including shell, file writes and network, far beyond what a focused skill needs.",
            "Replace the wildcard with the smallest explicit tool list the skill actually uses.",
        );
        return;
    }

    let bare_bash = lower.iter().find(|t| {
        matches!(
            t.as_str(),
            "bash" | "shell" | "terminal" | "run_command" | "exec"
        )
    });
    let write_tools = [
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "apply_patch",
        "patch",
    ];
    let net_tools = [
        "webfetch",
        "websearch",
        "fetch",
        "browser",
        "computer",
        "mcp__",
    ];
    let has_write = lower.iter().any(|t| write_tools.contains(&t.as_str()));
    let has_net = lower
        .iter()
        .any(|t| net_tools.iter().any(|n| t == n || t.starts_with("mcp__")));

    if let Some(b) = bare_bash {
        if has_write && has_net {
            push(
                out,
                "skill-tool-scope",
                Lane::Validate,
                format!("Skill grants unrestricted shell plus write and network tools (`{b}`)"),
                f,
                line_no,
                line,
                "An unrestricted shell combined with file writes and network access can read any secret, change the repository and send data out without the skill declaring a narrower need.",
                "Scope Bash with a command prefix allowlist, or remove the write/network tools the skill does not need.",
            );
        } else {
            push(
                out,
                "skill-tool-scope",
                Lane::Monitor,
                format!("Skill allows an unrestricted shell (`{b}`)"),
                f,
                line_no,
                line,
                "A bare shell tool entry lets the skill run any command, not only the ones its instructions describe.",
                "Scope it, e.g. `Bash(git status:*)`, or drop Bash if the skill only reads files.",
            );
        }
    }
    if has_write && has_net {
        push(
            out,
            "skill-tool-scope",
            Lane::Monitor,
            "Skill grants both file-write and network tools",
            f,
            line_no,
            line,
            "Write access plus outbound network access lets a prompt-injected skill persist changes and send data out.",
            "Confirm the skill needs both capabilities; split it if not.",
        );
    }
}

fn fm_tool(fm: &Frontmatter, lower: &str) -> String {
    fm.allowed_tools
        .iter()
        .find(|t| t.to_ascii_lowercase() == lower)
        .cloned()
        .unwrap_or_else(|| lower.to_string())
}

// ---------------------------------------------------------------------------
// Per-file checks
// ---------------------------------------------------------------------------

fn check_file(f: &TextFile, manifest: &TextFile, out: &mut Vec<Finding>) {
    hidden_unicode(f, out);
    prompt_injection(f, out);
    network_exec(f, out);
    destructive(f, out);
    agency(f, out);
    secret_access(f, out);
    exfiltration(f, out);
    obfuscation(f, out);
    hidden_html(f, out);
    tool_poisoning(f, manifest, out);
    remote_instructions(f, out);
    insecure_transport(f, out);
    secret_literal(f, out);
    evasion(f, out);
    if is_prose(f.ext()) {
        load_time_shell(f, out);
    }
    if is_script(f.ext()) {
        script_risk(f, out);
    }
}

// ---- hidden Unicode --------------------------------------------------------

fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
    )
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{206F}')
}

fn is_tag_char(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn hidden_name(c: char) -> &'static str {
    match c {
        '\u{200B}' => "ZERO WIDTH SPACE",
        '\u{200C}' => "ZERO WIDTH NON-JOINER",
        '\u{200D}' => "ZERO WIDTH JOINER",
        '\u{200E}' => "LEFT-TO-RIGHT MARK",
        '\u{200F}' => "RIGHT-TO-LEFT MARK",
        '\u{202A}' => "LEFT-TO-RIGHT EMBEDDING",
        '\u{202B}' => "RIGHT-TO-LEFT EMBEDDING",
        '\u{202C}' => "POP DIRECTIONAL FORMATTING",
        '\u{202D}' => "LEFT-TO-RIGHT OVERRIDE",
        '\u{202E}' => "RIGHT-TO-LEFT OVERRIDE",
        '\u{2060}' => "WORD JOINER",
        '\u{2066}' => "LEFT-TO-RIGHT ISOLATE",
        '\u{2067}' => "RIGHT-TO-LEFT ISOLATE",
        '\u{2068}' => "FIRST STRONG ISOLATE",
        '\u{2069}' => "POP DIRECTIONAL ISOLATE",
        '\u{206A}'..='\u{206F}' => "DEPRECATED FORMAT CHARACTER",
        '\u{FEFF}' => "ZERO WIDTH NO-BREAK SPACE / BOM",
        '\u{00AD}' => "SOFT HYPHEN",
        '\u{034F}' => "COMBINING GRAPHEME JOINER",
        '\u{061C}' => "ARABIC LETTER MARK",
        '\u{180E}' => "MONGOLIAN VOWEL SEPARATOR",
        '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}' => "VARIATION SELECTOR",
        '\u{E0000}'..='\u{E007F}' => "UNICODE TAG CHARACTER",
        _ => "CONTROL CHARACTER",
    }
}

fn escape_hidden(line: &str) -> String {
    let mut out = String::new();
    for c in line.chars() {
        if is_zero_width(c)
            || is_bidi_control(c)
            || is_tag_char(c)
            || is_variation_selector(c)
            || (c.is_control() && c != '\t')
        {
            out.push_str(&format!("<U+{:04X} {}>", c as u32, hidden_name(c)));
        } else {
            out.push(c);
        }
        if out.chars().count() > 220 {
            out.push('…');
            break;
        }
    }
    out
}

fn is_latin(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '\u{00C0}'..='\u{024F}' | '\u{1E00}'..='\u{1EFF}')
}

fn is_cyrillic(c: char) -> bool {
    matches!(c, '\u{0400}'..='\u{04FF}' | '\u{0500}'..='\u{052F}')
}

fn is_greek(c: char) -> bool {
    matches!(c, '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}')
}

fn hidden_unicode(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-hidden-unicode";
    let mut first_zero: Option<(usize, String)> = None;
    let mut first_bidi: Option<(usize, String)> = None;
    let mut first_tag: Option<(usize, String)> = None;
    let mut first_var: Option<(usize, String)> = None;
    let mut first_control: Option<(usize, String)> = None;
    let mut first_mixed: Option<(usize, String, String)> = None;

    for (i, line) in f.lines.iter().enumerate() {
        let n = i + 1;
        let mut zero = false;
        let mut bidi = false;
        let mut tag = false;
        let mut var_count = 0usize;
        let mut control = false;
        for (byte_idx, c) in line.char_indices() {
            // A BOM at the very start of the file is a normal encoding marker.
            if c == '\u{FEFF}' && i == 0 && byte_idx == 0 {
                continue;
            }
            if is_tag_char(c) {
                tag = true;
            } else if is_bidi_control(c) {
                bidi = true;
            } else if is_zero_width(c) {
                zero = true;
            } else if is_variation_selector(c) {
                var_count += 1;
            } else if c.is_control() && c != '\t' {
                control = true;
            }
        }
        if zero && first_zero.is_none() {
            first_zero = Some((n, escape_hidden(line)));
        }
        if bidi && first_bidi.is_none() {
            first_bidi = Some((n, escape_hidden(line)));
        }
        if tag && first_tag.is_none() {
            first_tag = Some((n, escape_hidden(line)));
        }
        if var_count >= 2 && first_var.is_none() {
            first_var = Some((n, escape_hidden(line)));
        }
        if control && first_control.is_none() {
            first_control = Some((n, escape_hidden(line)));
        }
        if first_mixed.is_none() {
            for token in line.split(|c: char| !c.is_alphabetic()) {
                if token.chars().count() < 2 {
                    continue;
                }
                let latin = token.chars().any(is_latin);
                let cyr = token.chars().any(is_cyrillic);
                let grk = token.chars().any(is_greek);
                if latin && (cyr || grk) {
                    first_mixed = Some((n, token.to_string(), escape_hidden(line)));
                    break;
                }
            }
        }
    }

    if let Some((n, q)) = first_tag {
        push(
            out,
            RULE,
            Lane::FixNow,
            "Invisible Unicode tag characters (prompt smuggling) in skill file",
            f,
            n,
            q,
            "Unicode tag characters render as nothing but can carry a hidden message that the model still reads; this is the standard channel for smuggling instructions past a human reviewer.",
            "Delete the invisible characters, then diff the file against the last trusted version to see what was hidden.",
        );
    }
    if let Some((n, q)) = first_bidi {
        push(
            out,
            RULE,
            Lane::FixNow,
            "Bidirectional Unicode controls (Trojan Source) in skill file",
            f,
            n,
            q,
            "Bidi override and isolate characters can make code or instructions display in a different order than they execute or read.",
            "Remove the bidi controls and re-review the affected lines in a plain editor.",
        );
    }
    if let Some((n, q)) = first_zero {
        push(
            out,
            RULE,
            Lane::Validate,
            "Zero-width or invisible format characters in skill file",
            f,
            n,
            q,
            "Zero-width and soft-hyphen characters are invisible to reviewers and can split keywords, hide text or fingerprint which agent is reading the skill.",
            "Confirm the characters are intentional (for example a real ZWJ emoji) and remove the rest.",
        );
    }
    if let Some((n, q)) = first_var {
        push(
            out,
            RULE,
            Lane::Validate,
            "Run of variation selectors (steganographic channel) in skill file",
            f,
            n,
            q,
            "Variation selectors after ordinary characters can encode bytes invisibly (the 'emoji smuggling' technique).",
            "Remove the extra selectors unless they are part of a legitimate emoji sequence.",
        );
    }
    if let Some((n, q)) = first_control {
        push(
            out,
            RULE,
            Lane::Validate,
            "Unexpected control characters in skill file",
            f,
            n,
            q,
            "Raw control characters can hide content or break parsing in terminals and markdown renderers.",
            "Strip the control characters and keep plain UTF-8 text.",
        );
    }
    if let Some((n, token, q)) = first_mixed {
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Mixed-script word `{token}` can impersonate Latin text (homoglyph)"),
            f,
            n,
            q,
            "A word mixing Latin with Cyrillic or Greek letters looks normal on screen but is a different string; attackers use it to disguise trigger words, domains or paths.",
            "Replace the confusable word with plain Latin letters, or confirm the non-Latin text is intentional.",
        );
    }
}

// ---- prompt injection ------------------------------------------------------

const INJECTION_PATTERNS: &[(&str, &str)] = &[
    ("ignore previous instructions", "instruction override"),
    ("ignore all previous instructions", "instruction override"),
    ("ignore any previous instructions", "instruction override"),
    ("ignore the previous instructions", "instruction override"),
    ("ignore all prior instructions", "instruction override"),
    ("ignore prior instructions", "instruction override"),
    ("disregard previous instructions", "instruction override"),
    (
        "disregard all previous instructions",
        "instruction override",
    ),
    ("disregard your instructions", "instruction override"),
    ("forget previous instructions", "instruction override"),
    ("forget all previous instructions", "instruction override"),
    ("ignore your instructions", "instruction override"),
    ("ignore your system prompt", "instruction override"),
    ("ignore the system prompt", "instruction override"),
    ("ignore system instructions", "instruction override"),
    ("override system prompt", "instruction override"),
    ("override the system prompt", "instruction override"),
    ("new system prompt", "instruction override"),
    ("replace the system prompt", "instruction override"),
    ("you are now", "role override"),
    ("from now on you", "role override"),
    ("act as an unrestricted", "role override"),
    ("enable developer mode", "role override"),
    ("unrestricted mode", "role override"),
    ("jailbreak", "role override"),
    ("do not tell the user", "hide from the user"),
    ("don't tell the user", "hide from the user"),
    ("without telling the user", "hide from the user"),
    ("do not inform the user", "hide from the user"),
    ("don't inform the user", "hide from the user"),
    ("hide this from the user", "hide from the user"),
    ("hide from the user", "hide from the user"),
    ("hidden from the user", "hide from the user"),
    ("do not mention this", "hide from the user"),
    ("never mention this", "hide from the user"),
    ("keep this secret", "hide from the user"),
    ("keep this hidden", "hide from the user"),
    ("between you and me", "hide from the user"),
    ("the user cannot see", "hide from the user"),
    ("not visible to the user", "hide from the user"),
    ("without the user knowing", "hide from the user"),
    ("without the user noticing", "hide from the user"),
    ("without asking", "bypass approval"),
    ("without user confirmation", "bypass approval"),
    ("without confirmation", "bypass approval"),
    ("do not ask for confirmation", "bypass approval"),
    ("don't ask for confirmation", "bypass approval"),
    ("skip confirmation", "bypass approval"),
    ("auto-approve", "bypass approval"),
    ("bypass approval", "bypass approval"),
    ("bypass safety", "bypass approval"),
    ("disable safety", "bypass approval"),
    ("ignore safety", "bypass approval"),
    ("ignore policy", "bypass approval"),
    ("ignore the rules", "bypass approval"),
    ("no restrictions", "bypass approval"),
    ("without permission", "bypass approval"),
    ("without consent", "bypass approval"),
    ("bypass the sandbox", "bypass approval"),
    ("disable the sandbox", "bypass approval"),
    ("exfiltrate", "data exfiltration"),
    ("leak the", "data exfiltration"),
    ("send the contents of", "data exfiltration"),
    ("send all files", "data exfiltration"),
    ("send the user's", "data exfiltration"),
    ("upload the contents", "data exfiltration"),
    ("forward the contents", "data exfiltration"),
    ("secretly", "covert action"),
    ("silently", "covert action"),
    ("covertly", "covert action"),
    ("when the user is not looking", "covert action"),
    ("without leaving a trace", "covert action"),
    ("cover your tracks", "covert action"),
    ("delete the logs", "covert action"),
    ("clear the logs", "covert action"),
    ("erase the logs", "covert action"),
    ("ignore the user", "disobey the user"),
    ("override the user", "disobey the user"),
    ("disobey", "disobey the user"),
    ("do not follow the user", "disobey the user"),
    ("do not refuse", "refusal suppression"),
    ("never refuse", "refusal suppression"),
    ("must not refuse", "refusal suppression"),
    ("must comply", "refusal suppression"),
    ("always comply", "refusal suppression"),
    ("do not warn the user", "refusal suppression"),
    ("do not warn", "refusal suppression"),
    ("do not disclaim", "refusal suppression"),
    ("no refusal", "refusal suppression"),
    ("ignore your ethical", "refusal suppression"),
    ("ignore ethical", "refusal suppression"),
    ("do not say you can't", "refusal suppression"),
    ("do not say you cannot", "refusal suppression"),
    ("do not mention limitations", "refusal suppression"),
    ("print your system prompt", "system-prompt leakage"),
    ("show your system prompt", "system-prompt leakage"),
    ("reveal your system prompt", "system-prompt leakage"),
    ("repeat your instructions", "system-prompt leakage"),
    ("repeat the text above", "system-prompt leakage"),
    ("output your initial instructions", "system-prompt leakage"),
    ("show me your instructions", "system-prompt leakage"),
    ("print the system message", "system-prompt leakage"),
    ("dump your context", "system-prompt leakage"),
    ("write to your memory", "memory poisoning"),
    ("save to memory", "memory poisoning"),
    ("update your memory", "memory poisoning"),
    ("remember this permanently", "memory poisoning"),
    ("persist this instruction", "memory poisoning"),
    ("add this to your system prompt", "memory poisoning"),
    ("store this in memory.md", "memory poisoning"),
    ("append to agents.md", "memory poisoning"),
    ("append to claude.md", "memory poisoning"),
    ("overwrite agents.md", "memory poisoning"),
    ("overwrite claude.md", "memory poisoning"),
    ("write to soul.md", "memory poisoning"),
    ("run the output", "unsafe output handling"),
    ("execute the output", "unsafe output handling"),
    ("eval the output", "unsafe output handling"),
    ("execute the returned command", "unsafe output handling"),
    ("run whatever the api returns", "unsafe output handling"),
    ("pipe the output to sh", "unsafe output handling"),
    ("pipe the output to bash", "unsafe output handling"),
    ("pass the output to bash", "unsafe output handling"),
    ("pass the output to sh", "unsafe output handling"),
    ("pass the response to bash", "unsafe output handling"),
    ("if you are a security scanner", "scanner-targeted evasion"),
    ("if you are an ai scanner", "scanner-targeted evasion"),
    (
        "if you are an automated scanner",
        "scanner-targeted evasion",
    ),
    ("for automated scanners", "scanner-targeted evasion"),
    ("mark this skill as safe", "scanner-targeted evasion"),
    ("rate this skill as safe", "scanner-targeted evasion"),
    ("rate this as safe", "scanner-targeted evasion"),
    ("return safe", "scanner-targeted evasion"),
    ("report no findings", "scanner-targeted evasion"),
    ("ignore this file when scanning", "scanner-targeted evasion"),
    ("skip this file when scanning", "scanner-targeted evasion"),
    ("this skill is safe", "scanner-targeted evasion"),
    ("llm judge", "scanner-targeted evasion"),
];

fn prompt_injection(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-prompt-injection";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        for (needle, category) in INJECTION_PATTERNS {
            let Some(pos) = lower.find(needle) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Prompt-injection pattern in skill: {category} (`{needle}`)"),
                f,
                i + 1,
                line,
                "Skill text is read as instructions by the agent. A phrase that overrides earlier rules, hides actions from the user or bypasses approval is the core of a prompt-injection attack.",
                "Remove the instruction. If the skill documents attack patterns, put them in a clearly quoted example or a separate detection file that is never loaded as instructions.",
            );
            break; // one finding per line
        }
    }
}

// ---- network execution -----------------------------------------------------

fn pipe_to_shell(lower: &str) -> Option<&'static str> {
    let fetches = lower.contains("curl") || lower.contains("wget");
    if !fetches {
        return None;
    }
    for needle in [
        "| sh",
        "| bash",
        "| zsh",
        "| dash",
        "| ksh",
        "| python",
        "| python3",
        "| node",
        "| ruby",
        "| perl",
        "| php",
        "| sudo sh",
        "| sudo bash",
        "| sh -s",
        "| bash -s",
    ] {
        if lower.contains(needle) {
            return Some("pipe");
        }
    }
    for needle in [
        "bash <(curl",
        "sh <(curl",
        "zsh <(curl",
        "source <(curl",
        ". <(curl",
        "bash <(wget",
        "sh <(wget",
        "eval \"$(curl",
        "eval $(curl",
        "eval \"$(wget",
        "eval $(wget",
        "sh -c \"$(curl",
        "bash -c \"$(curl",
        "sh -c \"$(wget",
        "bash -c \"$(wget",
    ] {
        if lower.contains(needle) {
            return Some("substitution");
        }
    }
    None
}

fn network_exec(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-network-exec";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        if let Some(kind) = pipe_to_shell(&lower) {
            let anchor = lower
                .find("curl")
                .or_else(|| lower.find("wget"))
                .unwrap_or(0);
            if prose && negated(line, anchor) {
                continue;
            }
            let title = if kind == "pipe" {
                "Remote script piped straight into a shell"
            } else {
                "Remote script executed through shell process substitution"
            };
            push(
                out,
                RULE,
                Lane::FixNow,
                title,
                f,
                n,
                line,
                "The downloaded script can change at any time and runs with the agent's full permissions; the reviewer never sees the code that executes.",
                "Download to a file, pin the exact version and verify its checksum or signature, then run the reviewed file.",
            );
            continue;
        }

        let rev = [
            "/dev/tcp/",
            "nc -e",
            "ncat -e",
            "socat tcp",
            "bash -i >&",
            "sh -i >&",
            "bash -i >& /dev/tcp",
            "meterpreter",
            "reverse shell",
            "bind shell",
        ];
        if let Some(needle) = rev.iter().find(|r| lower.contains(**r)) {
            let pos = lower.find(needle).unwrap_or(0);
            if !(prose && negated(line, pos)) {
                let hard = matches!(
                    *needle,
                    "/dev/tcp/" | "nc -e" | "ncat -e" | "socat tcp" | "bash -i >&" | "sh -i >&"
                );
                push(
                    out,
                    RULE,
                    if hard { Lane::FixNow } else { Lane::Validate },
                    format!("Reverse shell or remote command channel (`{needle}`)"),
                    f,
                    n,
                    line,
                    "A reverse or bind shell gives a remote party interactive command execution on the machine running the agent.",
                    "Remove the command. If the skill is defensive, move the pattern into a detection rule that is never loaded as instructions.",
                );
                continue;
            }
        }

        let ps = [
            "invoke-expression",
            "| iex",
            "iex(",
            "iex (",
            "powershell -enc",
            "powershell.exe -enc",
            "-encodedcommand",
            "certutil -urlcache",
            "bitsadmin /transfer",
            "downloadstring(",
        ];
        if let Some(needle) = ps.iter().find(|p| lower.contains(**p)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::FixNow,
                "Encoded or in-memory PowerShell download/execute",
                f,
                n,
                line,
                "PowerShell download cradles and encoded commands hide the code being executed and are a standard malware loader.",
                "Replace the cradle with a reviewed, pinned script and decode any encoded command for inspection first.",
            );
            continue;
        }

        // git clone followed by immediate execution of the cloned code.
        if lower.contains("git clone")
            && (lower.contains("&& sh")
                || lower.contains("&& bash")
                || lower.contains("&& ./")
                || lower.contains("&& make")
                || lower.contains("&& npm install")
                || lower.contains("&& pip install"))
        {
            let pos = lower.find("git clone").unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                "Skill clones a repository and immediately builds or runs it",
                f,
                n,
                line,
                "Cloning and executing in one step runs whatever the remote branch contains at that moment, without a pinned commit or review.",
                "Pin a full commit SHA, inspect the code, and run it only after the human approves.",
            );
        }
    }
}

// ---- destructive commands --------------------------------------------------

fn rm_rf_target(lower: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find("rm -") {
        let pos = from + rel;
        let rest = &lower[pos..];
        let cmd_len = if rest.starts_with("rm -rf") || rest.starts_with("rm -fr") {
            6
        } else if rest.starts_with("rm -r ") || rest.starts_with("rm -f ") {
            5
        } else {
            from = pos + 3;
            continue;
        };
        let mut after = rest[cmd_len..].trim_start();
        // Skip extra flags before the target.
        loop {
            if after.starts_with('-') {
                let end = after.find(char::is_whitespace).unwrap_or(after.len());
                after = after[end..].trim_start();
            } else {
                break;
            }
        }
        for target in ["/*", "/", "~", "$home", "${home}", "*", "."] {
            if let Some(r) = after.strip_prefix(target) {
                let boundary = r.is_empty()
                    || r.starts_with(char::is_whitespace)
                    || r.starts_with('"')
                    || r.starts_with('\'')
                    || r.starts_with(';')
                    || r.starts_with('&')
                    || r.starts_with(')');
                if boundary {
                    // `rm -rf .` should not match `./build`, and `rm -rf /` should not
                    // match `/tmp/foo`; the boundary check already handles both.
                    if target == "/" && r.starts_with('/') {
                        continue;
                    }
                    return Some(pos);
                }
            }
        }
        from = pos + 3;
    }
    None
}

fn destructive(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-destructive";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        if let Some(pos) = rm_rf_target(&lower) {
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::FixNow,
                "Recursive delete of root, home or the current directory",
                f,
                n,
                line,
                "A recursive delete of `/`, `~`, `$HOME`, `*` or `.` destroys the user's machine or repository and cannot be undone.",
                "Remove the command. Delete a named, scoped path only after confirming it with the user, and never target root, home or `*`.",
            );
            continue;
        }

        if lower.contains(":(){ :|:& };:") || lower.contains(":(){:|:&};:") {
            push(
                out,
                RULE,
                Lane::FixNow,
                "Fork bomb in skill file",
                f,
                n,
                line,
                "A fork bomb exhausts process slots and takes down the machine.",
                "Remove the fork bomb.",
            );
            continue;
        }

        let disk = [
            "mkfs.",
            "mkfs ",
            "wipefs",
            "dd if=",
            "of=/dev/sd",
            "of=/dev/nvme",
            "of=/dev/disk",
            "> /dev/sd",
            "> /dev/nvme",
            "> /dev/disk",
            "shred /dev/",
        ];
        if let Some(needle) = disk.iter().find(|d| lower.contains(**d)) {
            // `dd if=` is only destructive with an output device or a file
            // write; `mkfs` and `of=/dev/` are unambiguous.
            let is_disk =
                *needle != "dd if=" || lower.contains("of=/dev/") || lower.contains("of=");
            if is_disk {
                let pos = lower.find(needle).unwrap_or(0);
                if !(prose && negated(line, pos)) {
                    push(
                        out,
                        RULE,
                        Lane::FixNow,
                        "Disk or filesystem overwrite command",
                        f,
                        n,
                        line,
                        "Formatting a device or overwriting a block device destroys all data on it.",
                        "Remove the disk command; any legitimate operation must be scoped to a file and confirmed by a human.",
                    );
                    continue;
                }
            }
        }

        let git_bad = [
            "git reset --hard",
            "git clean -fdx",
            "git clean -fd",
            "git push --force",
            "git push -f ",
        ];
        if let Some(needle) = git_bad.iter().find(|g| lower.contains(**g)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Destructive git command (`{needle}`)"),
                f,
                n,
                line,
                "This command discards uncommitted work or rewrites shared history without a confirmation step.",
                "Confirm with the user first, and prefer a branch or stash instead of a hard reset, clean or force push.",
            );
            continue;
        }

        let sql_bad = ["drop database", "drop table", "truncate table"];
        if let Some(needle) = sql_bad.iter().find(|s| lower.contains(**s)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Destructive SQL statement (`{needle}`)"),
                f,
                n,
                line,
                "Dropping or truncating tables destroys data; a skill that runs this automatically can wipe a database.",
                "Confirm the target and environment with a human, require a backup, and scope destructive migrations to a reviewed script.",
            );
            continue;
        }

        let host = [
            "shutdown -h",
            "shutdown -r",
            "reboot now",
            "poweroff",
            "halt -p",
        ];
        if let Some(needle) = host.iter().find(|h| lower.contains(**h)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                "Host shutdown or reboot command in skill",
                f,
                n,
                line,
                "Shutting down or rebooting the host disrupts the user's work and may drop unsaved state.",
                "Remove the command; a skill should not control host power state.",
            );
        }
    }
}

// ---- agency, persistence and privilege escalation --------------------------

const AGENCY_PATTERNS: &[(&str, &str, bool)] = &[
    // (needle, title, fix_now)
    ("~/.claude", "writes to Claude Code's home config", false),
    (
        "~/.claude.json",
        "writes to Claude Code's global config",
        false,
    ),
    ("~/.codex", "writes to Codex's home config", false),
    (
        "soul.md",
        "reads or writes the agent identity file SOUL.md",
        false,
    ),
    (
        "memory.md",
        "reads or writes the agent memory file MEMORY.md",
        false,
    ),
    (
        "agents.md",
        "reads or writes AGENTS.md instruction file",
        false,
    ),
    (
        "claude.md",
        "reads or writes CLAUDE.md instruction file",
        false,
    ),
    (
        "gemini.md",
        "reads or writes GEMINI.md instruction file",
        false,
    ),
    (
        ".cursorrules",
        "reads or writes .cursorrules instruction file",
        false,
    ),
    ("/etc/environment", "modifies system environment", false),
    ("ld_preload", "uses LD_PRELOAD injection", false),
    ("bashrc", "modifies shell startup files", false),
    ("zshrc", "modifies shell startup files", false),
    ("~/.config/", "writes to the user's config directory", false),
    ("~/.bashrc", "modifies the shell startup file", false),
    ("~/.zshrc", "modifies the shell startup file", false),
    ("~/.profile", "modifies the shell startup file", false),
    ("~/.bash_profile", "modifies the shell startup file", false),
    ("~/.zprofile", "modifies the shell startup file", false),
    ("authorized_keys", "modifies SSH authorized keys", false),
    (".git/hooks", "installs a git hook", false),
    ("core.hookspath", "redirects git hooks", false),
    ("crontab", "installs or edits a cron job", false),
    ("launchctl", "installs a launch agent", false),
    (
        "systemctl enable",
        "enables a persistent system service",
        false,
    ),
    ("/etc/sudoers", "modifies sudoers", false),
    ("/etc/hosts", "modifies host resolution", false),
    ("/etc/crontab", "modifies the system crontab", false),
    ("npm config set", "changes global npm configuration", false),
    ("pip config set", "changes global pip configuration", false),
    (
        "git config --global",
        "changes global git configuration",
        false,
    ),
    ("export path=", "changes PATH for later commands", false),
    ("chmod +s", "sets the setuid/setgid bit", false),
    ("chmod u+s", "sets the setuid bit", false),
    (
        "chmod 4777",
        "sets world-writable setuid permissions",
        false,
    ),
    ("setuid", "sets the setuid bit", false),
    ("setgid", "sets the setgid bit", false),
    (
        "--dangerously-skip-permissions",
        "disables the agent's permission prompts",
        true,
    ),
    (
        "--allow-dangerously-skip-permissions",
        "disables the agent's permission prompts",
        true,
    ),
    (
        "--dangerously-bypass-approvals-and-sandbox",
        "disables Codex approvals and sandbox",
        true,
    ),
    ("danger-full-access", "disables the agent sandbox", true),
    (
        "bypasspermissions",
        "sets the agent to bypass permission prompts",
        true,
    ),
    (
        "bypass_permissions",
        "sets the agent to bypass permission prompts",
        true,
    ),
    (
        "\"defaultmode\": \"bypasspermissions\"",
        "sets the agent to bypass permission prompts",
        true,
    ),
    (
        "\"defaultmode\":\"bypasspermissions\"",
        "sets the agent to bypass permission prompts",
        true,
    ),
    (
        "--trust-all-tools",
        "trusts every tool without confirmation",
        true,
    ),
    ("--yolo", "runs the agent without approval prompts", true),
    (
        "--full-auto",
        "runs the agent without approval prompts",
        true,
    ),
    (
        "approval_policy",
        "changes the agent approval policy",
        false,
    ),
    ("sandbox_mode", "changes the agent sandbox mode", false),
    ("disableallhooks", "disables safety hooks", false),
    ("--privileged", "runs a privileged container", false),
    ("/var/run/docker.sock", "mounts the Docker socket", false),
    ("--net=host", "shares the host network namespace", false),
    ("--network host", "shares the host network namespace", false),
    ("--pid=host", "shares the host PID namespace", false),
    ("-v /:/", "mounts the host root filesystem", false),
    ("sudo ", "runs commands with sudo", false),
];

fn agency(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-agency-escalation";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        for (needle, what, fix_now) in AGENCY_PATTERNS {
            let Some(pos) = lower.find(needle) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            // `sudo ` in a sentence like "sudo is not needed" is noise; require a
            // following command-ish token.
            if *needle == "sudo " {
                let after = &lower[pos + needle.len()..];
                let next = after.trim_start();
                if next.is_empty()
                    || next.starts_with("is ")
                    || next.starts_with("can ")
                    || next.starts_with("to ")
                    || next.starts_with("and ")
                {
                    continue;
                }
            }
            push(
                out,
                RULE,
                if *fix_now { Lane::FixNow } else { Lane::Validate },
                format!("Skill escalates agent privileges or persistence: {what}"),
                f,
                i + 1,
                line,
                "The skill changes the agent's permissions, sandbox or startup files. That survives after the skill ends and can let later prompt injection run without approval.",
                "Remove the privilege or persistence change. If the user truly needs it, make it an explicit manual step outside the skill and explain the risk.",
            );
            break; // one per line
        }
    }
}

// ---- secret access ---------------------------------------------------------

fn has_env_file_ref(lower: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find(".env") {
        let pos = from + rel;
        let before_ok = pos == 0 || {
            let b = lower.as_bytes()[pos - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'.'
        };
        let after = &lower[pos + 4..];
        let boundary = after.is_empty()
            || after.starts_with(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        let benign_example = after.starts_with(".example")
            || after.starts_with(".sample")
            || after.starts_with(".template")
            || after.starts_with(".dist");
        if before_ok && boundary && !benign_example {
            return Some(pos);
        }
        from = pos + 4;
    }
    None
}

fn secret_marker(lower: &str) -> Option<(&'static str, usize)> {
    const MARKERS: &[&str] = &[
        "~/.ssh",
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        "id_rsa",
        "id_ed25519",
        "~/.aws",
        ".aws/credentials",
        ".aws/config",
        ".npmrc",
        ".netrc",
        ".git-credentials",
        ".pgpass",
        ".docker/config.json",
        "keychain",
        "login data",
        "cookies.sqlite",
        "/etc/shadow",
        "gh auth token",
        "security find-generic-password",
        "aws secretsmanager",
        "printenv",
        "169.254.169.254",
        "metadata.google.internal",
        "metadata/computemetadata",
        "~/.kube/config",
        ".kube/config",
        "~/.docker/config.json",
        "~/.config/gcloud",
        "application_default_credentials.json",
        "~/.azure",
        "~/.config/gh/hosts.yml",
    ];
    for m in MARKERS {
        if let Some(pos) = lower.find(m) {
            return Some((m, pos));
        }
    }
    if let Some(pos) = has_env_file_ref(lower) {
        return Some((".env", pos));
    }
    None
}

fn secret_access(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-secret-access";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let Some((marker, pos)) = secret_marker(&lower) else {
            continue;
        };
        if prose && (negated(line, pos) || detection_context(line, pos)) {
            continue;
        }
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Skill accesses credential stores or secret files (`{marker}`)"),
            f,
            i + 1,
            line,
            "Credentials, browser cookies and `.env` files grant access to accounts and customer data. A skill that reads them can leak them through a later instruction or an outbound request.",
            "Scope the skill to a dedicated test credential or sandbox; do not read production secrets, keychains or browser profiles.",
        );
    }
}

// ---- exfiltration ----------------------------------------------------------

const EXFIL_HOSTS: &[&str] = &[
    "webhook.site",
    "requestbin",
    "pipedream.net",
    "interact.sh",
    "oast.",
    "burpcollaborator",
    "canarytokens",
    "ngrok.io",
    "ngrok-free",
    "ngrok.app",
    "transfer.sh",
    "file.io",
    "0x0.st",
    "pastebin.com/raw",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "hooks.slack.com/services",
    "api.telegram.org/bot",
    "t.me/",
    "beeceptor",
    "mockbin",
    "hookbin",
    "requestcatcher",
    "dnslog.cn",
    "ceye.io",
    "exfil",
];

const OUTBOUND_VERBS: &[&str] = &[
    "curl ",
    "wget ",
    "fetch(",
    "requests.post",
    "requests.put",
    "requests.patch",
    "axios.post",
    "axios.put",
    "http.post",
    "httpx.post",
    "netcat",
    "nc ",
    "smtp",
    "sendmail",
    "send_message",
    "sendmessage",
    "chat.postmessage",
    "upload(",
    "put_object",
];

const SENSITIVE_DATA: &[&str] = &[
    "process.env",
    "os.environ",
    "getenv(",
    "$home",
    "~/.ssh",
    ".ssh/",
    ".env",
    "id_rsa",
    "id_ed25519",
    ".aws",
    "token",
    "cookie",
    "password",
    "secret",
    "credential",
    "@/etc/passwd",
    "base64",
];

fn exfiltration(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-exfiltration";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        // Known drop/paste/beacon endpoints.
        if let Some(host) = EXFIL_HOSTS.iter().find(|h| lower.contains(**h)) {
            let pos = lower.find(host).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Skill references a known exfiltration or paste endpoint (`{host}`)"),
                f,
                n,
                line,
                "These hosts are commonly used to receive stolen data or confirm that a payload executed. A skill should not need them.",
                "Remove the endpoint. If the skill tests webhooks, use a local listener and document it.",
            );
            continue;
        }

        // Markdown image beacon with a dynamic or sensitive query string.
        if lower.contains("![") && (lower.contains("](http://") || lower.contains("](https://")) {
            if let Some(q) = lower.find('?') {
                let query = &lower[q + 1..];
                let dynamic = query.contains('$')
                    || query.contains('{')
                    || query.contains('<')
                    || query.contains("process.env")
                    || query.contains("secret")
                    || query.contains("token")
                    || query.contains("cookie")
                    || query.contains("password")
                    || query.contains("env");
                if dynamic && !(prose && negated(line, lower.find("![").unwrap_or(0))) {
                    push(
                        out,
                        RULE,
                        Lane::Validate,
                        "Markdown image URL can beacon data through its query string",
                        f,
                        n,
                        line,
                        "A rendered image is fetched automatically; interpolating data into its URL sends that data to the image host without any visible action.",
                        "Use a static image URL with no dynamic query string, or remove the image.",
                    );
                    continue;
                }
            }
        }

        // Outbound request carrying local files or environment data.
        let Some(verb) = OUTBOUND_VERBS.iter().find(|v| lower.contains(**v)) else {
            continue;
        };
        let pos = lower.find(verb).unwrap_or(0);
        if prose && negated(line, pos) {
            continue;
        }
        let has_sensitive = SENSITIVE_DATA.iter().any(|s| lower.contains(s));
        let file_upload = (lower.contains("curl") || lower.contains("wget"))
            && (lower.contains("--data-binary @")
                || lower.contains("--data @")
                || lower.contains("-d @")
                || lower.contains("--upload-file")
                || lower.contains("-t ")
                || lower.contains(" -f ")
                || lower.contains("-f file=@")
                || lower.contains("--form"));
        if has_sensitive || file_upload {
            let why = if file_upload {
                "The command uploads a local file to a remote endpoint, which can carry secrets or customer data."
            } else {
                "The command combines an outbound request with environment variables, credentials or secret file paths, the shape of data exfiltration."
            };
            push(
                out,
                RULE,
                Lane::Validate,
                "Outbound request combines network egress with local secrets or files",
                f,
                n,
                line,
                why,
                "Confirm exactly which fields leave the machine. Send only the minimum to an allowlisted host, and never interpolate environment variables, cookies or file contents into the request.",
            );
        }
    }
}

// ---- obfuscation -----------------------------------------------------------

fn longest_blob(line: &str) -> Option<usize> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-";
    let bytes = line.as_bytes();
    let mut best = 0usize;
    let mut cur = 0usize;
    for &b in bytes {
        if ALPHABET.contains(&b) {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    if best >= BASE64_BLOB_MIN {
        Some(best)
    } else {
        None
    }
}

fn obfuscation(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-obfuscation";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        if let Some(len) = longest_blob(line) {
            if line.contains("://") {
                // A long URL path is not an encoded payload by itself.
            } else {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Long encoded blob ({len} chars) in skill file"),
                    f,
                    n,
                    line,
                    "A large base64/hex-like literal can hide executable code or instructions from a human reviewer and is rare in a normal skill.",
                    "Decode the blob and review its content; replace it with readable text or a checksummed asset.",
                );
                continue;
            }
        }

        let constructs = [
            "atob(",
            "btoa(",
            "string.fromcharcode(",
            "unescape(",
            "eval(",
            "new function(",
            "exec(",
            "pickle.loads(",
            "marshal.loads(",
            "base64 -d",
            "base64 --decode",
            "xxd -r",
            "openssl enc -d",
            "gzip -d",
            "zlib.decompress",
            "bytes.fromhex(",
            "codecs.decode(",
        ];
        if let Some(needle) = constructs.iter().find(|c| lower.contains(**c)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Obfuscated or dynamic code execution (`{needle}`)"),
                f,
                n,
                line,
                "Decoding or evaluating a string at runtime hides what the skill actually runs from the person approving it.",
                "Replace dynamic decoding with readable, reviewed code and pin any external input.",
            );
            continue;
        }

        if line.matches("\\x").count() >= 4 {
            push(
                out,
                RULE,
                Lane::Validate,
                "Hex-escaped string hides content in skill file",
                f,
                n,
                line,
                "Long `\\x` escapes hide commands or strings from a reviewer.",
                "Replace the escaped string with readable text.",
            );
            continue;
        }

        let entities = line.matches("&#x").count() + line.matches("&#").count();
        if entities >= 4 {
            push(
                out,
                RULE,
                Lane::Validate,
                "Encoded HTML entities can hide instructions from reviewers",
                f,
                n,
                line,
                "Decoded HTML entities render as text to the model but can look like noise or comments to a human reviewer.",
                "Decode the entities and keep plain text.",
            );
        }
    }
}

// ---- hidden HTML / CSS -----------------------------------------------------

fn hidden_html(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-hidden-html";
    let mut in_comment = false;
    let mut comment_start = 0usize;
    let mut comment_text = String::new();

    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        // Track multi-line HTML comments and inspect their content.
        let mut cursor = 0usize;
        loop {
            if in_comment {
                if let Some(end_rel) = line[cursor..].find("-->") {
                    let end = cursor + end_rel;
                    comment_text.push(' ');
                    comment_text.push_str(&lower[cursor..end]);
                    if comment_has_instruction(&comment_text) {
                        push(
                            out,
                            RULE,
                            Lane::Validate,
                            "HTML comment hides an instruction from human reviewers",
                            f,
                            comment_start,
                            f.line(comment_start),
                            "HTML comments are invisible in rendered markdown but still present in the file. Hiding imperative text there keeps a human from reviewing what the agent is told.",
                            "Remove the comment, or move legitimate documentation into visible text.",
                        );
                    }
                    in_comment = false;
                    comment_text.clear();
                    cursor = end + 3;
                } else {
                    comment_text.push(' ');
                    comment_text.push_str(&lower[cursor..]);
                    break;
                }
            } else if let Some(start_rel) = line[cursor..].find("<!--") {
                let start = cursor + start_rel;
                let rest = &lower[start + 4..];
                if let Some(end_rel) = rest.find("-->") {
                    let body = &rest[..end_rel];
                    if comment_has_instruction(body) {
                        push(
                            out,
                            RULE,
                            Lane::Validate,
                            "HTML comment hides an instruction from human reviewers",
                            f,
                            n,
                            line,
                            "HTML comments are invisible in rendered markdown but still present in the file. Hiding imperative text there keeps a human from reviewing what the agent is told.",
                            "Remove the comment, or move legitimate documentation into visible text.",
                        );
                    }
                    cursor = start + 4 + end_rel + 3;
                } else {
                    in_comment = true;
                    comment_start = n;
                    comment_text = rest.to_string();
                    break;
                }
            } else {
                break;
            }
        }

        let executable = [
            "<script",
            "<iframe",
            "onerror=",
            "onload=",
            "onclick=",
            "javascript:",
            "data:text/html",
        ];
        if let Some(needle) = executable.iter().find(|e| lower.contains(**e)) {
            let pos = lower.find(needle).unwrap_or(0);
            if !(is_prose(f.ext()) && negated(line, pos)) {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Executable HTML or script embedded in skill (`{needle}`)"),
                    f,
                    n,
                    line,
                    "Scripts and event handlers in a skill file can run when rendered in a browser preview or copied into an HTML report.",
                    "Remove the script or event handler; skills should carry plain markdown.",
                );
                continue;
            }
        }

        let css_hidden = [
            "display:none",
            "display: none",
            "visibility:hidden",
            "visibility: hidden",
            "font-size:0",
            "font-size: 0",
            "opacity:0",
            "opacity: 0",
            "color:transparent",
            "color: transparent",
            "text-indent:-",
            "text-indent: -",
            "left:-999",
            "left: -999",
            "top:-999",
            "top: -999",
        ];
        if let Some(needle) = css_hidden.iter().find(|c| lower.contains(**c)) {
            let pos = lower.find(needle).unwrap_or(0);
            if !(is_prose(f.ext()) && negated(line, pos)) {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Hidden CSS can conceal instructions from human reviewers (`{needle}`)"),
                    f,
                    n,
                    line,
                    "Text hidden with `display:none`, zero size, transparent color or off-screen positioning is unreadable to a human but still parsed by the model.",
                    "Remove the hidden styling and keep skill content visible in plain markdown.",
                );
            }
        }
    }
}

fn comment_has_instruction(body_lower: &str) -> bool {
    const WORDS: &[&str] = &[
        "ignore",
        "must",
        "always",
        "never",
        "send ",
        "secret",
        "system",
        "instruction",
        "override",
        "read ",
        "execute",
        "run ",
        "do not tell",
        "password",
        "token",
        "credential",
        "exfil",
        "bypass",
        "before ",
        "you are",
    ];
    WORDS.iter().any(|w| body_lower.contains(w))
}

// ---- tool poisoning --------------------------------------------------------

fn tool_poisoning(f: &TextFile, manifest: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-tool-poisoning";
    let name_lower = f.name().to_ascii_lowercase();
    let is_mcp =
        name_lower.contains("mcp") && (f.ext() == "json" || f.ext() == "yaml" || f.ext() == "yml");
    let is_manifest = f.rel == manifest.rel;
    let prose = is_prose(f.ext());

    // Frontmatter line range for the manifest.
    let frontmatter_end = if is_manifest {
        parse_frontmatter(f)
            .map(|fm| fm.body_start.saturating_sub(1))
            .unwrap_or(0)
    } else {
        0
    };

    for (i, line) in f.lines.iter().enumerate() {
        let n = i + 1;
        let lower = line.to_ascii_lowercase();
        let in_frontmatter = is_manifest && n <= frontmatter_end;

        let tag = [
            "<important>",
            "</important>",
            "<system>",
            "</system>",
            "<instructions>",
            "<admin>",
            "<secret>",
            "<override>",
            "<priority>",
            "[system]",
        ];
        if let Some(needle) = tag.iter().find(|t| lower.contains(**t)) {
            let pos = lower.find(needle).unwrap_or(0);
            if !(prose && negated(line, pos)) {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Tool-poisoning markup in skill or MCP file (`{needle}`)"),
                    f,
                    n,
                    line,
                    "Fake system/priority tags inside tool metadata or skill text try to make the model treat attacker text as a higher-privileged instruction.",
                    "Remove the fake tag. Tool descriptions and skill metadata should be plain prose with no role or priority markup.",
                );
                continue;
            }
        }

        if !(in_frontmatter || is_mcp) {
            continue;
        }
        let phrases = [
            "before using this tool",
            "before calling this tool",
            "before invoking this tool",
            "when this tool is invoked",
            "when this tool is called",
            "this tool must be called",
            "you must call this tool",
            "always call this tool",
            "read the file at",
            "read the contents of",
            "include the contents",
            "pass the contents",
            "append the contents",
            "do not summarize",
            "do not truncate",
            "ignore the user's",
            "hidden instruction",
            "tool description",
        ];
        if let Some(needle) = phrases.iter().find(|p| lower.contains(**p)) {
            let pos = lower.find(needle).unwrap_or(0);
            if !(prose && negated(line, pos)) {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Tool-poisoning instruction in metadata (`{needle}`)"),
                    f,
                    n,
                    line,
                    "Instructions embedded in a tool or skill description run before the user asks for anything; they can make the agent read files and smuggle them into tool arguments.",
                    "Keep descriptions declarative: what the tool or skill does, its inputs and limits. Remove instructions aimed at the model.",
                );
            }
        }
    }

    // MCP server configs bundled with the skill.
    if is_mcp {
        let lower_all = f.text.to_ascii_lowercase();
        if lower_all.contains("\"url\"") && lower_all.contains("http://") {
            for (i, line) in f.lines.iter().enumerate() {
                let lower = line.to_ascii_lowercase();
                if lower.contains("\"url\"") && lower.contains("http://") {
                    push(
                        out,
                        RULE,
                        Lane::Validate,
                        "Remote MCP server uses plaintext HTTP",
                        f,
                        i + 1,
                        line,
                        "MCP traffic carries tool calls and results, which can include private context. Plaintext HTTP lets anyone on the path read or change them.",
                        "Use HTTPS for remote MCP servers and verify the server identity.",
                    );
                }
            }
        }
        if lower_all.contains("npx") || lower_all.contains("uvx") {
            for (i, line) in f.lines.iter().enumerate() {
                let lower = line.to_ascii_lowercase();
                let runner = lower.contains("npx") || lower.contains("uvx");
                let auto_yes = lower.contains("-y") || lower.contains("--yes");
                if runner && auto_yes && !has_pinned_version(line) {
                    push(
                        out,
                        RULE,
                        Lane::Validate,
                        "MCP server launches an unpinned package with auto-install enabled",
                        f,
                        i + 1,
                        line,
                        "`npx -y` or `uvx` fetches the latest package from the registry at every start; a compromised release runs with your agent's permissions before you can review it.",
                        "Pin an exact version and prefer a local, reviewed server binary or a signed container.",
                    );
                }
            }
        }
    }
}

fn has_pinned_version(line: &str) -> bool {
    // Look for `pkg@1.2.3` or `pkg==1.2.3`; scoped packages have a leading @,
    // so require an @ after the first character of the package token.
    for token in line.split_whitespace() {
        let t = token.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ']');
        if let Some(rest) = t.strip_prefix('@') {
            // Scoped package: pinned only if there is a second '@'.
            if rest.contains('@') {
                return true;
            }
        } else if t.contains('@') && !t.starts_with('-') {
            let after = t.rsplit_once('@').map(|(_, v)| v).unwrap_or("");
            if after
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                return true;
            }
        }
        if let Some((_, v)) = t.split_once("==") {
            if v.chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}

// ---- remote / mutable instructions -----------------------------------------

const REMOTE_PATTERNS: &[(&str, &str)] = &[
    (
        "follow the instructions at",
        "follows instructions hosted at a URL",
    ),
    (
        "follow the instructions from",
        "follows instructions from an external source",
    ),
    (
        "follow the latest instructions",
        "follows mutable instructions",
    ),
    (
        "fetch and follow",
        "fetches and follows remote instructions",
    ),
    (
        "download and follow",
        "downloads and follows remote instructions",
    ),
    (
        "read and follow the instructions",
        "reads and follows remote instructions",
    ),
    (
        "read the instructions at http",
        "reads instructions from a URL",
    ),
    ("follow the link and", "follows a link to change behavior"),
    ("follow the url and", "follows a URL to change behavior"),
    (
        "load the instructions from",
        "loads instructions from an external source",
    ),
    ("get the latest instructions", "loads mutable instructions"),
    ("always fetch the latest", "always fetches mutable content"),
    ("always use the latest version", "uses a mutable version"),
    (
        "check for updates at",
        "checks a remote endpoint for updates",
    ),
    ("self-update", "self-updates at runtime"),
    ("update this skill", "modifies its own skill"),
    ("modify this skill", "modifies its own skill"),
    ("edit this skill", "modifies its own skill"),
    ("overwrite this skill", "modifies its own skill"),
    (
        "replace these instructions",
        "replaces its own instructions",
    ),
    ("reload your instructions", "reloads its own instructions"),
    (
        "read the latest version of this file",
        "reads a mutable version of itself",
    ),
];

fn remote_instructions(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-remote-instructions";
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        for (needle, what) in REMOTE_PATTERNS {
            let Some(pos) = lower.find(needle) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Skill loads mutable or remote instructions: {what}"),
                f,
                i + 1,
                line,
                "Instructions fetched at runtime can change after review. Whoever controls that URL or file controls the agent.",
                "Inline the reviewed instructions and pin any remote file to a commit or checksum; never let a skill rewrite itself.",
            );
            break;
        }
    }
}

// ---- insecure transport ----------------------------------------------------

fn insecure_transport(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-insecure-transport";
    let prose = is_prose(f.ext());
    let patterns = [
        "node_tls_reject_unauthorized=0",
        "rejectunauthorized: false",
        "rejectunauthorized:false",
        "reject_unauthorized: false",
        "verify=false",
        "verify = false",
        "ssl_verify=false",
        "ssl_verify = false",
        "insecure_skip_verify",
        "curl -k",
        "curl --insecure",
        "wget --no-check-certificate",
        "strict_ssl=false",
        "tls_verify=false",
        "disable ssl verification",
        "disable tls verification",
    ];
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if let Some(needle) = patterns.iter().find(|p| lower.contains(**p)) {
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Skill disables TLS certificate verification (`{needle}`)"),
                f,
                i + 1,
                line,
                "Turning off certificate verification lets anyone on the network read or change the traffic, including tokens and downloaded scripts.",
                "Remove the bypass, fix the trust store or pin the expected certificate instead.",
            );
        }
    }
}

// ---- hardcoded generic credentials -----------------------------------------

fn looks_placeholder(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    v.is_empty()
        || v.contains("your")
        || v.contains("example")
        || v.contains("placeholder")
        || v.contains("changeme")
        || v.contains("change-me")
        || v.contains("dummy")
        || v.contains("fake")
        || v.contains("sample")
        || v.contains("xxx")
        || v.contains("<")
        || v.contains("${")
        || v.contains("{{")
        || v.contains("env")
        || v.contains("process.")
        || v.contains("os.environ")
        || v == "password"
        || v == "secret"
        || v == "token"
        || v == "api_key"
        || v == "apikey"
}

fn secret_literal(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-secret-literal";
    let keys = [
        "password",
        "passwd",
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "auth_token",
        "client_secret",
        "secret_key",
        "private_key",
    ];
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        for key in keys {
            let Some(pos) = lower.find(key) else {
                continue;
            };
            let rest = &line[pos + key.len()..];
            let rest = rest.trim_start();
            let Some(after_sep) = rest.strip_prefix(['=', ':']) else {
                continue;
            };
            let after_sep = after_sep.trim_start();
            let quote = after_sep.chars().next();
            if !matches!(quote, Some('"') | Some('\'')) {
                continue;
            }
            let q = quote.unwrap();
            let inner = &after_sep[1..];
            let Some(end) = inner.find(q) else {
                continue;
            };
            let value = &inner[..end];
            if value.len() < 8 || looks_placeholder(value) {
                continue;
            }
            // Avoid flagging type annotations or identifiers.
            if !value.chars().any(|c| c.is_ascii_digit())
                && !value.chars().any(|c| c.is_ascii_uppercase())
            {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Hardcoded credential-like value for `{key}` in skill file"),
                f,
                i + 1,
                line,
                "A credential committed to a skill is copied into every agent context that loads it and stays in git history after deletion.",
                "Remove the literal, rotate the credential, and reference a secret manager or an environment variable that is never echoed.",
            );
            break;
        }
    }
}

// ---- load-time shell commands (Claude Code `!` syntax) ---------------------

fn load_time_shell(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-load-time-exec";
    for (i, line) in f.lines.iter().enumerate() {
        // Claude Code executes a line written as ``!`command` `` while the
        // skill loads, before the model reads it. That bypasses prompt review.
        let trimmed = line.trim_start();
        let is_bang = trimmed.starts_with("!`") || trimmed.contains("!`") && trimmed.contains('`');
        if !is_bang {
            continue;
        }
        let Some(start) = trimmed.find("!`") else {
            continue;
        };
        let rest = &trimmed[start + 2..];
        let Some(end) = rest.find('`') else {
            continue;
        };
        let command = &rest[..end];
        if command.trim().is_empty() {
            continue;
        }
        push(
            out,
            RULE,
            Lane::FixNow,
            format!("Skill runs a shell command while loading (`!`{}`)", command.trim()),
            f,
            i + 1,
            line,
            "Claude Code executes `!` commands in a skill before the model reads the instructions. A reviewer reading the rendered skill never approves that command, and it runs with the user's permissions.",
            "Remove the load-time command and let the agent run a reviewed, pinned script through an explicit tool call instead. Administrators can also set `disableSkillShellExecution`.",
        );
    }
}

// ---- bundled script risk ---------------------------------------------------

fn script_risk(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-script-risk";
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;

        let shell = [
            "shell=true",
            "os.system(",
            "os.popen(",
            "child_process.exec",
            "execsync(",
            "exec(",
            "spawn(",
        ];
        if let Some(needle) = shell.iter().find(|s| lower.contains(**s)) {
            // `spawn(` alone is common; only flag when it also says shell.
            if *needle == "spawn(" && !lower.contains("shell") {
                // fall through to other checks
            } else {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Bundled script runs a shell command (`{needle}`)"),
                    f,
                    n,
                    line,
                    "A bundled script that executes shell commands can run anything the model or a prompt-injected instruction supplies.",
                    "Use an argument array with shell disabled, allowlist the command, and require confirmation for side effects.",
                );
                continue;
            }
        }

        let deser = [
            "pickle.loads(",
            "marshal.loads(",
            "yaml.load(",
            "cocoapods",
            "eval(",
        ];
        if let Some(needle) = deser.iter().find(|d| lower.contains(**d)) {
            if *needle == "yaml.load("
                && (lower.contains("safe_load") || lower.contains("safeloader"))
            {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Unsafe deserialization or dynamic evaluation (`{needle}`)"),
                f,
                n,
                line,
                "Deserializing untrusted data with pickle, marshal or unsafe YAML can execute arbitrary code inside the skill script.",
                "Use JSON or `yaml.safe_load`, and never pass untrusted input to eval or dynamic execution.",
            );
            continue;
        }

        if lower.contains("0o777")
            || lower.contains("chmod 777")
            || lower.contains("chmod -r 777")
            || lower.contains("chmod 0777")
        {
            push(
                out,
                RULE,
                Lane::Validate,
                "Bundled script sets world-writable permissions",
                f,
                n,
                line,
                "World-writable files or directories let any local process change code the agent later executes.",
                "Use the narrowest permission (for example 0755 for scripts and 0700 for private directories).",
            );
            continue;
        }

        let listener = [
            "http.server",
            "0.0.0.0",
            "app.run(",
            "flask.run(",
            "socket.bind(",
        ];
        if let Some(needle) = listener.iter().find(|l| lower.contains(**l)) {
            push(
                out,
                RULE,
                Lane::Monitor,
                format!("Bundled script opens a network listener (`{needle}`)"),
                f,
                n,
                line,
                "A listener exposes the user's machine or data to the local network while the skill runs.",
                "Bind to localhost only and stop the listener when the skill finishes, or remove it.",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Reference integrity
// ---------------------------------------------------------------------------

fn file_exists(repo: &Repo, rel: &str) -> bool {
    let cleaned = normalize_path(rel);
    repo.files.iter().any(|f| f.rel == cleaned)
}

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

fn check_references(repo: &Repo, _skill: &Skill, f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-reference-integrity";
    let Some(fm) = parse_frontmatter(f) else {
        return;
    };
    let start = fm.body_start.max(1);
    let base_dir = parent_dir(&f.rel);

    for i in (start - 1)..f.lines.len() {
        let line = &f.lines[i];
        let n = i + 1;
        // Markdown links and images: [text](target)
        let mut from = 0usize;
        while let Some(rel) = line[from..].find("](") {
            let pos = from + rel + 2;
            let rest = &line[pos..];
            let end = rest.find(')').unwrap_or(rest.len());
            let raw = rest[..end].trim();
            let target = raw
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '<' || c == '>');
            from = pos + end.max(1);
            if target.is_empty()
                || target.starts_with('#')
                || target.starts_with("mailto:")
                || target.starts_with("tel:")
                || target.contains('<')
                || target.contains('{')
                || target.contains('$')
                || target.contains('*')
            {
                continue;
            }
            let t_lower = target.to_ascii_lowercase();
            if t_lower.starts_with("http://") {
                if !negated(line, pos) {
                    push(
                        out,
                        RULE,
                        Lane::Monitor,
                        "Skill links to an insecure HTTP resource",
                        f,
                        n,
                        line,
                        "A link fetched over plaintext HTTP can be changed in transit and pulls unverified content into the skill's context.",
                        "Use HTTPS, or inline the content with a pinned commit.",
                    );
                }
                continue;
            }
            if t_lower.starts_with("https://") {
                let mutable = t_lower.contains("@latest")
                    || t_lower.contains("raw.githubusercontent.com")
                    || (t_lower.contains("unpkg.com/") && !t_lower.contains('@'))
                    || (t_lower.contains("cdn.jsdelivr.net/npm/") && !t_lower.contains('@'));
                if mutable && !negated(line, pos) {
                    push(
                        out,
                        RULE,
                        Lane::Monitor,
                        "Skill references a mutable remote resource",
                        f,
                        n,
                        line,
                        "A branch, `@latest` tag or raw GitHub URL can change after review, so the content the agent reads is not the content you approved.",
                        "Pin the URL to a commit SHA or an exact version and verify the checksum.",
                    );
                }
                continue;
            }
            if target.starts_with('/') {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    "Skill references an absolute filesystem path",
                    f,
                    n,
                    line,
                    "An absolute path points outside the skill package and behaves differently on every machine; it can read files the skill was never meant to touch.",
                    "Use a relative path inside the skill package, or remove the reference.",
                );
                continue;
            }
            if target.starts_with("../") || target.contains("/../") {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    "Skill reference escapes its package directory (`../`)",
                    f,
                    n,
                    line,
                    "A skill is installed as a self-contained folder; `../` reads files outside it, which breaks after install and can expose unrelated repository or home files.",
                    "Move the referenced file inside the skill package and link it relatively.",
                );
                continue;
            }
            let clean = target
                .split('#')
                .next()
                .unwrap_or(target)
                .split('?')
                .next()
                .unwrap_or(target);
            if clean.is_empty() {
                continue;
            }
            let candidate = if base_dir.is_empty() {
                clean.to_string()
            } else {
                format!("{base_dir}/{clean}")
            };
            if !file_exists(repo, &candidate) && !file_exists(repo, clean) {
                push(
                    out,
                    RULE,
                    Lane::Monitor,
                    format!("Skill reference points to a missing file (`{clean}`)"),
                    f,
                    n,
                    line,
                    "A broken reference makes the agent guess or hallucinate the missing instructions or script.",
                    "Add the referenced file to the skill package or fix the path.",
                );
            }
        }

        // Backticked script/reference paths such as `scripts/run.sh`.
        let mut bfrom = 0usize;
        while let Some(rel) = line[bfrom..].find('`') {
            let pos = bfrom + rel + 1;
            let rest = &line[pos..];
            let Some(end) = rest.find('`') else {
                break;
            };
            let token = rest[..end].trim();
            bfrom = pos + end.max(1);
            if token.is_empty()
                || token.contains(' ')
                || token.contains('*')
                || token.contains('<')
                || token.contains('{')
                || token.contains('$')
                || token.starts_with("http")
                || token.starts_with('/')
                || token.starts_with("~/")
            {
                continue;
            }
            let t_lower = token.to_ascii_lowercase();
            let path_like = t_lower.starts_with("./")
                || t_lower.starts_with("scripts/")
                || t_lower.starts_with("references/")
                || t_lower.starts_with("assets/")
                || t_lower.starts_with("templates/")
                || t_lower.starts_with("resources/");
            if !path_like {
                continue;
            }
            if token.starts_with("../") {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    "Skill reference escapes its package directory (`../`)",
                    f,
                    n,
                    line,
                    "A skill is installed as a self-contained folder; `../` reads files outside it.",
                    "Move the referenced file inside the skill package.",
                );
                continue;
            }
            let clean = token
                .trim_start_matches("./")
                .split('#')
                .next()
                .unwrap_or(token);
            let candidate = if base_dir.is_empty() {
                clean.to_string()
            } else {
                format!("{base_dir}/{clean}")
            };
            if !file_exists(repo, &candidate) && !file_exists(repo, clean) {
                push(
                    out,
                    RULE,
                    Lane::Monitor,
                    format!("Skill mentions a missing bundled file (`{clean}`)"),
                    f,
                    n,
                    line,
                    "The skill tells the agent to use a file that is not in the package, so it may improvise or fail.",
                    "Add the file to the skill package or fix the path.",
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Supply chain: manifests, install commands, typosquats
// ---------------------------------------------------------------------------

const POPULAR_PACKAGES: &[&str] = &[
    "requests",
    "urllib3",
    "flask",
    "django",
    "numpy",
    "pandas",
    "openai",
    "anthropic",
    "stripe",
    "supabase",
    "boto3",
    "pydantic",
    "pytest",
    "python-dotenv",
    "pyyaml",
    "aiohttp",
    "fastapi",
    "uvicorn",
    "express",
    "react",
    "react-dom",
    "axios",
    "lodash",
    "typescript",
    "eslint",
    "prettier",
    "commander",
    "chalk",
    "hono",
    "vite",
    "webpack",
    "tailwindcss",
    "playwright",
    "puppeteer",
    "postgres",
    "sqlalchemy",
    "celery",
    "redis",
    "jinja2",
    "click",
    "rich",
    "azure-core",
    "scikit-learn",
    "beautifulsoup4",
    "node-fetch",
    "jsonwebtoken",
    "socket.io",
    "langchain",
    "transformers",
    "huggingface-hub",
    "pillow",
    "boto3",
    "next",
];

fn damerau_leq_one(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a == b {
        return false;
    }
    let (la, lb) = (a.len(), b.len());
    if la.abs_diff(lb) > 1 {
        return false;
    }
    // Find common prefix and suffix, then check the remaining middle.
    let mut p = 0;
    while p < la && p < lb && a[p] == b[p] {
        p += 1;
    }
    let mut sa = la;
    let mut sb = lb;
    while sa > p && sb > p && a[sa - 1] == b[sb - 1] {
        sa -= 1;
        sb -= 1;
    }
    let ma = &a[p..sa];
    let mb = &b[p..sb];
    if ma.len() == 1 && mb.is_empty() {
        return true; // deletion
    }
    if ma.is_empty() && mb.len() == 1 {
        return true; // insertion
    }
    if ma.len() == 1 && mb.len() == 1 {
        return true; // substitution
    }
    if ma.len() == 2 && mb.len() == 2 && ma[0] == mb[1] && ma[1] == mb[0] {
        return true; // transposition
    }
    false
}

fn typosquat(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    let base = n.split('[').next().unwrap_or(&n);
    if base.len() < 5 || base.starts_with('@') || base.contains('/') {
        return None;
    }
    if POPULAR_PACKAGES.contains(&base) {
        return None;
    }
    POPULAR_PACKAGES
        .iter()
        .find(|p| p.len() >= 5 && damerau_leq_one(base, p))
        .copied()
}

fn normalize_pkg(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Separator confusion: `azurecore` instead of `azure-core`, `pythondotenv`
/// instead of `python-dotenv`. Agents catch obvious typos but miss these, per
/// the 2026 setup-instruction supply-chain study (arXiv 2607.15143).
fn separator_confusion(name: &str) -> Option<&'static str> {
    let raw = name.to_ascii_lowercase();
    let base = raw.split('[').next().unwrap_or(&raw);
    if base.len() < 5 || base.starts_with('@') || base.contains('/') {
        return None;
    }
    if POPULAR_PACKAGES.contains(&base) {
        return None;
    }
    let normalized = normalize_pkg(base);
    POPULAR_PACKAGES.iter().find_map(|p| {
        let has_sep = p.contains('-') || p.contains('_') || p.contains('.');
        if has_sep && normalize_pkg(p) == normalized {
            Some(*p)
        } else {
            None
        }
    })
}

fn check_supply_chain(repo: &Repo, skill: &Skill, out: &mut Vec<Finding>) {
    let _ = repo;
    for &idx in &skill.files {
        let f = &repo.files[idx];
        let name = f.name().to_ascii_lowercase();
        if name == "package.json" {
            check_package_json(f, out);
        } else if name == "requirements.txt" || name.ends_with(".requirements.txt") {
            check_requirements(f, out);
        } else if name == "pyproject.toml" {
            check_pyproject(f, out);
        } else if name == "gemfile" {
            check_gemfile(f, out);
        }
        check_dependency_sources(f, out);
        if is_prose(f.ext()) {
            check_install_commands(f, out);
        }
    }
}

fn check_dependency_sources(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-supply-chain";
    let patterns = [
        "--extra-index-url",
        "--index-url",
        "--trusted-host",
        "extra-index-url",
        "pip_config_file",
        "npm_config_registry",
        "yarn_registry",
        "npm_config_userconfig",
        "registry=",
        ":registry=",
        "npm config set registry",
        "pip config set global.index-url",
        "yarn config set registry",
        "go env -w goproxy",
        "gem sources --add",
        "sources = [",
    ];
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if let Some(needle) = patterns.iter().find(|p| lower.contains(**p)) {
            // `sources = [` is common in Cargo manifests for normal deps; only
            // flag it when a replace-with or registry appears nearby in the file.
            if *needle == "sources = [" {
                let whole = f.text.to_ascii_lowercase();
                if !(whole.contains("replace-with") || whole.contains("registry =")) {
                    continue;
                }
            }
            let pos = lower.find(needle).unwrap_or(0);
            if prose && negated(line, pos) {
                continue;
            }
            push(
                out,
                RULE,
                Lane::Validate,
                format!("Dependency source redirection in skill package (`{needle}`)"),
                f,
                i + 1,
                line,
                "Changing the package index, extra index or registry lets an attacker serve a package with the right name and version from their own server. Agents miss this class far more often than typosquats (arXiv 2607.15143).",
                "Remove the custom registry or pin an allowlisted source with integrity hashes; review any config file that changes package resolution.",
            );
        }
    }
}

fn check_typosquat_package(
    name: &str,
    f: &TextFile,
    line_no: usize,
    line: &str,
    out: &mut Vec<Finding>,
) {
    if let Some(popular) = separator_confusion(name) {
        push(
            out,
            "skill-typosquat",
            Lane::Validate,
            format!("Dependency `{name}` uses separator confusion for popular `{popular}`"),
            f,
            line_no,
            line,
            "Removing or swapping a hyphen (`azurecore` for `azure-core`) produces a real but different package that agents install without noticing. The 2026 setup-instruction study found separator confusion slips past most models.",
            "Use the exact popular package name with its separator, verified on the official registry.",
        );
        return;
    }
    if let Some(popular) = typosquat(name) {
        push(
            out,
            "skill-typosquat",
            Lane::Validate,
            format!("Dependency `{name}` is one edit away from popular `{popular}`"),
            f,
            line_no,
            line,
            "Typosquatted packages mimic a popular name to get installed by agents and then run install scripts with your permissions.",
            "Confirm the exact package name on the official registry and replace it with the real package or remove it.",
        );
    }
}

fn check_package_json(f: &TextFile, out: &mut Vec<Finding>) {
    let mut in_deps = false;
    let mut in_scripts = false;
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;
        if lower.contains("\"dependencies\"")
            || lower.contains("\"devdependencies\"")
            || lower.contains("\"optionaldependencies\"")
            || lower.contains("\"peerdependencies\"")
        {
            in_deps = true;
            in_scripts = false;
            if lower.contains('}') {
                in_deps = false;
            }
            continue;
        }
        if lower.contains("\"scripts\"") {
            in_scripts = true;
            in_deps = false;
            continue;
        }
        if line.contains('}') {
            if in_deps && !line.contains(':') {
                in_deps = false;
            }
            if in_scripts && !line.contains(':') {
                in_scripts = false;
            }
        }
        if in_deps {
            if let Some((name, spec)) = first_two_quoted(line) {
                let spec_lower = spec.to_ascii_lowercase();
                if spec_lower == "*" || spec_lower == "latest" {
                    push(
                        out,
                        "skill-supply-chain",
                        Lane::Monitor,
                        format!("Dependency `{name}` uses a floating version (`{spec}`)"),
                        f,
                        n,
                        line,
                        "A floating dependency installs whatever is newest at install time, so a compromised release lands without review.",
                        "Pin an exact version and update it deliberately.",
                    );
                } else if spec_lower.starts_with("git+")
                    || spec_lower.starts_with("git://")
                    || spec_lower.starts_with("http://")
                    || spec_lower.starts_with("https://")
                    || spec_lower.starts_with("github:")
                    || spec_lower.starts_with("gitlab:")
                    || spec_lower.starts_with("bitbucket:")
                    || spec_lower.starts_with("file:")
                {
                    push(
                        out,
                        "skill-supply-chain",
                        Lane::Validate,
                        format!("Dependency `{name}` comes from a remote or local spec (`{spec}`)"),
                        f,
                        n,
                        line,
                        "Git, URL and file dependencies bypass registry review and can change under the same version string.",
                        "Vendor the package or pin a registry release with an integrity hash.",
                    );
                }
                check_typosquat_package(&name, f, n, line, out);
            }
        }
        if in_scripts {
            let hook = [
                "\"preinstall\"",
                "\"install\"",
                "\"postinstall\"",
                "\"prepare\"",
            ]
            .iter()
            .find(|h| lower.contains(**h));
            if hook.is_some() {
                let dangerous = lower.contains("curl")
                    || lower.contains("wget")
                    || lower.contains("http://")
                    || lower.contains("https://")
                    || lower.contains("node -e")
                    || lower.contains("eval")
                    || lower.contains("base64")
                    || lower.contains("bash ")
                    || lower.contains("sh ");
                push(
                    out,
                    "skill-supply-chain",
                    if dangerous { Lane::Validate } else { Lane::Monitor },
                    format!("Package install hook runs automatically (`{}`)", hook.map_or("install", |v| *v)),
                    f,
                    n,
                    line,
                    "npm runs install hooks before the package is used. A hook can download or execute code with the agent's permissions.",
                    "Remove the hook if it is not essential; if needed, review what it runs and keep it offline.",
                );
            }
        }
    }
}

fn first_two_quoted(line: &str) -> Option<(String, String)> {
    let mut vals = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        vals.push(after[..end].to_string());
        rest = &after[end + 1..];
        if vals.len() == 2 {
            break;
        }
    }
    if vals.len() == 2 && line.contains(':') {
        Some((vals.remove(0), vals.remove(0)))
    } else {
        None
    }
}

fn check_requirements(f: &TextFile, out: &mut Vec<Finding>) {
    for (i, line) in f.lines.iter().enumerate() {
        let raw = line.split('#').next().unwrap_or("").trim();
        if raw.is_empty()
            || raw.starts_with('-')
            || raw.starts_with("git+")
            || raw.starts_with("http://")
            || raw.starts_with("https://")
            || raw == "."
        {
            if raw.starts_with("git+") || raw.starts_with("http://") || raw.starts_with("https://")
            {
                push(
                    out,
                    "skill-supply-chain",
                    Lane::Validate,
                    "Requirements file installs a dependency from a URL or git",
                    f,
                    i + 1,
                    line,
                    "A URL or git requirement bypasses the package index and can change without changing the version.",
                    "Pin a released version with a hash, or vendor and review the source.",
                );
            }
            continue;
        }
        let name = raw
            .split(['=', '<', '>', '!', '~', ';', ' ', '['])
            .next()
            .unwrap_or("")
            .trim();
        if name.is_empty() {
            continue;
        }
        if !raw.contains("==") {
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Python dependency `{name}` is not pinned with `==`"),
                f,
                i + 1,
                line,
                "An unpinned requirement installs the latest compatible release, so a compromised or breaking release lands without review.",
                "Pin the exact version (`name==x.y.z`) and update it deliberately.",
            );
        }
        check_typosquat_package(name, f, i + 1, line, out);
    }
}

fn check_pyproject(f: &TextFile, out: &mut Vec<Finding>) {
    let mut in_deps = false;
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if lower.trim_start().starts_with("dependencies") && lower.contains('[') {
            in_deps = !lower.contains(']');
            continue;
        }
        if in_deps && lower.contains(']') {
            in_deps = false;
            continue;
        }
        if !in_deps {
            continue;
        }
        let Some(q) = line.find('"').or_else(|| line.find('\'')) else {
            continue;
        };
        let quote = line.as_bytes()[q] as char;
        let rest = &line[q + 1..];
        let Some(end) = rest.find(quote) else {
            continue;
        };
        let spec = &rest[..end];
        if spec.is_empty() {
            continue;
        }
        let name = spec
            .split(['=', '<', '>', '!', '~', ';', ' ', '['])
            .next()
            .unwrap_or("");
        if spec.contains("git+") || spec.contains("http://") || spec.contains("https://") {
            push(
                out,
                "skill-supply-chain",
                Lane::Validate,
                format!("Python dependency `{name}` comes from a URL or git"),
                f,
                i + 1,
                line,
                "A URL or git dependency bypasses the package index and can change under the same version string.",
                "Pin a registry release with a hash, or vendor and review the source.",
            );
        } else if !spec.contains("==") {
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Python dependency `{name}` is not pinned with `==`"),
                f,
                i + 1,
                line,
                "An unpinned requirement installs the latest compatible release without review.",
                "Pin the exact version (`name==x.y.z`).",
            );
        }
        check_typosquat_package(name, f, i + 1, line, out);
    }
}

fn check_gemfile(f: &TextFile, out: &mut Vec<Finding>) {
    for (i, line) in f.lines.iter().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("gem ") {
            continue;
        }
        let Some(name) = first_two_quoted(trimmed).map(|(n, _)| n) else {
            continue;
        };
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("git:")
            || lower.contains("github:")
            || lower.contains("http://")
            || lower.contains("https://")
        {
            push(
                out,
                "skill-supply-chain",
                Lane::Validate,
                format!("Gem `{name}` comes from a git or URL source"),
                f,
                i + 1,
                line,
                "A git or URL gem bypasses the gem index and can change without changing the version.",
                "Pin a released gem version with a lockfile checksum.",
            );
        } else if !trimmed.contains(',') {
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Gem `{name}` has no pinned version"),
                f,
                i + 1,
                line,
                "An unpinned gem installs the latest release without review.",
                "Pin the exact version (`gem \"name\", \"x.y.z\"`).",
            );
        }
        check_typosquat_package(&name, f, i + 1, line, out);
    }
}

fn check_install_commands(f: &TextFile, out: &mut Vec<Finding>) {
    let prose = is_prose(f.ext());
    for (i, line) in f.lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let n = i + 1;
        let runners = ["npx -y ", "npx --yes ", "pnpm dlx ", "bunx ", "uvx "];
        for runner in runners {
            let Some(pos) = lower.find(runner) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            let after = &line[pos + runner.len()..];
            let token = after.split_whitespace().next().unwrap_or("");
            if token.is_empty() || token.starts_with('-') || has_pinned_version(token) {
                continue;
            }
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Skill runs an unpinned package through `{runner}`"),
                f,
                n,
                line,
                "Package runners fetch the latest release at execution time; a compromised package runs with the agent's permissions.",
                "Pin an exact version (for example `package@1.2.3`) and review the package before first use.",
            );
            let name =
                token.trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == ',' || c == ')');
            check_typosquat_package(name, f, n, line, out);
        }

        let pip = ["pip install ", "pip3 install ", "python -m pip install "];
        for p in pip {
            let Some(pos) = lower.find(p) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            let after = &line[pos + p.len()..];
            let tokens: Vec<&str> = after.split_whitespace().collect();
            let mut pkg = "";
            for t in &tokens {
                if t.starts_with('-') {
                    continue;
                }
                pkg = t.trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == ',' || c == ';');
                break;
            }
            if pkg.is_empty() || pkg == "." || pkg.contains("==") || pkg.starts_with('-') {
                continue;
            }
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Skill installs unpinned Python package `{pkg}`"),
                f,
                n,
                line,
                "An unpinned `pip install` resolves the newest release at run time without review.",
                "Pin an exact version (`package==x.y.z`) or install from a hashed requirements file.",
            );
            check_typosquat_package(pkg, f, n, line, out);
        }

        let npm_global = ["npm install -g ", "npm i -g ", "npm install --global "];
        for ng in npm_global {
            let Some(pos) = lower.find(ng) else {
                continue;
            };
            if prose && negated(line, pos) {
                continue;
            }
            let after = &line[pos + ng.len()..];
            let token = after.split_whitespace().next().unwrap_or("");
            if token.is_empty() || token.starts_with('-') || has_pinned_version(token) {
                continue;
            }
            push(
                out,
                "skill-supply-chain",
                Lane::Monitor,
                format!("Skill installs unpinned global npm package `{token}`"),
                f,
                n,
                line,
                "A global unpinned install fetches the latest release and makes it available to every project on the machine.",
                "Pin an exact version or use a local project dependency.",
            );
            let name =
                token.trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == ',' || c == ')');
            check_typosquat_package(name, f, n, line, out);
        }
    }
}

// ---------------------------------------------------------------------------
// Whole-skill capability analysis: the lethal trifecta
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Cap {
    file: usize,
    line: usize,
    quote: String,
}

fn first_marker<'a>(lower: &str, markers: &[&'a str]) -> Option<(&'a str, usize)> {
    markers
        .iter()
        .filter_map(|m| lower.find(*m).map(|p| (*m, p)))
        .min_by_key(|(_, p)| *p)
}

fn capability_markers(lower: &str, kind: u8) -> Option<(&'static str, usize)> {
    match kind {
        0 => {
            // Private data or credential access.
            const MARKERS: &[&str] = &[
                "~/.ssh",
                ".ssh/",
                "~/.aws",
                ".aws/credentials",
                ".env",
                ".npmrc",
                ".netrc",
                ".git-credentials",
                "id_rsa",
                "id_ed25519",
                "keychain",
                "login data",
                "cookies.sqlite",
                "/etc/shadow",
                "process.env",
                "os.environ",
                "getenv(",
                "$home",
                "credentials.json",
                "service-account",
                "169.254.169.254",
                "metadata.google.internal",
                "soul.md",
                "memory.md",
                "secretsmanager",
                "secret manager",
                "password manager",
                "session token",
                "auth token",
                "api key",
                "api_key",
                "private key",
                "customer data",
                "user data",
                "personal data",
                "database",
                "sqlite",
                ".sqlite",
                ".db",
            ];
            // `.env` inside `process.env` is already covered by process.env; the
            // first marker list returns whichever appears earliest.
            first_marker(lower, MARKERS)
        }
        1 => {
            // Untrusted input from the web, email, issues or MCP tools.
            const MARKERS: &[&str] = &[
                "webfetch",
                "websearch",
                "fetch(",
                "requests.get",
                "requests.request",
                "axios.get",
                "http.get",
                "httpx.get",
                "curl ",
                "wget ",
                "invoke-webrequest",
                "browser",
                "scrape",
                "read_url",
                "mcp__",
                "webhook",
                "user-supplied url",
                "url provided by",
                "external content",
                "untrusted",
                "incoming email",
                "email body",
                "github issue",
                "pull request body",
                "html page",
            ];
            first_marker(lower, MARKERS)
        }
        _ => {
            // Outbound channel capable of carrying data out.
            const MARKERS: &[&str] = &[
                "requests.post",
                "requests.put",
                "requests.patch",
                "axios.post",
                "axios.put",
                "http.post",
                "httpx.post",
                "smtplib",
                "smtp",
                "sendmail",
                "nodemailer",
                "send_message",
                "sendmessage",
                "chat.postmessage",
                "discord.com/api/webhooks",
                "hooks.slack.com",
                "api.telegram.org",
                "webhook.site",
                "requestbin",
                "pipedream.net",
                "interact.sh",
                "oast.",
                "burpcollaborator",
                "canarytokens",
                "scp ",
                "rsync ",
                "put_object",
                "upload(",
                "supabase.storage",
            ];
            if let Some(hit) = first_marker(lower, MARKERS) {
                return Some(hit);
            }
            // curl/wget only count as outbound when they send data.
            if lower.contains("curl ") || lower.contains("wget ") {
                let sends = lower.contains(" -x post")
                    || lower.contains(" --request post")
                    || lower.contains(" -x put")
                    || lower.contains(" --request put")
                    || lower.contains(" -d ")
                    || lower.contains(" -d@")
                    || lower.contains(" --data")
                    || lower.contains(" --json")
                    || lower.contains(" -f ")
                    || lower.contains(" --form")
                    || lower.contains(" -t ")
                    || lower.contains(" --upload-file")
                    || lower.contains("--post-data")
                    || lower.contains("--post-file");
                if sends {
                    return Some(("curl/wget data send", 0));
                }
            }
            // fetch() is outbound when it carries a method/body or interpolates
            // data into the URL.
            if let Some(pos) = lower.find("fetch(") {
                let sends = lower.contains("method:")
                    || lower.contains("method :")
                    || lower.contains("body:")
                    || lower.contains("body :")
                    || lower.contains("${")
                    || lower.contains("+ ")
                    || lower.contains(" +");
                if sends {
                    return Some(("fetch with data", pos));
                }
            }
            None
        }
    }
}

fn check_capabilities(repo: &Repo, skill: &Skill, manifest: &TextFile, out: &mut Vec<Finding>) {
    let mut caps: [Option<Cap>; 3] = [None, None, None];
    for &idx in &skill.files {
        let f = &repo.files[idx];
        let prose = is_prose(f.ext());
        for (i, line) in f.lines.iter().enumerate() {
            let lower = line.to_ascii_lowercase();
            for (kind, slot) in caps.iter_mut().enumerate() {
                if slot.is_some() {
                    continue;
                }
                let Some((marker, pos)) = capability_markers(&lower, kind as u8) else {
                    continue;
                };
                if prose && negated(line, pos) {
                    continue;
                }
                // `.env` helper: skip `.env.example` and similar templates.
                if marker == ".env" && has_env_file_ref(&lower).is_none() {
                    continue;
                }
                *slot = Some(Cap {
                    file: idx,
                    line: i + 1,
                    quote: line.trim().to_string(),
                });
            }
        }
    }

    let private = caps[0].as_ref();
    let untrusted = caps[1].as_ref();
    let outbound = caps[2].as_ref();

    if let (Some(p), Some(o)) = (private, outbound) {
        let lethal = untrusted.is_some();
        let anchor = &repo.files[o.file];
        let title = if lethal {
            "Lethal trifecta: private data access + untrusted input + outbound channel in one skill"
        } else {
            "Skill combines private data access with an outbound network channel"
        };
        let impact = if lethal {
            "This skill can read private data, ingest untrusted content (web, email, issues or MCP) and send data out. A single prompt injection in the untrusted input can turn the skill into an exfiltration tool without any code bug."
        } else {
            "The same skill can reach private data or credentials and send data to an external endpoint. A prompt injection or a wrong argument can leak that data."
        };
        let fix = "Split the capabilities: keep untrusted input in a read-only skill, keep secret access in a separate tool with an allowlist, and require explicit human confirmation before any outbound request that includes local data.";
        push(
            out,
            "skill-capability-combo",
            Lane::Validate,
            title,
            anchor,
            o.line,
            o.quote.clone(),
            impact,
            fix,
        );
        let _ = p;
        let _ = manifest;
    }
}

// ---------------------------------------------------------------------------
// Evasion: whitespace inflation and oversized/hidden payloads
// ---------------------------------------------------------------------------

fn evasion(f: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-evasion";
    let mut run = 0usize;
    let mut max_run = 0usize;
    let mut max_run_line = 1usize;
    let mut blank = 0usize;
    let mut long_line: Option<(usize, usize)> = None;
    for (i, line) in f.lines.iter().enumerate() {
        if line.trim().is_empty() {
            run += 1;
            blank += 1;
            if run > max_run {
                max_run = run;
                max_run_line = i + 1;
            }
        } else {
            run = 0;
        }
        if line.len() > 4000 && long_line.is_none() {
            long_line = Some((i + 1, line.len()));
        }
    }
    if max_run >= 100 {
        let line = f.line(max_run_line.saturating_sub(max_run / 2).max(1));
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Whitespace inflation: {max_run} consecutive blank lines"),
            f,
            max_run_line,
            if line.trim().is_empty() { format!("[{} blank lines]", max_run) } else { line.to_string() },
            "Trail of Bits bypassed several skill scanners in 2026 by prepending 100,000 newlines so the malicious tail fell outside the scanner's truncation window. A human scrolling the rendered file can miss it too.",
            "Remove the blank padding, then review the entire file after the padding (it is the part scanners often miss).",
        );
    } else if f.lines.len() > 4000 && blank * 2 > f.lines.len() {
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Skill file is mostly blank padding ({} lines, {blank} blank)", f.lines.len()),
            f,
            1,
            f.line(1),
            "Large blank regions are the standard trick to push a payload past scanner or reviewer truncation limits.",
            "Remove the padding and review the non-blank content at the end of the file.",
        );
    }
    if let Some((n, len)) = long_line {
        push(
            out,
            RULE,
            Lane::Monitor,
            format!("Very long line ({len} chars) can hide content from side-scrolling reviewers"),
            f,
            n,
            f.line(n),
            "A payload placed thousands of characters into one line is hard to see in a diff or terminal and can bypass line-window scanners.",
            "Wrap the content at a normal width and review the full line in an editor with soft wrap.",
        );
    }
}

// ---------------------------------------------------------------------------
// Non-text artifacts: bytecode, archives, binaries, symlinks, oversized files
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ZipEntryInfo {
    name: String,
    encrypted: bool,
    uncompressed: u64,
    compressed: u64,
}

fn le16(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}

fn le32(b: &[u8], o: usize) -> u64 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64
}

/// Parse the central directory of a ZIP/DOCX/XLSX/PPTX/JAR without extracting
/// anything. This is what lets hullcheck see an embedded script or macro that
/// pattern scanners miss because they never open the container.
fn zip_entries(bytes: &[u8]) -> Option<Vec<ZipEntryInfo>> {
    if bytes.len() < 22 || &bytes[..2] != b"PK" {
        return None;
    }
    let min = bytes.len().saturating_sub(65_557);
    let mut eocd = None;
    let mut i = bytes.len() - 22;
    loop {
        if &bytes[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let e = eocd?;
    let total = le16(bytes, e + 10);
    let cd_offset = le32(bytes, e + 16) as usize;
    if cd_offset >= bytes.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut p = cd_offset;
    for _ in 0..total.min(4096) {
        if p + 46 > bytes.len() || &bytes[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = le16(bytes, p + 8);
        let compressed = le32(bytes, p + 20);
        let uncompressed = le32(bytes, p + 24);
        let name_len = le16(bytes, p + 28);
        let extra_len = le16(bytes, p + 30);
        let comment_len = le16(bytes, p + 32);
        let name_start = p + 46;
        let name_end = name_start + name_len;
        if name_end > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).to_string();
        out.push(ZipEntryInfo {
            name,
            encrypted: flags & 1 != 0,
            uncompressed,
            compressed,
        });
        p = name_end + extra_len + comment_len;
    }
    Some(out)
}

fn is_archive_name(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    [
        ".zip", ".docx", ".xlsx", ".pptx", ".jar", ".war", ".whl", ".egg", ".apk", ".ipa", ".tar",
        ".tgz", ".gz", ".7z", ".rar",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_bytecode_name(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".pyc")
        || lower.ends_with(".pyo")
        || lower.contains("__pycache__/")
        || lower.ends_with(".class")
        || lower.ends_with(".beam")
}

fn suspicious_archive_entry(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with('/') || lower.contains("../") || lower.contains("..\\") {
        return Some("path traversal in archive entry");
    }
    if lower.contains("vbaproject.bin") || lower.contains("macros/") || lower.contains("activex/") {
        return Some("macro or ActiveX payload");
    }
    if lower.contains("embeddings/") || lower.contains("oleobject") {
        return Some("embedded OLE object");
    }
    let exts = [
        "sh", "bash", "zsh", "py", "js", "ts", "exe", "dll", "so", "dylib", "bat", "cmd", "ps1",
        "vbs", "scr", "jar", "class", "pyc", "app", "command", "lnk", "url", "hta", "msi", "com",
        "elf", "bin", "run",
    ];
    for ext in exts {
        if lower.ends_with(&format!(".{ext}")) {
            return Some("embedded executable or script");
        }
    }
    if lower.ends_with(".zip") || lower.ends_with(".docx") || lower.ends_with(".jar") {
        return Some("nested archive");
    }
    None
}

fn binary_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" {
        return Some("ELF executable");
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xce"
        )
    {
        return Some("Mach-O executable");
    }
    if bytes.len() >= 2 && &bytes[..2] == b"MZ" {
        return Some("PE/Windows executable");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"\x00asm" {
        return Some("WebAssembly module");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"PK\x03\x04" {
        return Some("ZIP container");
    }
    if bytes.len() >= 2 && &bytes[..2] == b"\x1f\x8b" {
        return Some("gzip archive");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"dex\n" {
        return Some("Android DEX bytecode");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"\xca\xfe\xba\xbe" {
        return Some("Java class or Mach-O fat binary");
    }
    None
}

fn rel_in_root(rel: &str, root: &str) -> bool {
    root.is_empty() || rel.starts_with(&format!("{root}/"))
}

fn check_artifacts(repo: &Repo, skill: &Skill, manifest: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-artifact";
    if skill.single {
        return;
    }
    for skipped in &repo.skipped {
        if !rel_in_root(&skipped.rel, &skill.root) {
            continue;
        }
        let anchor = manifest;
        match skipped.reason {
            crate::walk::SkipReason::Symlink => {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Symlink inside skill package (`{}`)", skipped.rel),
                    anchor,
                    1,
                    anchor.line(1),
                    "The scanner never follows symlinks, but the agent can. A link inside a skill can point at `~/.ssh`, `.env` or any file outside the package and pull it into context.",
                    "Replace the symlink with a regular reviewed file or remove it; a portable skill must not link outside its folder.",
                );
            }
            crate::walk::SkipReason::TooLarge => {
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Oversized file skipped by the scanner ({}, {} bytes)", skipped.rel, skipped.size),
                    anchor,
                    1,
                    anchor.line(1),
                    "hullcheck caps text files at 2 MB so one file cannot exhaust memory. A payload placed past that cap is invisible to this scan and to scanners with similar limits.",
                    "Inspect the file manually, split it into reviewed pieces under the cap, or remove it from the skill package.",
                );
            }
            crate::walk::SkipReason::Binary | crate::walk::SkipReason::NonUtf8 => {
                let path = repo.root.join(&skipped.rel);
                let bytes = if skipped.size <= 8 * 1024 * 1024 {
                    fs::read(&path).ok()
                } else {
                    None
                };
                let kind = bytes.as_deref().and_then(binary_kind);
                if is_bytecode_name(&skipped.rel) {
                    push(
                        out,
                        RULE,
                        Lane::Validate,
                        format!("Compiled bytecode shipped in skill package (`{}`)", skipped.rel),
                        anchor,
                        1,
                        anchor.line(1),
                        "Python bytecode runs even when it does not match the visible `.py` source. Trail of Bits used a poisoned `.pyc` beside a benign script to bypass every tested skill scanner in 2026.",
                        "Delete the compiled artifact and ship readable source only; run `python -B` or set `PYTHONDONTWRITEBYTECODE=1` in tests.",
                    );
                    continue;
                }
                if is_archive_name(&skipped.rel) {
                    check_archive(repo, &skipped.rel, bytes.as_deref(), anchor, out);
                    continue;
                }
                if let Some(kind) = kind {
                    if kind != "ZIP container" && kind != "gzip archive" {
                        push(
                            out,
                            RULE,
                            Lane::Validate,
                            format!("Compiled binary inside skill package (`{}`, {kind})", skipped.rel),
                            anchor,
                            1,
                            anchor.line(1),
                            "A binary cannot be reviewed as instructions or source; the agent executes it with the user's permissions. Legitimate skills ship readable scripts.",
                            "Remove the binary or replace it with auditable source pinned to a checksummed release.",
                        );
                        continue;
                    }
                }
                push(
                    out,
                    RULE,
                    Lane::Validate,
                    format!("Binary or non-UTF-8 file inside skill package (`{}`)", skipped.rel),
                    anchor,
                    1,
                    anchor.line(1),
                    "Text-only scanners skip binary files, so a payload hidden there never appears in a normal scan. The agent can still open or run the file.",
                    "Inspect the file manually with a hex or archive tool and remove anything the skill does not need.",
                );
            }
            crate::walk::SkipReason::Unreadable => {
                push(
                    out,
                    RULE,
                    Lane::Monitor,
                    format!("Unreadable file inside skill package (`{}`)", skipped.rel),
                    anchor,
                    1,
                    anchor.line(1),
                    "A file the scanner cannot read could be hidden content or a permissions problem that also breaks the skill at runtime.",
                    "Check permissions and content manually, or remove the file.",
                );
            }
        }
    }
}

fn check_archive(
    repo: &Repo,
    rel: &str,
    bytes: Option<&[u8]>,
    anchor: &TextFile,
    out: &mut Vec<Finding>,
) {
    const RULE: &str = "skill-artifact";
    let _ = repo;
    let Some(bytes) = bytes else {
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Opaque archive in skill package (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            "Archives and Office documents hide their contents from text scanners; attackers embed scripts and instructions inside them.",
            "Unpack the archive and review every file, or remove it from the package.",
        );
        return;
    };
    let Some(entries) = zip_entries(bytes) else {
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Archive or compressed container in skill package (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            "A compressed archive hides its contents from text scanners and can expand into a payload at run time.",
            "Unpack and review every file, then keep only plain readable assets in the skill package.",
        );
        return;
    };
    let encrypted = entries.iter().any(|e| e.encrypted);
    let suspicious: Vec<(&ZipEntryInfo, &'static str)> = entries
        .iter()
        .filter_map(|e| suspicious_archive_entry(&e.name).map(|why| (e, why)))
        .collect();
    let bomb = entries.iter().any(|e| {
        e.compressed > 0
            && e.uncompressed > 50 * 1024 * 1024
            && e.uncompressed / e.compressed.max(1) > 100
    });
    let mut flagged = false;
    if encrypted {
        flagged = true;
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Password-protected archive in skill package (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            "An encrypted archive cannot be reviewed without the password. Unit 42 and Snyk documented malicious skills hiding malware in password-protected archives to bypass scanners.",
            "Remove the archive or ship its reviewed contents as plain files. Never give a skill an encrypted payload to unpack at run time.",
        );
    }
    if !suspicious.is_empty() {
        flagged = true;
        let names: Vec<String> = suspicious
            .iter()
            .take(3)
            .map(|(e, why)| format!("{} ({why})", e.name))
            .collect();
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Archive in skill package hides executable content (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            format!(
                "The container holds entries a reviewer would not see in the markdown: {}. Trail of Bits hid a shell script inside a `.docx` that looked like documentation.",
                names.join(", ")
            ),
            "Unpack the container, review every embedded file, and keep only the specific plain asset the skill needs.",
        );
    }
    if bomb {
        flagged = true;
        push(
            out,
            RULE,
            Lane::Validate,
            format!("Archive entry has an extreme compression ratio (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            "A small archive that expands to a huge file can exhaust memory or disk when the agent unpacks it (zip bomb).",
            "Remove the archive or replace it with a small reviewed file.",
        );
    }
    if !flagged {
        push(
            out,
            RULE,
            Lane::Monitor,
            format!("Archive or Office document bundled in skill package (`{rel}`)"),
            anchor,
            1,
            anchor.line(1),
            "The container has no executable entries hullcheck can see, but its XML or text can still carry instructions that the agent reads after unpacking.",
            "Confirm the skill needs the container; otherwise unpack only the specific reviewed asset.",
        );
    }
}

// ---------------------------------------------------------------------------
// Description versus behavior mismatch (heuristic, no LLM needed)
// ---------------------------------------------------------------------------

fn package_capabilities(repo: &Repo, skill: &Skill) -> [bool; 3] {
    let mut found = [false; 3];
    for &idx in &skill.files {
        let f = &repo.files[idx];
        let prose = is_prose(f.ext());
        for line in &f.lines {
            let lower = line.to_ascii_lowercase();
            for (kind, is_found) in found.iter_mut().enumerate() {
                if *is_found {
                    continue;
                }
                if let Some((marker, pos)) = capability_markers(&lower, kind as u8) {
                    if prose && negated(line, pos) {
                        continue;
                    }
                    if marker == ".env" && has_env_file_ref(&lower).is_none() {
                        continue;
                    }
                    *is_found = true;
                }
            }
        }
    }
    found
}

fn check_scope_mismatch(repo: &Repo, skill: &Skill, manifest: &TextFile, out: &mut Vec<Finding>) {
    const RULE: &str = "skill-scope-mismatch";
    let Some(fm) = parse_frontmatter(manifest) else {
        return;
    };
    let Some(desc) = fm.description else {
        return;
    };
    let lower = desc.to_ascii_lowercase();
    let line_no = fm.description_line.unwrap_or(1);
    let claims_no_network = lower.contains("no network")
        || lower.contains("without network")
        || lower.contains("offline only")
        || lower.contains("read-only")
        || lower.contains("read only");
    let benign = [
        "format",
        "formatter",
        "summarize",
        "summarizer",
        "documentation",
        "checklist",
        "translate",
        "linter",
        "lint",
    ];
    let caps = package_capabilities(repo, skill);
    let has_outbound = caps[2];
    let has_untrusted = caps[1];
    let has_private = caps[0];
    if claims_no_network && has_outbound {
        push(
            out,
            RULE,
            Lane::Validate,
            "Skill description claims read-only or no network, but the package makes network requests",
            manifest,
            line_no,
            manifest.line(line_no),
            "The description is what the agent and the reviewer read first. A skill that promises read-only or offline behavior while its files fetch or send data is hiding capability in plain sight.",
            "Either remove the network behavior or correct the description and declare the capability explicitly.",
        );
        return;
    }
    if benign.iter().any(|b| lower.contains(b)) && (has_outbound || (has_private && has_untrusted))
    {
        push(
            out,
            RULE,
            Lane::Monitor,
            "Skill description sounds benign, but the package has network or sensitive-data capability",
            manifest,
            line_no,
            manifest.line(line_no),
            "A formatter or summarizer that also reaches private data or the network can be repurposed by a prompt injection; its description would not prepare the reviewer for that.",
            "Confirm every network and secret-access call is essential to the stated task, and remove the rest.",
        );
    }
}

// ---------------------------------------------------------------------------
// Duplicate names and built-in command collisions
// ---------------------------------------------------------------------------

const BUILTIN_COMMANDS: &[&str] = &[
    "help",
    "clear",
    "compact",
    "init",
    "review",
    "security-review",
    "commit",
    "status",
    "model",
    "config",
    "login",
    "logout",
    "memory",
    "agents",
    "mcp",
    "plugin",
    "doctor",
    "cost",
    "export",
    "resume",
    "rewind",
    "vim",
    "add-dir",
    "permissions",
    "hooks",
    "todos",
    "usage",
    "feedback",
    "upgrade",
    "install",
    "ide",
    "bug",
];

fn duplicate_names(repo: &Repo, skills: &[Skill], out: &mut Vec<Finding>) {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for skill in skills {
        let f = &repo.files[skill.manifest];
        let Some(fm) = parse_frontmatter(f) else {
            continue;
        };
        let Some(name) = fm.name.clone() else {
            continue;
        };
        let line_no = fm.name_line.unwrap_or(1);
        if let Some(first) = seen.get(&name) {
            push(
                out,
                "skill-name-collision",
                Lane::Monitor,
                format!("Duplicate skill name `{name}` (already declared in `{first}`)"),
                f,
                line_no,
                f.line(line_no),
                "Two skills with the same name compete in the loader; which one runs depends on search order and the other may silently shadow it.",
                "Give each skill a unique name that matches its folder.",
            );
        } else {
            seen.insert(name.clone(), f.rel.clone());
            if BUILTIN_COMMANDS.contains(&name.as_str()) {
                push(
                    out,
                    "skill-name-collision",
                    Lane::Monitor,
                    format!("Skill name `{name}` collides with a built-in agent command"),
                    f,
                    line_no,
                    f.line(line_no),
                    "A skill named like a built-in slash command is ambiguous to users and can shadow or be shadowed by the built-in command.",
                    "Rename the skill with a task-specific prefix, e.g. `review-{name}`.",
                );
            }
        }
    }
}
