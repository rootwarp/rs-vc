//! Release-input gate for #1572.
//!
//! The release build may depend only on pinned inputs: the channel in
//! `rust-toolchain.toml`, a digest-pinned builder image, `Cargo.lock`
//! (`--locked`), `SOURCE_DATE_EPOCH`, remapped paths, `CARGO_INCREMENTAL=0`,
//! and one codegen unit. `fuzz/` and `bench/verify-ipc` keep their own
//! lockfiles and are not part of this check.

use crate::Violation;
use std::path::{Path, PathBuf};

const DIGEST_LEN: usize = 64;

/// What `rust-toolchain.toml` pins. CI still installs `toolchain: stable`.
/// [`rustc_release`] is that channel, or a reason it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainPin {
    pub channel: String,
}

/// The `rustc` release in `rustc --version` or in a `release:` line of `rustc -vV`.
pub fn rustc_release(version: &str) -> Option<&str> {
    for line in version.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("release:") {
            let release = rest.trim();
            if !release.is_empty() {
                return Some(release);
            }
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("rustc") {
            return parts.next();
        }
    }
    None
}

/// Component names in `required` that `installed` does not list.
pub fn components_cover(installed: &str, required: &[&str]) -> Vec<String> {
    required
        .iter()
        .filter(|name| !installed.lines().any(|line| line.contains(**name)))
        .map(|name| (*name).to_owned())
        .collect()
}

/// Findings for one repository. An unreadable required file is `Err`.
pub fn check_repo(root: &Path) -> Result<Vec<Violation>, String> {
    let mut out = Vec::new();
    let pin = read_toolchain(root);
    if let Err(message) = &pin {
        out.push(violation(root, "rust-toolchain.toml", message.clone()));
    }
    out.extend(profile_violations(root)?);
    out.extend(dockerfile_violations(root)?);
    if let Ok(pin) = &pin {
        out.extend(chef_channel_violations(root, &pin.channel)?);
    }
    out.extend(dockerignore_violations(root)?);
    out.extend(workflow_text_violations(root)?);
    out.extend(script_violations(root)?);
    Ok(out)
}

/// `Ok(())` when `version` is the channel of `root/rust-toolchain.toml`.
pub fn check_rustc_version(root: &Path, version: &str) -> Result<(), String> {
    let pin = read_toolchain(root)?;
    let got = rustc_release(version).unwrap_or("(no release)");
    if got == pin.channel {
        Ok(())
    } else {
        Err(format!(
            "rustc release {got} is not the channel {} of rust-toolchain.toml",
            pin.channel
        ))
    }
}

fn read_toolchain(root: &Path) -> Result<ToolchainPin, String> {
    let text = read_required(root, "rust-toolchain.toml")?;
    let value: toml::Value =
        toml::from_str(&text).map_err(|err| format!("rust-toolchain.toml: {err}"))?;
    let table = value
        .get("toolchain")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| "rust-toolchain.toml has no [toolchain] table".to_owned())?;
    let channel = table
        .get("channel")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| "rust-toolchain.toml pins no channel".to_owned())?;
    if !is_release_channel(channel) {
        return Err(format!(
            "rust-toolchain.toml channel {channel} is not a release (major.minor.patch)"
        ));
    }
    let components = table
        .get("components")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "rust-toolchain.toml lists no components".to_owned())?;
    let names: Vec<&str> = components.iter().filter_map(toml::Value::as_str).collect();
    for required in ["rustfmt", "clippy"] {
        if !names.contains(&required) {
            return Err(format!("rust-toolchain.toml omits component {required}"));
        }
    }
    Ok(ToolchainPin {
        channel: channel.to_owned(),
    })
}

fn is_release_channel(channel: &str) -> bool {
    let mut parts = channel.split('.');
    let three = [parts.next(), parts.next(), parts.next()];
    parts.next().is_none()
        && three.iter().all(|part| {
            part.is_some_and(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        })
}

fn profile_violations(root: &Path) -> Result<Vec<Violation>, String> {
    let text = read_required(root, "Cargo.toml")?;
    let value: toml::Value = toml::from_str(&text).map_err(|err| format!("Cargo.toml: {err}"))?;
    let mut out = Vec::new();
    let release = value
        .get("profile")
        .and_then(|profile| profile.get("release"));
    let Some(release) = release else {
        out.push(violation(
            root,
            "Cargo.toml",
            "[profile.release] is missing; codegen-units must be 1".to_owned(),
        ));
        return Ok(out);
    };
    match release
        .get("codegen-units")
        .and_then(toml::Value::as_integer)
    {
        Some(1) => {}
        other => out.push(violation(
            root,
            "Cargo.toml",
            format!("[profile.release] codegen-units must be 1, got {other:?}"),
        )),
    }
    if release.get("incremental").and_then(toml::Value::as_bool) == Some(true) {
        out.push(violation(
            root,
            "Cargo.toml",
            "[profile.release] incremental must not be true".to_owned(),
        ));
    }
    Ok(out)
}

fn dockerfile_violations(root: &Path) -> Result<Vec<Violation>, String> {
    let text = read_required(root, "Dockerfile")?;
    Ok(dockerfile_findings(&text)
        .into_iter()
        .map(|message| violation(root, "Dockerfile", message))
        .collect())
}

fn dockerfile_findings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stages = Vec::new();
    let lines = logical_lines(text);
    for line in &lines {
        let words = shell_words(line);
        if words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
        {
            match from_reference(&words, &stages) {
                Ok(name) => {
                    if let Some(name) = name {
                        stages.push(name);
                    }
                }
                Err(message) => out.push(message),
            }
        }
        if words.first().is_some_and(|word| {
            word.eq_ignore_ascii_case("COPY") || word.eq_ignore_ascii_case("ADD")
        }) {
            if let Some(message) = copy_from_unpinned(&words, &stages) {
                out.push(message);
            }
        }
        if words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("RUN"))
        {
            let script = line
                .split_once(char::is_whitespace)
                .map(|(_, rest)| rest)
                .unwrap_or("");
            for command in split_commands(script) {
                if let Some(message) = unlocked_cargo(&command) {
                    out.push(message);
                }
            }
        }
    }
    let body = lines.join("\n");
    for needle in DOCKER_NEEDLES {
        if !body.contains(needle) {
            out.push(format!("Dockerfile omits {needle}"));
        }
    }
    out
}

const DOCKER_NEEDLES: [&str; 6] = [
    "SOURCE_DATE_EPOCH",
    "CARGO_INCREMENTAL=0",
    "--remap-path-prefix=/app=/build",
    "--remap-path-prefix=/usr/local/cargo=/cargo",
    "--remap-path-prefix=/usr/local/rustup=/rustup",
    "build-id=none",
];

fn chef_channel_violations(root: &Path, channel: &str) -> Result<Vec<Violation>, String> {
    let text = read_required(root, "Dockerfile")?;
    Ok(chef_channel_findings(&text, channel)
        .into_iter()
        .map(|message| violation(root, "Dockerfile", message))
        .collect())
}

/// The cargo-chef `FROM` must name `channel` and carry a digest.
fn chef_channel_findings(text: &str, channel: &str) -> Vec<String> {
    let Some(line) = logical_lines(text).into_iter().find(|line| {
        let words = shell_words(line);
        words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
            && line.contains("cargo-chef")
    }) else {
        return vec!["Dockerfile has no cargo-chef image".to_owned()];
    };
    if line.contains(channel) && shell_words(&line).iter().any(|word| image_is_pinned(word)) {
        Vec::new()
    } else {
        vec![format!(
            "cargo-chef image is not the pinned rustc {channel}"
        )]
    }
}

fn dockerignore_violations(root: &Path) -> Result<Vec<Violation>, String> {
    let text = read_required(root, ".dockerignore")?;
    if dockerignore_excludes_toolchain(&text) {
        Ok(Vec::new())
    } else {
        Ok(vec![violation(
            root,
            ".dockerignore",
            "rust-toolchain.toml is copied into the image".to_owned(),
        )])
    }
}

fn dockerignore_excludes_toolchain(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#') && trimmed == "rust-toolchain.toml"
    })
}

fn from_reference(words: &[String], stages: &[String]) -> Result<Option<String>, String> {
    let mut index = 1;
    while index < words.len() && words[index].starts_with("--") {
        if !words[index].contains('=') {
            index += 1;
        }
        index += 1;
    }
    let Some(reference) = words.get(index) else {
        return Err("FROM has no image".to_owned());
    };
    let mut name = None;
    if words
        .get(index + 1)
        .is_some_and(|word| word.eq_ignore_ascii_case("AS"))
    {
        name = words.get(index + 2).cloned();
        if name.is_none() {
            return Err(format!("FROM {reference} has no stage name"));
        }
    }
    let pinned = reference == "scratch"
        || stages.iter().any(|stage| stage == reference)
        || image_is_pinned(reference);
    if !pinned {
        return Err(format!(
            "image is referenced by tag, not by digest: {reference}"
        ));
    }
    Ok(name)
}

fn image_is_pinned(reference: &str) -> bool {
    let Some((_, hex)) = reference.rsplit_once("@sha256:") else {
        return false;
    };
    hex.len() == DIGEST_LEN && hex.chars().all(|c| c.is_ascii_hexdigit())
}

fn copy_from_unpinned(words: &[String], stages: &[String]) -> Option<String> {
    let mut index = 1;
    while index < words.len() && words[index].starts_with("--") {
        let word = &words[index];
        if let Some(reference) = word.strip_prefix("--from=") {
            return unpinned_from(reference, stages);
        }
        if word == "--from" {
            let reference = words.get(index + 1)?;
            return unpinned_from(reference, stages);
        }
        index += if word.contains('=') { 1 } else { 2 };
    }
    None
}

/// A stage alias has no registry punctuation. Anything else must be a digest.
fn unpinned_from(reference: &str, stages: &[String]) -> Option<String> {
    let stage_alias = !reference.contains([':', '/', '@']);
    if stage_alias || stages.iter().any(|stage| stage == reference) || image_is_pinned(reference) {
        None
    } else {
        Some(format!(
            "image is referenced by tag, not by digest: {reference}"
        ))
    }
}

fn unlocked_cargo(command: &str) -> Option<String> {
    let words = shell_words(command);
    let mut index = 0;
    while index < words.len() && (is_assignment(&words[index]) || words[index].starts_with('-')) {
        index += 1;
    }
    if words.get(index).map(String::as_str) != Some("cargo") {
        return None;
    }
    index += 1;
    while index < words.len() && words[index].starts_with('-') {
        index += 1;
    }
    let kind = match (
        words.get(index).map(String::as_str),
        words.get(index + 1).map(String::as_str),
    ) {
        (Some("build"), _) => "cargo build",
        (Some("chef"), Some("cook")) => "cargo chef cook",
        _ => return None,
    };
    if words.iter().any(|word| word == "--locked") {
        None
    } else {
        Some(format!("{kind} without --locked"))
    }
}

fn is_assignment(word: &str) -> bool {
    word.contains('=') && !word.starts_with('-')
}

fn workflow_text_violations(root: &Path) -> Result<Vec<Violation>, String> {
    let mut out = Vec::new();
    let release = read_required(root, ".github/workflows/release.yml")?;
    for message in release_workflow_findings(&release) {
        out.push(violation(root, ".github/workflows/release.yml", message));
    }
    let docker = non_comment_text(&read_required(root, ".github/workflows/docker.yml")?);
    for needle in ["SOURCE_DATE_EPOCH=${{", "bash scripts/source-date-epoch.sh"] {
        if !docker.contains(needle) {
            out.push(violation(
                root,
                ".github/workflows/docker.yml",
                format!("docker.yml omits {needle}"),
            ));
        }
    }
    Ok(out)
}

fn release_workflow_findings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let body = non_comment_text(text);
    for needle in [
        "bash scripts/check-release-inputs.sh",
        "--installed-rustc",
        "bash scripts/release-repro-build.sh",
        "bash scripts/source-date-epoch.sh",
        "toolchain: stable",
    ] {
        if !body.contains(needle) {
            out.push(format!("release.yml omits {needle}"));
        }
    }
    out.extend(
        unlocked_script_lines(text)
            .into_iter()
            .map(|line| format!("cargo command without --locked: {line}")),
    );
    out
}

fn script_violations(root: &Path) -> Result<Vec<Violation>, String> {
    let mut out = Vec::new();
    let repro = read_required(root, "scripts/release-repro-build.sh")?;
    let repro_code = non_comment_text(&repro);
    for needle in [
        "CARGO_INCREMENTAL=0",
        "SOURCE_DATE_EPOCH",
        "--remap-path-prefix=",
        "build-id=none",
        "repro-stamp",
        "check-release-strings.sh",
    ] {
        if !repro_code.contains(needle) {
            out.push(violation(
                root,
                "scripts/release-repro-build.sh",
                format!("release build omits {needle}"),
            ));
        }
    }
    out.extend(unlocked_script_lines(&repro).into_iter().map(|line| {
        violation(
            root,
            "scripts/release-repro-build.sh",
            format!("cargo build without --locked: {line}"),
        )
    }));
    let strings = read_required(root, "scripts/check-release-strings.sh")?;
    for needle in ["strings", "/home/runner"] {
        if !strings.contains(needle) {
            out.push(violation(
                root,
                "scripts/check-release-strings.sh",
                format!("strings check omits {needle}"),
            ));
        }
    }
    Ok(out)
}

fn unlocked_script_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && (trimmed.contains("cargo build") || trimmed.contains("cargo chef cook"))
                && !trimmed.contains("--locked")
        })
        .map(|line| line.trim().to_owned())
        .collect()
}

fn read_required(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    std::fs::read_to_string(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))
}

fn violation(root: &Path, rel: &str, message: String) -> Violation {
    Violation {
        file: root.join(rel).display().to_string(),
        line: None,
        message,
    }
}

fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(body) = trimmed.strip_suffix('\\') {
            current.push_str(body.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn shell_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for ch in text.chars() {
        if let Some(mark) = quote {
            if ch == mark {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            ch if ch.is_whitespace() => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn split_commands(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = script.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        if let Some(mark) = quote {
            current.push(ch);
            if ch == mark {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '&' if chars.peek() == Some(&'&') => {
                chars.next();
                push_command(&mut out, &mut current);
            }
            '|' if chars.peek() == Some(&'|') => {
                chars.next();
                push_command(&mut out, &mut current);
            }
            ';' => push_command(&mut out, &mut current),
            _ => current.push(ch),
        }
    }
    push_command(&mut out, &mut current);
    out
}

fn push_command(out: &mut Vec<String>, current: &mut String) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_owned());
    }
    current.clear();
}

/// Args for `rustup run <channel> rustc --version`.
///
/// The channel name ignores `rust-toolchain.toml` in the working directory.
/// A bare `rustc` in this checkout reports the file's channel and cannot fail.
/// The name `stable` is not the pin when the two releases differ.
pub fn pinned_rustc_args(channel: &str) -> [String; 4] {
    [
        "run".to_owned(),
        channel.to_owned(),
        "rustc".to_owned(),
        "--version".to_owned(),
    ]
}

/// Args for the components of the pinned toolchain directory.
pub fn pinned_component_args(channel: &str) -> [String; 5] {
    [
        "component".to_owned(),
        "list".to_owned(),
        "--toolchain".to_owned(),
        channel.to_owned(),
        "--installed".to_owned(),
    ]
}

/// The pinned rustc and its components for `--installed-rustc`.
pub fn installed_toolchain(root: &Path) -> Result<(String, String), String> {
    let pin = read_toolchain(root)?;
    let rustc_args = pinned_rustc_args(&pin.channel);
    let component_args = pinned_component_args(&pin.channel);
    let rustc = command_output_strings("rustup", &rustc_args)?;
    let components = command_output_strings("rustup", &component_args)?;
    Ok((rustc, components))
}

fn non_comment_text(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn command_output_strings(program: &str, args: &[String]) -> Result<String, String> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    command_output(program, &refs)
}

fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|err| format!("cannot run {program}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Path of a repository argument, or `.` when the flag is absent.
pub fn repo_arg(args: &[PathBuf]) -> Result<PathBuf, String> {
    let mut repo = None;
    let mut index = 0;
    while index < args.len() {
        if args[index].as_os_str() == "--repo" {
            let Some(path) = args.get(index + 1) else {
                return Err("usage: check-release-inputs [--repo DIR] [--rustc-version TEXT | --installed-rustc]".to_owned());
            };
            repo = Some(path.clone());
            index += 2;
            continue;
        }
        index += 1;
    }
    Ok(repo.unwrap_or_else(|| PathBuf::from(".")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAD_DOCKERFILE: &str =
        include_str!("../../../../testing/fixtures/release-inputs-bad.Dockerfile");

    #[test]
    fn a_tag_and_an_unlocked_build_are_rejected() {
        let findings = dockerfile_findings(BAD_DOCKERFILE);
        assert!(
            findings
                .iter()
                .any(|item| item.contains("image is referenced by tag")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|item| item.contains("cargo build without --locked")),
            "{findings:?}"
        );
    }

    #[test]
    fn a_digest_and_a_locked_build_pass_the_image_rules() {
        let digest = "a".repeat(DIGEST_LEN);
        let text = format!(
            "FROM alpine:3.24@sha256:{digest} AS base\n\
             FROM base AS app\n\
             RUN echo ok && cargo build --release --locked\n\
             ENV SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0\n\
             ENV FLAGS=\"--remap-path-prefix=/app=/build --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup -C link-arg=-Wl,--build-id=none\"\n"
        );
        assert_eq!(dockerfile_findings(&text), Vec::<String>::new());
    }

    #[test]
    fn a_short_digest_is_rejected() {
        let findings = dockerfile_findings("FROM alpine:3.24@sha256:abcd\n");
        assert!(
            findings
                .iter()
                .any(|item| item.contains("image is referenced by tag")),
            "{findings:?}"
        );
    }

    #[test]
    fn release_profile_requires_one_codegen_unit() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[profile.release]\nincremental = true\n",
        )
        .unwrap();
        let findings = profile_violations(root.path()).unwrap();
        assert!(findings
            .iter()
            .any(|item| item.message.contains("codegen-units")));
        assert!(findings
            .iter()
            .any(|item| item.message.contains("incremental")));
    }

    #[test]
    fn the_channel_must_be_a_release_with_both_components() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\ncomponents = [\"rustfmt\"]\n",
        )
        .unwrap();
        let err = read_toolchain(root.path()).unwrap_err();
        assert!(err.contains("not a release"), "{err}");
    }

    #[test]
    fn rustc_drift_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"rustfmt\", \"clippy\"]\n",
        )
        .unwrap();
        let err = check_rustc_version(root.path(), "rustc 1.99.0 (abc 2026-09-28)").unwrap_err();
        assert!(err.contains("1.99.0"), "{err}");
        assert!(err.contains("1.100.1"), "{err}");
        assert!(check_rustc_version(root.path(), "rustc 1.100.1 (abc 2026-11-25)").is_ok());
    }

    #[test]
    fn component_names_must_be_installed() {
        assert_eq!(
            components_cover("rustfmt-x86_64\n", &["rustfmt", "clippy"]),
            vec!["clippy".to_owned()]
        );
        assert!(components_cover("rustfmt\nclippy\n", &["rustfmt", "clippy"]).is_empty());
    }

    #[test]
    fn the_repository_release_inputs_pass() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let findings = check_repo(&root).unwrap();
        assert!(findings.is_empty(), "{findings:#?}");
    }

    fn pinned_dockerfile(extra: &str) -> String {
        let digest = "a".repeat(DIGEST_LEN);
        format!(
            "FROM alpine:3.24@sha256:{digest} AS base\n\
             FROM base AS app\n\
             {extra}\n\
             ENV SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0\n\
             ENV FLAGS=\"--remap-path-prefix=/app=/build --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup -C link-arg=-Wl,--build-id=none\"\n"
        )
    }

    #[test]
    fn a_buildkit_run_flag_does_not_hide_an_unlocked_build() {
        let findings = dockerfile_findings(&pinned_dockerfile(
            "RUN --mount=type=cache,target=/tmp cargo build --release",
        ));
        assert!(
            findings
                .iter()
                .any(|item| item.contains("cargo build without --locked")),
            "{findings:?}"
        );
    }

    #[test]
    fn an_or_does_not_hide_an_unlocked_build() {
        let findings = dockerfile_findings(&pinned_dockerfile("RUN true || cargo build --release"));
        assert!(
            findings
                .iter()
                .any(|item| item.contains("cargo build without --locked")),
            "{findings:?}"
        );
    }

    #[test]
    fn a_locked_buildkit_run_passes() {
        let findings = dockerfile_findings(&pinned_dockerfile(
            "RUN --mount=type=cache,target=/tmp cargo build --release --locked",
        ));
        assert_eq!(findings, Vec::<String>::new());
    }

    #[test]
    fn a_copy_from_a_tag_is_rejected() {
        let findings = dockerfile_findings(&pinned_dockerfile(
            "COPY --from=alpine:3.20 /bin/true /true",
        ));
        assert!(
            findings.iter().any(|item| item.contains("alpine:3.20")),
            "{findings:?}"
        );
    }

    #[test]
    fn a_copy_from_a_stage_and_a_digest_pass() {
        let digest = "d".repeat(DIGEST_LEN);
        let findings = dockerfile_findings(&pinned_dockerfile(&format!(
            "COPY --from=base /bin/true /true\n\
             COPY --from=alpine:3.24@sha256:{digest} /bin/true /from-image\n\
             RUN cargo build --release --locked"
        )));
        assert!(
            !findings
                .iter()
                .any(|item| item.contains("referenced by tag") || item.contains("without --locked")),
            "{findings:?}"
        );
    }

    #[test]
    fn a_commented_release_input_does_not_count() {
        let digest = "b".repeat(DIGEST_LEN);
        let text = format!(
            "FROM alpine:3.24@sha256:{digest}\n\
             # ENV SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0\n\
             # --remap-path-prefix=/app=/build --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup build-id=none\n"
        );
        let findings = dockerfile_findings(&text);
        assert!(
            findings
                .iter()
                .any(|item| item.contains("omits SOURCE_DATE_EPOCH")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|item| item.contains("omits CARGO_INCREMENTAL=0")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|item| item.contains("omits --remap-path-prefix=/app=/build")),
            "{findings:?}"
        );
    }

    #[test]
    fn the_chef_image_must_name_the_channel() {
        let digest = "c".repeat(DIGEST_LEN);
        let old = format!(
            "FROM lukemathwalker/cargo-chef:latest-rust-1.97-alpine3.24@sha256:{digest} AS chef\n"
        );
        let findings = chef_channel_findings(&old, "1.100.1");
        assert!(
            findings.iter().any(|item| item.contains("1.100.1")),
            "{findings:?}"
        );
        let good = format!(
            "FROM lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine3.24@sha256:{digest} AS chef\n"
        );
        assert_eq!(
            chef_channel_findings(&good, "1.100.1"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_toolchain_file_must_be_left_out_of_the_image() {
        assert!(dockerignore_excludes_toolchain("rust-toolchain.toml\n"));
        assert!(!dockerignore_excludes_toolchain("# rust-toolchain.toml\n"));
        assert!(!dockerignore_excludes_toolchain("Dockerfile\n"));
    }

    #[test]
    fn a_release_workflow_run_without_locked_is_rejected() {
        let text = "\
bash scripts/check-release-inputs.sh
--installed-rustc
bash scripts/release-repro-build.sh
bash scripts/source-date-epoch.sh
toolchain: stable
run: cargo build --release
";
        let findings = release_workflow_findings(text);
        assert!(
            findings
                .iter()
                .any(|item| item.contains("without --locked")),
            "{findings:?}"
        );
        let commented = text.replace("run: cargo build --release", "# run: cargo build --release");
        assert!(
            !release_workflow_findings(&commented)
                .iter()
                .any(|item| item.contains("without --locked")),
            "{commented}"
        );
    }

    #[test]
    fn the_installed_compiler_is_the_pinned_channel_by_name() {
        assert_eq!(
            pinned_rustc_args("1.100.1"),
            ["run", "1.100.1", "rustc", "--version"].map(str::to_owned)
        );
        assert_eq!(
            pinned_component_args("1.100.1"),
            ["component", "list", "--toolchain", "1.100.1", "--installed"].map(str::to_owned)
        );
        assert_ne!(
            pinned_rustc_args("1.100.1")[1],
            "stable",
            "rustup run stable ignores rust-toolchain.toml and is not the pin"
        );
    }
}
