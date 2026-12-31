//! Declarative TOML v1.1 test suite runner (`papz-mobile test`) and single-call CLI batch runner
//! (`papz-mobile batch`), sharing `MobileSession` with the MCP server.

use crate::session::MobileSession;
use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_core::SwipeDirection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Deserialize)]
pub struct TestSuiteFile {
    pub suite: SuiteMeta,
    #[serde(default)]
    pub step: Vec<BatchStep>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SuiteMeta {
    pub name: String,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub stop_after: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchStep {
    #[serde(default)]
    pub name: Option<String>,
    pub action: String,
    #[serde(rename = "ref", default)]
    pub ref_id: Option<String>,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub long_press_ms: Option<u32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub submit: bool,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u32>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub activity: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub poll_ms: Option<u64>,
    #[serde(default)]
    pub absent: bool,
    #[serde(default)]
    pub max_errors: Option<usize>,
    #[serde(default)]
    pub max_warnings: Option<usize>,
    #[serde(default)]
    pub out: Option<PathBuf>,
    #[serde(default)]
    pub settle: bool,
    #[serde(default)]
    pub ms: Option<u64>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepOutcome {
    pub index: usize,
    pub name: String,
    pub action: String,
    pub ok: bool,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteReport {
    pub name: String,
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    pub elapsed_ms: u64,
    pub steps: Vec<StepOutcome>,
}

pub fn load_toml_suite(path: &Path) -> Result<TestSuiteFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read test suite {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("failed to parse TOML test suite {}", path.display()))
}

pub fn parse_batch_steps(spec: &str) -> Result<Vec<BatchStep>> {
    let trimmed = spec.trim();
    let json_text = if let Some(file_path) = trimmed.strip_prefix('@') {
        std::fs::read_to_string(file_path)
            .with_context(|| format!("failed to read batch file {file_path}"))?
    } else {
        trimmed.to_string()
    };
    serde_json::from_str::<Vec<BatchStep>>(&json_text)
        .context("batch input must be a JSON array of step objects (or @path/to/steps.json)")
}

pub async fn run_test_suite(
    sess: &mut MobileSession,
    suite: &TestSuiteFile,
    continue_on_error: bool,
) -> Result<SuiteReport> {
    let t0 = Instant::now();
    let mut steps = Vec::new();
    let mut idx = 1usize;

    if let Some(pkg) = suite.suite.package.as_deref() {
        let s0 = Instant::now();
        let res = sess.launch(None, Some(pkg), None, None).await;
        match res {
            Ok(_) => steps.push(StepOutcome {
                index: idx,
                name: format!("launch:{pkg}"),
                action: "launch".to_string(),
                ok: true,
                elapsed_ms: s0.elapsed().as_millis() as u64,
                detail: format!("launched {pkg}"),
            }),
            Err(e) => {
                steps.push(StepOutcome {
                    index: idx,
                    name: format!("launch:{pkg}"),
                    action: "launch".to_string(),
                    ok: false,
                    elapsed_ms: s0.elapsed().as_millis() as u64,
                    detail: format!("{e:#}"),
                });
                if !continue_on_error {
                    return Ok(finish_report(&suite.suite.name, t0, steps));
                }
            }
        }
        idx += 1;
    }

    for step in &suite.step {
        let outcome = execute_step(sess, idx, step).await;
        let failed = !outcome.ok;
        steps.push(outcome);
        idx += 1;
        if failed && !continue_on_error {
            break;
        }
    }

    if suite.suite.stop_after {
        if let Some(pkg) = suite.suite.package.as_deref() {
            let _ = sess.stop_app(None, pkg).await;
        }
    }

    Ok(finish_report(&suite.suite.name, t0, steps))
}

pub async fn run_batch_steps(
    sess: &mut MobileSession,
    batch_name: &str,
    items: &[BatchStep],
    continue_on_error: bool,
) -> Result<SuiteReport> {
    let t0 = Instant::now();
    let mut steps = Vec::with_capacity(items.len());
    for (i, step) in items.iter().enumerate() {
        let outcome = execute_step(sess, i + 1, step).await;
        let failed = !outcome.ok;
        steps.push(outcome);
        if failed && !continue_on_error {
            break;
        }
    }
    Ok(finish_report(batch_name, t0, steps))
}

async fn execute_step(sess: &mut MobileSession, index: usize, step: &BatchStep) -> StepOutcome {
    let label = step
        .name
        .clone()
        .unwrap_or_else(|| format!("step_{index}_{}", step.action));
    let t0 = Instant::now();
    let res = execute_step_inner(sess, step).await;
    match res {
        Ok(detail) => StepOutcome {
            index,
            name: label,
            action: step.action.clone(),
            ok: true,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            detail,
        },
        Err(e) => StepOutcome {
            index,
            name: label,
            action: step.action.clone(),
            ok: false,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            detail: format!("{e:#}"),
        },
    }
}

async fn execute_step_inner(sess: &mut MobileSession, step: &BatchStep) -> Result<String> {
    match step.action.trim().to_ascii_lowercase().as_str() {
        "snap" | "snapshot" => {
            let (snap, _) = sess.snapshot(None, false, step.all, None).await?;
            Ok(format!(
                "pkg={} nodes={}",
                snap.package.as_deref().unwrap_or("-"),
                snap.nodes.len()
            ))
        }
        "wait_for" | "wait-for" => {
            let query = step
                .query
                .as_deref()
                .or(step.text.as_deref())
                .ok_or_else(|| anyhow!("wait_for step requires `query`"))?;
            let m = sess
                .wait_for(
                    None,
                    query,
                    step.timeout_ms.unwrap_or(10_000),
                    step.poll_ms.unwrap_or(350),
                )
                .await?;
            Ok(format!(
                "matched {} ({:?}) @({},{}) in {}ms",
                m.ref_id, m.label, m.center_x, m.center_y, m.elapsed_ms
            ))
        }
        "tap" | "click" => {
            let coords = match (step.x, step.y) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            };
            let (tx, ty) = sess
                .tap(None, step.ref_id.as_deref(), coords, step.long_press_ms)
                .await?;
            Ok(format!("tapped ({tx},{ty})"))
        }
        "type" | "input" => {
            let text = step
                .text
                .as_deref()
                .ok_or_else(|| anyhow!("type step requires `text`"))?;
            sess.type_text(None, step.ref_id.as_deref(), text, step.submit)
                .await?;
            Ok(format!("typed {} chars", text.chars().count()))
        }
        "swipe" => {
            let dir = step
                .direction
                .as_deref()
                .and_then(SwipeDirection::parse)
                .ok_or_else(|| anyhow!("swipe step requires `direction` (up|down|left|right)"))?;
            let dur = step.duration_ms.unwrap_or(300);
            let (x1, y1, x2, y2) = sess.swipe(None, Some(dir), None, dur).await?;
            Ok(format!("swiped ({x1},{y1})->({x2},{y2})"))
        }
        "key" => {
            let k = step
                .key
                .as_deref()
                .ok_or_else(|| anyhow!("key step requires `key`"))?;
            let parsed = sess.press_key(None, k).await?;
            Ok(format!("key {parsed:?}"))
        }
        "launch" => {
            sess.launch(
                None,
                step.package.as_deref(),
                step.activity.as_deref(),
                step.uri.as_deref(),
            )
            .await?;
            Ok(format!(
                "launched {}",
                step.package
                    .as_deref()
                    .or(step.uri.as_deref())
                    .unwrap_or("-")
            ))
        }
        "stop" => {
            let pkg = step
                .package
                .as_deref()
                .ok_or_else(|| anyhow!("stop step requires `package`"))?;
            sess.stop_app(None, pkg).await?;
            Ok(format!("stopped {pkg}"))
        }
        "shot" | "screenshot" => {
            let out = step
                .out
                .as_deref()
                .ok_or_else(|| anyhow!("shot step requires `out` path"))?;
            let img = sess
                .screenshot(None, None, None, None, step.settle, Some(out))
                .await?;
            Ok(format!("saved {} ({}x{})", out.display(), img.width, img.height))
        }
        "assert_text" | "assert-text" => {
            let text = step
                .text
                .as_deref()
                .or(step.query.as_deref())
                .ok_or_else(|| anyhow!("assert_text step requires `text`"))?;
            let matched = sess.assert_text(None, text, step.absent).await?;
            Ok(matched)
        }
        "assert_audit" | "assert-audit" => {
            let report = sess.audit(None).await?;
            let max_e = step.max_errors.unwrap_or(0);
            if report.errors > max_e {
                bail!(
                    "UI audit errors {} exceeded max_errors {}",
                    report.errors,
                    max_e
                );
            }
            if let Some(max_w) = step.max_warnings {
                if report.warnings > max_w {
                    bail!(
                        "UI audit warnings {} exceeded max_warnings {}",
                        report.warnings,
                        max_w
                    );
                }
            }
            Ok(format!(
                "audit ok (errors={} warnings={})",
                report.errors, report.warnings
            ))
        }
        "sleep" | "wait" => {
            let ms = step.ms.or(step.duration_ms.map(u64::from)).unwrap_or(500);
            tokio::time::sleep(Duration::from_millis(ms.min(30_000))).await;
            Ok(format!("slept {ms}ms"))
        }
        other => bail!("unsupported step action {other:?}"),
    }
}

fn finish_report(name: &str, t0: Instant, steps: Vec<StepOutcome>) -> SuiteReport {
    let passed = steps.iter().filter(|s| s.ok).count();
    let failed = steps.len().saturating_sub(passed);
    SuiteReport {
        name: name.to_string(),
        ok: failed == 0,
        passed,
        failed,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_suite_and_json_batch() {
        let toml_src = r#"
[suite]
name = "companion-smoke"
package = "com.gtfostudios.papzmobile"

[[step]]
action = "wait_for"
query = "Listening on"
timeout_ms = 5000

[[step]]
action = "tap"
ref = "e11"

[[step]]
action = "assert_text"
text = "Expires in"
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse toml");
        assert_eq!(parsed.suite.name, "companion-smoke");
        assert_eq!(parsed.step.len(), 3);
        assert_eq!(parsed.step[1].ref_id.as_deref(), Some("e11"));

        let batch = parse_batch_steps(r#"[{"action":"snap"},{"action":"tap","ref":"e5"}]"#)
            .expect("parse batch");
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[1].ref_id.as_deref(), Some("e5"));
    }
}
