//! Zero-copy Android Accessibility XML -> ref-addressed `UiSnapshot` parser (`roxmltree`),
//! multi-window / IME / visibility-pruned token compression, compact formatter, byte-smallest
//! action delta engine, and semantic locator matching.

use papz_mobile_core::{Platform, PolicyGuard, Rect, UiNode, UiSnapshot};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Minimum visible viewport fraction (`10%`) required to keep non-focused nodes during pruning.
const MIN_VISIBLE_FRACTION: f32 = 0.10;
/// Maximum number of piggybacked status labels surfaced in `CompactDelta::status_text`.
const MAX_STATUS_LABELS: usize = 3;

#[derive(Debug, Error)]
pub enum UiParseError {
    #[error("failed to parse Android accessibility XML: {0}")]
    Xml(String),
}

/// Options controlling accessibility tree parsing and pruning.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParseUiOptions {
    pub screen_width: u32,
    pub screen_height: u32,
    pub include_all: bool,
}

/// Token-lean post-action snapshot response choosing the UTF-8 byte-smallest representation
/// (`diff` vs `full`) alongside newly appeared non-interactive status labels (toasts/banners).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactDelta {
    pub text: String,
    pub is_diff: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status_text: Vec<String>,
}

/// Stable semantic locator allowing callers to resolve a node without relying on ephemeral `eN` refs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub below: Option<Box<UiSelector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<Box<UiSelector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_of: Option<Box<UiSelector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_of: Option<Box<UiSelector>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct WindowCtx<'a> {
    window_type: &'a str,
    title: &'a str,
    active: bool,
    focused: bool,
    in_window_wrapper: bool,
}

struct PromotedAncestor<'a> {
    bounds: Rect,
    parts: &'a [String],
    full_label: &'a str,
}

struct WalkState<'a> {
    policy: &'a PolicyGuard,
    opts: ParseUiOptions,
    total_raw_nodes: usize,
    detected_app_package: Option<String>,
    detected_fallback_package: Option<String>,
    detected_display_id: Option<u32>,
    display_from_focused: bool,
    keyboard_visible: bool,
    blocking_dialog: Option<String>,
    blocking_dialog_is_anr: bool,
    max_right: i32,
    max_bottom: i32,
    nodes: Vec<UiNode>,
}

/// Parses an Android `uiautomator` or multi-window `papz-helper.dex` XML hierarchy using
/// `roxmltree` into a compact `UiSnapshot`.
pub fn parse_android_ui_xml(
    xml: &str,
    policy: &PolicyGuard,
    opts: ParseUiOptions,
) -> Result<UiSnapshot, UiParseError> {
    let doc = Document::parse(xml).map_err(|e| UiParseError::Xml(e.to_string()))?;
    let root = doc.root_element();

    let mut state = WalkState {
        policy,
        opts,
        total_raw_nodes: 0,
        detected_app_package: None,
        detected_fallback_package: None,
        detected_display_id: root
            .attribute("display")
            .and_then(|v| v.trim().parse::<u32>().ok()),
        display_from_focused: false,
        keyboard_visible: false,
        blocking_dialog: None,
        blocking_dialog_is_anr: false,
        max_right: opts.screen_width as i32,
        max_bottom: opts.screen_height as i32,
        nodes: Vec::with_capacity(64),
    };

    // 1. Walk either `<window>`-wrapped multi-window trees or legacy single-tree `<node>` roots.
    for child in root.children().filter(|c| c.is_element()) {
        if child.tag_name().name() == "window" {
            walk_window(child, &mut state);
        } else {
            walk_node(child, 1, &WindowCtx::default(), None, &mut state);
        }
    }

    // 2. Finalize viewport dimensions (prefer explicit options over off-screen child extents).
    let screen_width = if opts.screen_width > 0 {
        opts.screen_width
    } else {
        state.max_right.max(0) as u32
    };
    let screen_height = if opts.screen_height > 0 {
        opts.screen_height
    } else {
        state.max_bottom.max(0) as u32
    };

    Ok(UiSnapshot {
        platform: Platform::Android,
        package: state.detected_app_package.or(state.detected_fallback_package),
        screen_width,
        screen_height,
        total_raw_nodes: state.total_raw_nodes,
        nodes: state.nodes,
        display_id: state.detected_display_id,
        scale_factor: None,
        coord_unit: None,
        blocking_dialog: state.blocking_dialog,
        keyboard_visible: state.keyboard_visible,
    })
}

fn walk_window(win: Node<'_, '_>, state: &mut WalkState<'_>) {
    let win_type = win.attribute("type").unwrap_or("").trim();
    let win_title = win.attribute("title").unwrap_or("").trim();
    let win_active = attr_bool(win, "active");
    let win_focused = attr_bool(win, "focused");
    let win_display = win
        .attribute("display")
        .and_then(|v| v.trim().parse::<u32>().ok());

    let is_ime_win = win_type.eq_ignore_ascii_case("input_method") || win_type == "2";
    if is_ime_win {
        state.keyboard_visible = true;
        if !state.opts.include_all {
            // Preserve accurate raw node accounting while stripping noisy IME key rows.
            state.total_raw_nodes += count_raw_nodes(win);
            return;
        }
    }

    if !is_ime_win {
        if let Some(disp) = win_display {
            if state.detected_display_id.is_none()
                || ((win_focused || win_active) && !state.display_from_focused)
            {
                state.detected_display_id = Some(disp);
                state.display_from_focused = win_focused || win_active;
            }
        }
    }

    let ctx = WindowCtx {
        window_type: win_type,
        title: win_title,
        active: win_active,
        focused: win_focused,
        in_window_wrapper: true,
    };

    for child in win.children().filter(|c| c.is_element()) {
        walk_node(child, 1, &ctx, None, state);
    }
}

fn count_raw_nodes(root: Node<'_, '_>) -> usize {
    let mut count = 0usize;
    for desc in root.descendants() {
        if desc.is_element() && desc.tag_name().name() == "node" {
            count += 1;
        }
    }
    count
}

fn walk_node(
    node: Node<'_, '_>,
    depth: u16,
    win: &WindowCtx<'_>,
    promoted_ancestor: Option<&PromotedAncestor<'_>>,
    state: &mut WalkState<'_>,
) {
    let mut child_promoted_storage: Option<(Rect, Vec<String>, String)> = None;

    if node.is_element() && node.tag_name().name() == "node" {
        state.total_raw_nodes += 1;
        let bounds = node
            .attribute("bounds")
            .and_then(parse_android_bounds)
            .unwrap_or_default();
        let pkg = node.attribute("package").unwrap_or("").trim();
        let visible = node
            .attribute("visible-to-user")
            .map(|v| v != "false")
            .unwrap_or(true);

        // 1. Strip IME subtrees detected by package name (handles legacy single-tree dumps too).
        if is_ime_package(pkg) {
            if visible && !bounds.is_empty() {
                state.keyboard_visible = true;
            }
            if !state.opts.include_all {
                state.total_raw_nodes += count_raw_nodes(node).saturating_sub(1);
                return;
            }
        }

        if state.opts.screen_width == 0 && bounds.right > state.max_right {
            state.max_right = bounds.right;
        }
        if state.opts.screen_height == 0 && bounds.bottom > state.max_bottom {
            state.max_bottom = bounds.bottom;
        }

        // 2. Track primary app package, ignoring system chrome and IME keyboards.
        if !pkg.is_empty() && pkg != "com.android.systemui" && !is_ime_package(pkg) {
            if !is_blocking_dialog_package(pkg)
                && state.detected_app_package.is_none()
                && (!win.in_window_wrapper
                    || win.window_type.is_empty()
                    || win.window_type.eq_ignore_ascii_case("application"))
            {
                state.detected_app_package = Some(pkg.to_string());
            } else if state.detected_fallback_package.is_none() {
                state.detected_fallback_package = Some(pkg.to_string());
            }
        }

        let class_name = node.attribute("class").unwrap_or("").trim();
        let password = attr_bool(node, "password");
        let clickable = attr_bool(node, "clickable") || attr_bool(node, "long-clickable");
        let scrollable = attr_bool(node, "scrollable");
        let checkable = attr_bool(node, "checkable");
        let checked = attr_bool(node, "checked");
        let enabled = node
            .attribute("enabled")
            .map(|v| v == "true")
            .unwrap_or(true);
        let focused = attr_bool(node, "focused");
        let selected = attr_bool(node, "selected");
        let editable = is_editable_class(class_name);

        let raw_text = node.attribute("text").unwrap_or("").trim();
        let raw_desc = node.attribute("content-desc").unwrap_or("").trim();
        let raw_id = node.attribute("resource-id").unwrap_or("").trim();

        let clean_text = if password && state.policy.scrub_passwords && !raw_text.is_empty() {
            "[PASSWORD]".to_string()
        } else {
            collapse_whitespace(&state.policy.sanitize_untrusted(raw_text))
        };
        let clean_desc = collapse_whitespace(&state.policy.sanitize_untrusted(raw_desc));
        let short_id = shorten_resource_id(raw_id);

        let (mut label, content_desc) = if !clean_text.is_empty() {
            let secondary = if clean_desc.is_empty() || clean_desc == clean_text {
                String::new()
            } else {
                clean_desc
            };
            (clean_text, secondary)
        } else {
            (clean_desc, String::new())
        };

        // 3. Detect blocking system/permission/ANR dialogs before pruning.
        if visible && !bounds.is_empty() {
            detect_blocking_dialog(pkg, &short_id, &label, clickable, win, state);
        }

        // 4. Promote unambiguous child TextView captions onto unlabeled interactive containers
        //    and remember the promoted strings so redundant non-clickable children are skipped.
        if label.is_empty() && (clickable || checkable) && !scrollable {
            let promoted_parts = collect_descendant_parts_vec(node, state.policy);
            if !promoted_parts.is_empty() {
                label = promoted_parts.join(" · ");
                if !state.opts.include_all {
                    child_promoted_storage = Some((bounds, promoted_parts, label.clone()));
                }
            }
        }

        let role = normalize_android_role(class_name, clickable, editable, checkable, scrollable);

        // 5. Apply <10% viewport visibility pruning (non-focused nodes only; children still walk).
        let clipped_out = !state.opts.include_all
            && !focused
            && state.opts.screen_width > 0
            && state.opts.screen_height > 0
            && bounds.visible_fraction(state.opts.screen_width, state.opts.screen_height)
                < MIN_VISIBLE_FRACTION;

        // 6. Suppress non-clickable child text nodes whose text was already promoted onto the
        //    enclosing interactive container within the same bounds.
        let is_redundant_promoted_child = !state.opts.include_all
            && !clickable
            && !editable
            && !checkable
            && !scrollable
            && !focused
            && content_desc.is_empty()
            && !label.is_empty()
            && matches!(role, "text" | "view")
            && promoted_ancestor.is_some_and(|anc| {
                bounds_within_container(&bounds, &anc.bounds)
                    && (anc.parts.iter().any(|p| p == &label) || label == anc.full_label)
            });

        let meaningful = visible
            && !bounds.is_empty()
            && !clipped_out
            && !is_redundant_promoted_child
            && (state.opts.include_all
                || clickable
                || editable
                || checkable
                || scrollable
                || !label.is_empty()
                || !short_id.is_empty());

        if meaningful {
            let ref_id = format!("e{}", state.nodes.len() + 1);
            state.nodes.push(UiNode {
                ref_id,
                role: role.to_string(),
                label,
                content_desc,
                resource_id: short_id,
                class_name: class_name.to_string(),
                package: pkg.to_string(),
                bounds,
                depth,
                clickable,
                editable,
                scrollable,
                checkable,
                checked,
                enabled,
                focused,
                selected,
                password,
            });
        }
    }

    let next_promoted = child_promoted_storage.as_ref().map(|(b, parts, full)| PromotedAncestor {
        bounds: *b,
        parts: parts.as_slice(),
        full_label: full.as_str(),
    });
    let ancestor_for_children = next_promoted.as_ref().or(promoted_ancestor);

    for child in node.children() {
        if child.is_element() {
            walk_node(
                child,
                depth.saturating_add(1),
                win,
                ancestor_for_children,
                state,
            );
        }
    }
}

fn bounds_within_container(child: &Rect, parent: &Rect) -> bool {
    const TOLERANCE_PX: i32 = 2;
    child.left >= parent.left.saturating_sub(TOLERANCE_PX)
        && child.top >= parent.top.saturating_sub(TOLERANCE_PX)
        && child.right <= parent.right.saturating_add(TOLERANCE_PX)
        && child.bottom <= parent.bottom.saturating_add(TOLERANCE_PX)
}

fn is_ime_package(pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    let lower = pkg.to_ascii_lowercase();
    lower.contains("inputmethod")
        || lower.contains("gboard")
        || lower.contains("honeyboard")
        || lower.contains("swiftkey")
        || lower.contains("latinime")
}

fn is_blocking_dialog_package(pkg: &str) -> bool {
    matches!(
        pkg,
        "com.google.android.permissioncontroller"
            | "com.android.permissioncontroller"
            | "com.android.packageinstaller"
    )
}

fn is_system_chrome_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    lower.starts_with("statusbar")
        || lower.starts_with("navigationbar")
        || lower.starts_with("taskbar")
        || lower.starts_with("screendecor")
        || lower.starts_with("dockedstackdivider")
}

fn detect_blocking_dialog(
    pkg: &str,
    short_id: &str,
    label: &str,
    clickable: bool,
    win: &WindowCtx<'_>,
    state: &mut WalkState<'_>,
) {
    // 1. ANR / crash dialog messages always take highest priority.
    if !label.is_empty() {
        let lower = label.to_ascii_lowercase();
        if lower.contains("isn't responding") || lower.contains("keeps stopping") {
            state.blocking_dialog = Some(truncate_chars(label, 96));
            state.blocking_dialog_is_anr = true;
            return;
        }
    }

    if state.blocking_dialog_is_anr {
        return;
    }

    // 2. Permission controller / package installer overlays.
    let is_perm_pkg = is_blocking_dialog_package(pkg);
    // 3. SystemUI alert/permission windows (excluding normal status/nav bar chrome).
    let is_systemui_dialog = pkg == "com.android.systemui" && is_systemui_alert_context(short_id, win);

    if !is_perm_pkg && !is_systemui_dialog {
        return;
    }

    // Prefer descriptive message/title text over generic package fallback or short action buttons.
    let is_message_id = short_id.eq_ignore_ascii_case("permission_message")
        || short_id.eq_ignore_ascii_case("alertTitle")
        || short_id.eq_ignore_ascii_case("message");
    let candidate = if !label.is_empty() && (is_message_id || !clickable) {
        Some(truncate_chars(label, 96))
    } else if !win.title.is_empty() && !is_system_chrome_title(win.title) {
        Some(truncate_chars(&state.policy.sanitize_untrusted(win.title), 96))
    } else {
        None
    };

    match (&state.blocking_dialog, candidate) {
        (None, Some(msg)) => state.blocking_dialog = Some(msg),
        (None, None) => {
            let fallback = if is_perm_pkg {
                pkg.rsplit('.').next().unwrap_or(pkg)
            } else {
                "systemui alert"
            };
            state.blocking_dialog = Some(fallback.to_string());
        }
        (Some(existing), Some(msg))
            if is_message_id
                || (existing == "permissioncontroller"
                    || existing == "packageinstaller"
                    || existing == "systemui alert") =>
        {
            state.blocking_dialog = Some(msg);
        }
        _ => {}
    }
}

fn is_systemui_alert_context(short_id: &str, win: &WindowCtx<'_>) -> bool {
    if !win.title.is_empty() && is_system_chrome_title(win.title) {
        return false;
    }
    let id_lower = short_id.to_ascii_lowercase();
    let has_alert_id = id_lower == "alerttitle"
        || id_lower == "button1"
        || id_lower.contains("dialog")
        || id_lower.contains("permission")
        || id_lower.contains("media_projection");
    if has_alert_id {
        return true;
    }
    if win.in_window_wrapper {
        return win.focused
            || win.active
            || win.window_type.eq_ignore_ascii_case("application");
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// Parses Android `[left,top][right,bottom]` bounds syntax.
#[must_use]
pub fn parse_android_bounds(raw: &str) -> Option<Rect> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix('[')?;
    let (p1, p2_raw) = rest.split_once("][")?;
    let p2 = p2_raw.strip_suffix(']')?;
    let (l, t) = p1.split_once(',')?;
    let (r, b) = p2.split_once(',')?;
    Some(Rect::new(
        l.trim().parse().ok()?,
        t.trim().parse().ok()?,
        r.trim().parse().ok()?,
        b.trim().parse().ok()?,
    ))
}

fn attr_bool(node: Node<'_, '_>, name: &str) -> bool {
    node.attribute(name) == Some("true")
}

/// Collects up to 3 visible descendant text/content-desc strings for clickable Android row
/// containers, mirroring TalkBack's label aggregation while respecting password scrubbing.
fn collect_descendant_parts_vec(container: Node<'_, '_>, policy: &PolicyGuard) -> Vec<String> {
    let mut parts = Vec::new();
    collect_descendant_parts(container, policy, &mut parts, 0);
    parts
}

fn collect_descendant_parts(
    node: Node<'_, '_>,
    policy: &PolicyGuard,
    parts: &mut Vec<String>,
    depth: u8,
) {
    if parts.len() >= 3 || depth > 5 {
        return;
    }
    for child in node.children() {
        if !child.is_element() || child.tag_name().name() != "node" {
            continue;
        }
        if child.attribute("visible-to-user") == Some("false") {
            continue;
        }
        let is_pw = attr_bool(child, "password");
        if is_pw && policy.scrub_passwords {
            continue;
        }
        let raw = child
            .attribute("text")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| child.attribute("content-desc").filter(|s| !s.trim().is_empty()));
        if let Some(val) = raw {
            let clean = collapse_whitespace(&policy.sanitize_untrusted(val.trim()));
            if !clean.is_empty() && !parts.contains(&clean) {
                parts.push(clean);
                if parts.len() >= 3 {
                    return;
                }
            }
        }
        collect_descendant_parts(child, policy, parts, depth + 1);
    }
}

fn is_editable_class(class_name: &str) -> bool {
    class_name.ends_with("EditText")
        || class_name.ends_with("AutoCompleteTextView")
        || class_name.ends_with("SearchAutoComplete")
}

fn normalize_android_role(
    class_name: &str,
    clickable: bool,
    editable: bool,
    checkable: bool,
    scrollable: bool,
) -> &'static str {
    if editable {
        return "text_field";
    }
    let short = class_name.rsplit('.').next().unwrap_or(class_name);
    match short {
        "Button" | "ImageButton" | "MaterialButton" | "FloatingActionButton" => "button",
        "CheckBox" | "CheckedTextView" => "checkbox",
        "Switch" | "SwitchCompat" | "MaterialSwitch" | "ToggleButton" => "switch",
        "RadioButton" => "radio",
        "SeekBar" | "Slider" => "slider",
        "Tab" | "TabView" => "tab",
        "TextView" => {
            if clickable {
                "button"
            } else {
                "text"
            }
        }
        "ImageView" => {
            if clickable {
                "button"
            } else {
                "image"
            }
        }
        "WebView" => "webview",
        "RecyclerView" | "ListView" | "GridView" => "list",
        "ScrollView" | "HorizontalScrollView" | "NestedScrollView" => "scroll",
        _ => {
            if checkable {
                "checkbox"
            } else if clickable {
                "button"
            } else if scrollable {
                "scroll"
            } else {
                "view"
            }
        }
    }
}

fn shorten_resource_id(raw: &str) -> String {
    if let Some((_, suffix)) = raw.split_once(":id/") {
        suffix.to_string()
    } else {
        raw.to_string()
    }
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Formats a single `UiNode` as a compact single-line semantic entry for LLM consumption.
///
/// Only non-default element state flags (`checked`, `focused`, `selected`, `disabled`) are
/// emitted in the compact text line so default states (`enabled=true`, `focused=false`,
/// `selected=false`, `checked=false`) do not add prompt noise; full JSON `UiNode` fields
/// remain intact for structured callers.
#[must_use]
pub fn format_node_line(node: &UiNode) -> String {
    let mut line = format!("[{}] {}", node.ref_id, node.role);
    if !node.label.is_empty() {
        line.push_str(&format!(" {:?}", node.label));
    }
    if !node.content_desc.is_empty() {
        line.push_str(&format!(" desc={:?}", node.content_desc));
    }
    if !node.resource_id.is_empty() {
        line.push_str(&format!(" id={}", node.resource_id));
    }

    let mut flags = Vec::new();
    if node.clickable {
        flags.push("click");
    }
    if node.editable {
        flags.push("edit");
    }
    if node.scrollable {
        flags.push("scroll");
    }
    if node.checked {
        flags.push("checked");
    }
    if node.focused {
        flags.push("focused");
    }
    if node.selected {
        flags.push("selected");
    }
    if !node.enabled {
        flags.push("disabled");
    }
    if !flags.is_empty() {
        line.push_str(&format!(" [{}]", flags.join(",")));
    }

    let (cx, cy) = node.bounds.center();
    line.push_str(&format!(
        " ({},{} {}x{} @{},{})",
        node.bounds.left,
        node.bounds.top,
        node.bounds.width(),
        node.bounds.height(),
        cx,
        cy
    ));
    line
}

/// Renders a full compact semantic snapshot with bounded `max_chars`, optional header flags
/// (`display`, `keyboard=visible`), blocking-dialog banner, and omission receipt.
#[must_use]
pub fn format_snapshot(snapshot: &UiSnapshot, max_chars: usize) -> String {
    let pkg = snapshot.package.as_deref().unwrap_or("unknown");
    let mut out = format!(
        "@snapshot platform={} pkg={} screen={}x{} nodes={} raw={}",
        snapshot.platform,
        pkg,
        snapshot.screen_width,
        snapshot.screen_height,
        snapshot.nodes.len(),
        snapshot.total_raw_nodes
    );
    if let Some(display_id) = snapshot.display_id {
        out.push_str(&format!(" display={display_id}"));
    }
    if snapshot.keyboard_visible {
        out.push_str(" keyboard=visible");
    }
    out.push('\n');

    if let Some(dialog) = &snapshot.blocking_dialog {
        out.push_str(&format!("[blocking_dialog: {dialog}]\n"));
    }

    let mut omitted = 0usize;
    for node in &snapshot.nodes {
        let line = format_node_line(node);
        if out.len() + line.len() + 64 > max_chars {
            omitted += 1;
            continue;
        }
        out.push_str(&line);
        out.push('\n');
    }
    if omitted > 0 {
        out.push_str(&format!(
            "> omitted={omitted} next=\"pass higher max_chars or inspect interactively\"\n"
        ));
    }
    out
}

/// Computes a token-lean semantic diff between two consecutive `UiSnapshot`s.
/// Matches nodes by semantic signature (ignoring transient ref numbers) so unchanged UI stays quiet.
#[must_use]
pub fn format_snapshot_diff(prev: &UiSnapshot, curr: &UiSnapshot, max_chars: usize) -> String {
    let prev_sigs: BTreeSet<String> = prev.nodes.iter().map(node_signature).collect();
    let curr_sigs: BTreeSet<String> = curr.nodes.iter().map(node_signature).collect();

    let added: Vec<&UiNode> = curr
        .nodes
        .iter()
        .filter(|n| !prev_sigs.contains(&node_signature(n)))
        .collect();
    let removed: Vec<&UiNode> = prev
        .nodes
        .iter()
        .filter(|n| !curr_sigs.contains(&node_signature(n)))
        .collect();

    let pkg = curr.package.as_deref().unwrap_or("unknown");
    let mut out = format!(
        "@snapshot-diff platform={} pkg={} screen={}x{} added={} removed={} total={}",
        curr.platform,
        pkg,
        curr.screen_width,
        curr.screen_height,
        added.len(),
        removed.len(),
        curr.nodes.len()
    );
    if let Some(display_id) = curr.display_id {
        out.push_str(&format!(" display={display_id}"));
    }
    if curr.keyboard_visible {
        out.push_str(" keyboard=visible");
    }
    out.push('\n');

    if let Some(dialog) = &curr.blocking_dialog {
        out.push_str(&format!("[blocking_dialog: {dialog}]\n"));
    }

    if added.is_empty() && removed.is_empty() {
        out.push_str("(no semantic UI changes since previous snapshot)\n");
        return out;
    }

    let mut omitted = 0usize;
    for node in removed {
        let line = format!("- {}", format_node_line(node));
        if out.len() + line.len() + 64 > max_chars {
            omitted += 1;
            continue;
        }
        out.push_str(&line);
        out.push('\n');
    }
    for node in added {
        let line = format!("+ {}", format_node_line(node));
        if out.len() + line.len() + 64 > max_chars {
            omitted += 1;
            continue;
        }
        out.push_str(&line);
        out.push('\n');
    }
    if omitted > 0 {
        out.push_str(&format!(
            "> omitted={omitted} next=\"request diff=false for full tree\"\n"
        ));
    }
    out
}

/// Computes the UTF-8 byte-smallest snapshot representation (`diff` vs `full`, choosing `full`
/// on tie or when `prev` is `None`) and extracts up to 3 newly appeared short non-interactive
/// status labels (snackbars, toasts, validation errors).
#[must_use]
pub fn format_best_delta(
    prev: Option<&UiSnapshot>,
    curr: &UiSnapshot,
    max_chars: usize,
) -> CompactDelta {
    let full = format_snapshot(curr, max_chars);
    let Some(prev_snap) = prev else {
        return CompactDelta {
            text: full,
            is_diff: false,
            status_text: Vec::new(),
        };
    };

    let diff = format_snapshot_diff(prev_snap, curr, max_chars);
    let status_text = extract_new_status_labels(prev_snap, curr);

    if diff.len() < full.len() {
        CompactDelta {
            text: diff,
            is_diff: true,
            status_text,
        }
    } else {
        CompactDelta {
            text: full,
            is_diff: false,
            status_text,
        }
    }
}

fn extract_new_status_labels(prev: &UiSnapshot, curr: &UiSnapshot) -> Vec<String> {
    let prev_labels: BTreeSet<&str> = prev
        .nodes
        .iter()
        .filter(|n| !n.label.is_empty())
        .map(|n| n.label.as_str())
        .collect();

    let mut out = Vec::with_capacity(MAX_STATUS_LABELS);
    for node in &curr.nodes {
        if out.len() >= MAX_STATUS_LABELS {
            break;
        }
        if node.clickable
            || node.editable
            || node.checkable
            || node.scrollable
            || node.password
            || node.label.is_empty()
        {
            continue;
        }
        let char_len = node.label.chars().count();
        if !(2..=120).contains(&char_len) {
            continue;
        }
        if prev_labels.contains(node.label.as_str()) {
            continue;
        }
        if !out.contains(&node.label) {
            out.push(node.label.clone());
        }
    }
    out
}

/// Maximum nesting depth for recursive relational selectors (`below`/`above`/`left_of`/`right_of`).
const MAX_SELECTOR_DEPTH: u8 = 8;
/// Maximum compiled NFA state budget for zero-dependency selector regex matching.
const MAX_REGEX_STATES: usize = 2048;

#[derive(Debug, Clone, Copy)]
enum SpatialDir {
    Below,
    Above,
    LeftOf,
    RightOf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SpatialRank {
    /// `0` when candidate overlaps the anchor on the cross axis (same column/row), `1` otherwise.
    cross_miss: u32,
    /// `0` when candidate lies cleanly past the anchor edge without overlap, `1` otherwise.
    half_plane_overlap: u32,
    /// Edge-to-edge squared distance (in pixels^2).
    edge_dist_sq: i64,
    /// Center-to-center squared distance (in pixels^2).
    center_dist_sq: i64,
}

fn rect_strictly_contains(outer: &Rect, inner: &Rect) -> bool {
    !outer.is_empty()
        && !inner.is_empty()
        && outer.left <= inner.left
        && outer.top <= inner.top
        && outer.right >= inner.right
        && outer.bottom >= inner.bottom
        && (outer.width() > inner.width() || outer.height() > inner.height())
}

fn spatial_relation_rank(cand: &Rect, anchor: &Rect, dir: SpatialDir) -> Option<SpatialRank> {
    if cand.is_empty() || anchor.is_empty() || rect_strictly_contains(cand, anchor) {
        return None;
    }
    let (ax, ay) = anchor.center();
    let (cx, cy) = cand.center();
    let dx_center = i64::from(cx) - i64::from(ax);
    let dy_center = i64::from(cy) - i64::from(ay);
    let center_dist_sq = dx_center * dx_center + dy_center * dy_center;

    match dir {
        SpatialDir::Below => {
            if cy <= ay || cand.bottom <= anchor.bottom {
                return None;
            }
            let h_overlap = (cand.right.min(anchor.right) - cand.left.max(anchor.left)).max(0);
            let clean = cand.top >= anchor.bottom || cy > anchor.bottom;
            let dy = if cand.top >= anchor.bottom {
                cand.top - anchor.bottom
            } else {
                cy - ay
            };
            let dx = if h_overlap > 0 {
                0
            } else {
                (cand.left - anchor.right)
                    .max(anchor.left - cand.right)
                    .max(0)
            };
            Some(SpatialRank {
                cross_miss: u32::from(h_overlap == 0),
                half_plane_overlap: u32::from(!clean),
                edge_dist_sq: i64::from(dx) * i64::from(dx) + i64::from(dy) * i64::from(dy),
                center_dist_sq,
            })
        }
        SpatialDir::Above => {
            if cy >= ay || cand.top >= anchor.top {
                return None;
            }
            let h_overlap = (cand.right.min(anchor.right) - cand.left.max(anchor.left)).max(0);
            let clean = cand.bottom <= anchor.top || cy < anchor.top;
            let dy = if anchor.top >= cand.bottom {
                anchor.top - cand.bottom
            } else {
                ay - cy
            };
            let dx = if h_overlap > 0 {
                0
            } else {
                (cand.left - anchor.right)
                    .max(anchor.left - cand.right)
                    .max(0)
            };
            Some(SpatialRank {
                cross_miss: u32::from(h_overlap == 0),
                half_plane_overlap: u32::from(!clean),
                edge_dist_sq: i64::from(dx) * i64::from(dx) + i64::from(dy) * i64::from(dy),
                center_dist_sq,
            })
        }
        SpatialDir::RightOf => {
            if cx <= ax || cand.right <= anchor.right {
                return None;
            }
            let v_overlap = (cand.bottom.min(anchor.bottom) - cand.top.max(anchor.top)).max(0);
            let clean = cand.left >= anchor.right || cx > anchor.right;
            let dx = if cand.left >= anchor.right {
                cand.left - anchor.right
            } else {
                cx - ax
            };
            let dy = if v_overlap > 0 {
                0
            } else {
                (cand.top - anchor.bottom)
                    .max(anchor.top - cand.bottom)
                    .max(0)
            };
            Some(SpatialRank {
                cross_miss: u32::from(v_overlap == 0),
                half_plane_overlap: u32::from(!clean),
                edge_dist_sq: i64::from(dx) * i64::from(dx) + i64::from(dy) * i64::from(dy),
                center_dist_sq,
            })
        }
        SpatialDir::LeftOf => {
            if cx >= ax || cand.left >= anchor.left {
                return None;
            }
            let v_overlap = (cand.bottom.min(anchor.bottom) - cand.top.max(anchor.top)).max(0);
            let clean = cand.right <= anchor.left || cx < anchor.left;
            let dx = if anchor.left >= cand.right {
                anchor.left - cand.right
            } else {
                ax - cx
            };
            let dy = if v_overlap > 0 {
                0
            } else {
                (cand.top - anchor.bottom)
                    .max(anchor.top - cand.bottom)
                    .max(0)
            };
            Some(SpatialRank {
                cross_miss: u32::from(v_overlap == 0),
                half_plane_overlap: u32::from(!clean),
                edge_dist_sq: i64::from(dx) * i64::from(dx) + i64::from(dy) * i64::from(dy),
                center_dist_sq,
            })
        }
    }
}

/// Zero-dependency, O(N*M) ReDoS-proof Thompson NFA matcher supporting `(?i)`, `^`, `$`, `.`,
/// `[a-z0-9_]`, `[^...]`, `\d`/`\w`/`\s`, `*`, `+`, `?`, `(...)`, and `|`.
struct MiniRegex {
    states: Vec<NfaState>,
    start: usize,
    match_state: usize,
    case_insensitive: bool,
}

#[derive(Debug, Clone)]
enum CharClass {
    Any,
    Literal(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Set {
        negated: bool,
        ranges: Vec<(char, char)>,
        shorthands: Vec<CharClass>,
    },
}

impl CharClass {
    fn matches(&self, ch: char, ci: bool) -> bool {
        match self {
            Self::Any => ch != '\n',
            Self::Literal(lit) => {
                if ci {
                    ch.eq_ignore_ascii_case(lit)
                } else {
                    ch == *lit
                }
            }
            Self::Digit(neg) => ch.is_ascii_digit() ^ *neg,
            Self::Word(neg) => (ch.is_ascii_alphanumeric() || ch == '_') ^ *neg,
            Self::Space(neg) => ch.is_whitespace() ^ *neg,
            Self::Set {
                negated,
                ranges,
                shorthands,
            } => {
                let c = if ci { ch.to_ascii_lowercase() } else { ch };
                let in_range = ranges.iter().any(|&(lo, hi)| {
                    if ci {
                        c >= lo.to_ascii_lowercase() && c <= hi.to_ascii_lowercase()
                    } else {
                        c >= lo && c <= hi
                    }
                });
                let in_short = shorthands.iter().any(|s| s.matches(ch, ci));
                (in_range || in_short) ^ *negated
            }
        }
    }
}

#[derive(Debug, Clone)]
enum NfaState {
    Pending,
    Match,
    Jump(usize),
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Step(CharClass, usize),
}

struct RegexCompiler<'a> {
    chars: &'a [char],
    pos: usize,
    states: Vec<NfaState>,
}

impl<'a> RegexCompiler<'a> {
    fn push(&mut self, st: NfaState) -> Option<usize> {
        if self.states.len() >= MAX_REGEX_STATES {
            return None;
        }
        let id = self.states.len();
        self.states.push(st);
        Some(id)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_expr(&mut self) -> Option<(usize, usize)> {
        let mut left = self.parse_branch()?;
        while self.peek() == Some('|') {
            self.pos += 1;
            let right = self.parse_branch()?;
            let s = self.push(NfaState::Split(left.0, right.0))?;
            let e = self.push(NfaState::Pending)?;
            self.states[left.1] = NfaState::Jump(e);
            self.states[right.1] = NfaState::Jump(e);
            left = (s, e);
        }
        Some(left)
    }

    fn parse_branch(&mut self) -> Option<(usize, usize)> {
        let mut frag: Option<(usize, usize)> = None;
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let piece = self.parse_piece()?;
            frag = Some(match frag {
                None => piece,
                Some((s, e)) => {
                    self.states[e] = NfaState::Jump(piece.0);
                    (s, piece.1)
                }
            });
        }
        match frag {
            Some(f) => Some(f),
            None => {
                let s = self.push(NfaState::Pending)?;
                Some((s, s))
            }
        }
    }

    fn parse_piece(&mut self) -> Option<(usize, usize)> {
        let mut atom = self.parse_atom()?;
        while let Some(q @ ('*' | '+' | '?')) = self.peek() {
            self.pos += 1;
            // Consume optional non-greedy `?` modifier after `*`/`+`/`?`.
            if q != '?' && self.peek() == Some('?') {
                self.pos += 1;
            }
            atom = match q {
                '*' => {
                    let e = self.push(NfaState::Pending)?;
                    let s = self.push(NfaState::Split(atom.0, e))?;
                    self.states[atom.1] = NfaState::Jump(s);
                    (s, e)
                }
                '+' => {
                    let e = self.push(NfaState::Pending)?;
                    self.states[atom.1] = NfaState::Split(atom.0, e);
                    (atom.0, e)
                }
                '?' => {
                    let e = self.push(NfaState::Pending)?;
                    let s = self.push(NfaState::Split(atom.0, e))?;
                    self.states[atom.1] = NfaState::Jump(e);
                    (s, e)
                }
                _ => atom,
            };
        }
        Some(atom)
    }

    fn parse_atom(&mut self) -> Option<(usize, usize)> {
        let ch = self.peek()?;
        match ch {
            '(' => {
                self.pos += 1;
                // Skip non-capturing `(?:...)` header when present.
                if self.chars.get(self.pos) == Some(&'?')
                    && self.chars.get(self.pos + 1) == Some(&':')
                {
                    self.pos += 2;
                }
                let inner = self.parse_expr()?;
                if self.peek() != Some(')') {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            '[' => self.parse_char_class(),
            '^' => {
                self.pos += 1;
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::AnchorStart(e))?;
                Some((s, e))
            }
            '$' => {
                self.pos += 1;
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::AnchorEnd(e))?;
                Some((s, e))
            }
            '.' => {
                self.pos += 1;
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::Step(CharClass::Any, e))?;
                Some((s, e))
            }
            '\\' => {
                self.pos += 1;
                let esc = self.peek()?;
                self.pos += 1;
                let cls = escape_to_class(esc);
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::Step(cls, e))?;
                Some((s, e))
            }
            '*' | '+' | '?' | '|' | ')' => None,
            lit => {
                self.pos += 1;
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::Step(CharClass::Literal(lit), e))?;
                Some((s, e))
            }
        }
    }

    fn parse_char_class(&mut self) -> Option<(usize, usize)> {
        self.pos += 1; // consume '['
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut shorthands = Vec::new();
        let mut first = true;
        while let Some(ch) = self.peek() {
            if ch == ']' && !first {
                self.pos += 1;
                let e = self.push(NfaState::Pending)?;
                let s = self.push(NfaState::Step(
                    CharClass::Set {
                        negated,
                        ranges,
                        shorthands,
                    },
                    e,
                ))?;
                return Some((s, e));
            }
            first = false;
            let start_char = if ch == '\\' {
                self.pos += 1;
                let esc = self.peek()?;
                self.pos += 1;
                match escape_to_class(esc) {
                    CharClass::Literal(c) => Some(c),
                    shorthand => {
                        shorthands.push(shorthand);
                        None
                    }
                }
            } else {
                self.pos += 1;
                Some(ch)
            };

            if let Some(lo) = start_char {
                if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']')
                {
                    self.pos += 1; // consume '-'
                    let hi = match self.peek()? {
                        '\\' => {
                            self.pos += 1;
                            let esc = self.peek()?;
                            self.pos += 1;
                            esc
                        }
                        c => {
                            self.pos += 1;
                            c
                        }
                    };
                    let (a, b) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                    ranges.push((a, b));
                } else {
                    ranges.push((lo, lo));
                }
            }
        }
        None
    }
}

fn escape_to_class(esc: char) -> CharClass {
    match esc {
        'd' => CharClass::Digit(false),
        'D' => CharClass::Digit(true),
        'w' => CharClass::Word(false),
        'W' => CharClass::Word(true),
        's' => CharClass::Space(false),
        'S' => CharClass::Space(true),
        'n' => CharClass::Literal('\n'),
        't' => CharClass::Literal('\t'),
        'r' => CharClass::Literal('\r'),
        other => CharClass::Literal(other),
    }
}

impl MiniRegex {
    fn compile(pattern: &str) -> Option<Self> {
        let (case_insensitive, body) = if let Some(rest) = pattern.strip_prefix("(?i)") {
            (true, rest)
        } else {
            (false, pattern)
        };
        if body.chars().count() > 512 {
            return None;
        }
        let chars: Vec<char> = body.chars().collect();
        let mut compiler = RegexCompiler {
            chars: &chars,
            pos: 0,
            states: Vec::with_capacity(chars.len() * 2 + 4),
        };
        let (start, end) = compiler.parse_expr()?;
        if compiler.pos != chars.len() {
            return None;
        }
        compiler.states[end] = NfaState::Match;
        Some(Self {
            states: compiler.states,
            start,
            match_state: end,
            case_insensitive,
        })
    }

    fn add_epsilon(&self, root: usize, pos: usize, len: usize, active: &mut [bool]) {
        let mut stack = vec![root];
        while let Some(st) = stack.pop() {
            if active[st] {
                continue;
            }
            active[st] = true;
            match self.states[st] {
                NfaState::Jump(next) => stack.push(next),
                NfaState::Split(a, b) => {
                    stack.push(b);
                    stack.push(a);
                }
                NfaState::AnchorStart(next) if pos == 0 => stack.push(next),
                NfaState::AnchorEnd(next) if pos == len => stack.push(next),
                _ => {}
            }
        }
    }

    fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let len = chars.len();
        let n = self.states.len();
        let mut current = vec![false; n];
        let mut next = vec![false; n];

        for (pos, &ch) in chars.iter().enumerate() {
            self.add_epsilon(self.start, pos, len, &mut current);
            if current[self.match_state] {
                return true;
            }
            next.fill(false);
            for (st_id, &is_active) in current.iter().enumerate() {
                if !is_active {
                    continue;
                }
                if let NfaState::Step(ref cls, target) = self.states[st_id] {
                    if cls.matches(ch, self.case_insensitive) {
                        self.add_epsilon(target, pos + 1, len, &mut next);
                    }
                }
            }
            std::mem::swap(&mut current, &mut next);
        }
        self.add_epsilon(self.start, len, len, &mut current);
        current[self.match_state]
    }
}

/// Matches a Jetpack Compose `Modifier.testTag(...)` locator against a `UiNode`.
///
/// Matches when `resource_id` equals `tag` (bare Compose tag exposed via
/// `Modifier.semantics { testTagsAsResourceId = true }`) or ends with `:{tag}` / `/{tag}`
/// (package-qualified Android resource IDs). When `resource_id` is empty, falls back to exact
/// `content_desc` matching (including XML `content-desc`-only nodes promoted into `label` by
/// `walk_node`).
fn matches_test_tag(node: &UiNode, tag: &str) -> bool {
    if !node.resource_id.is_empty() {
        return node.resource_id == tag
            || node
                .resource_id
                .strip_suffix(tag)
                .is_some_and(|prefix| prefix.ends_with(':') || prefix.ends_with('/'));
    }
    node.content_desc == tag || (node.content_desc.is_empty() && node.label == tag)
}

/// Resolves a node in `snap` matching a stable `UiSelector` (`text`, `regex`, `resource_id`,
/// `test_tag`, `role`, `checked`, `enabled`, `index`, and spatial relations
/// `below`/`above`/`left_of`/`right_of`).
///
/// Exact case-insensitive text matches take precedence over substring matches when `text` is set.
/// When relational predicates are specified, anchor nodes are resolved first, candidates are
/// filtered strictly to the requested spatial half-plane(s), and the closest matching node
/// (preferring cross-axis alignment) is returned deterministically.
#[must_use]
pub fn find_by_selector<'a>(snap: &'a UiSnapshot, sel: &UiSelector) -> Option<&'a UiNode> {
    find_by_selector_inner(snap, sel, 0)
}

fn find_by_selector_inner<'a>(
    snap: &'a UiSnapshot,
    sel: &UiSelector,
    depth: u8,
) -> Option<&'a UiNode> {
    if depth > MAX_SELECTOR_DEPTH {
        return None;
    }

    let want_text = sel
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let want_regex = sel
        .regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let want_id = sel
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(shorten_resource_id);
    let want_test_tag = sel
        .test_tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let want_role = sel
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let has_relation = sel.below.is_some()
        || sel.above.is_some()
        || sel.left_of.is_some()
        || sel.right_of.is_some();

    if want_text.is_none()
        && want_regex.is_none()
        && want_id.is_none()
        && want_test_tag.is_none()
        && want_role.is_none()
        && sel.checked.is_none()
        && sel.enabled.is_none()
        && !has_relation
    {
        return None;
    }

    let compiled_regex = match want_regex {
        Some(pat) => Some(MiniRegex::compile(pat)?),
        None => None,
    };

    // 1. Resolve all relational anchor nodes first; missing anchor aborts cleanly.
    let mut anchors: Vec<(&'a UiNode, SpatialDir)> = Vec::new();
    if let Some(ref anchor_sel) = sel.below {
        anchors.push((
            find_by_selector_inner(snap, anchor_sel, depth + 1)?,
            SpatialDir::Below,
        ));
    }
    if let Some(ref anchor_sel) = sel.above {
        anchors.push((
            find_by_selector_inner(snap, anchor_sel, depth + 1)?,
            SpatialDir::Above,
        ));
    }
    if let Some(ref anchor_sel) = sel.left_of {
        anchors.push((
            find_by_selector_inner(snap, anchor_sel, depth + 1)?,
            SpatialDir::LeftOf,
        ));
    }
    if let Some(ref anchor_sel) = sel.right_of {
        anchors.push((
            find_by_selector_inner(snap, anchor_sel, depth + 1)?,
            SpatialDir::RightOf,
        ));
    }

    let matches_base = |n: &UiNode| -> bool {
        if let Some(role) = want_role {
            if !n.role.eq_ignore_ascii_case(role) {
                return false;
            }
        }
        if let Some(id) = want_id.as_deref() {
            if !n.resource_id.eq_ignore_ascii_case(id) {
                return false;
            }
        }
        if let Some(tag) = want_test_tag {
            if !matches_test_tag(n, tag) {
                return false;
            }
        }
        if let Some(want_checked) = sel.checked {
            if n.checked != want_checked {
                return false;
            }
        }
        if let Some(want_enabled) = sel.enabled {
            if n.enabled != want_enabled {
                return false;
            }
        }
        if let Some(ref re) = compiled_regex {
            if !re.is_match(&n.label) && !re.is_match(&n.content_desc) {
                return false;
            }
        }
        true
    };

    let spatial_score = |cand: &'a UiNode| -> Option<SpatialRank> {
        let mut combined = SpatialRank {
            cross_miss: 0,
            half_plane_overlap: 0,
            edge_dist_sq: 0,
            center_dist_sq: 0,
        };
        for &(anchor, dir) in &anchors {
            if std::ptr::eq(cand, anchor) {
                return None;
            }
            let r = spatial_relation_rank(&cand.bounds, &anchor.bounds, dir)?;
            combined.cross_miss = combined.cross_miss.saturating_add(r.cross_miss);
            combined.half_plane_overlap = combined
                .half_plane_overlap
                .saturating_add(r.half_plane_overlap);
            combined.edge_dist_sq = combined.edge_dist_sq.saturating_add(r.edge_dist_sq);
            combined.center_dist_sq = combined.center_dist_sq.saturating_add(r.center_dist_sq);
        }
        Some(combined)
    };

    let select_candidate = |exact_only: bool| -> Option<&'a UiNode> {
        let needle = want_text.map(|t| t.to_ascii_lowercase());
        let matches_text = |n: &UiNode| -> bool {
            let Some(txt) = want_text else {
                return true;
            };
            if exact_only {
                n.label.eq_ignore_ascii_case(txt) || n.content_desc.eq_ignore_ascii_case(txt)
            } else {
                let low = needle.as_deref().unwrap_or_default();
                n.label.to_ascii_lowercase().contains(low)
                    || n.content_desc.to_ascii_lowercase().contains(low)
            }
        };

        if anchors.is_empty() {
            return snap
                .nodes
                .iter()
                .filter(|n| matches_base(n) && matches_text(n))
                .nth(sel.index);
        }

        let mut ranked: Vec<(SpatialRank, usize, &'a UiNode)> = snap
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, n)| {
                if !matches_base(n) || !matches_text(n) {
                    return None;
                }
                let rank = spatial_score(n)?;
                Some((rank, idx, n))
            })
            .collect();
        ranked.sort_by_key(|(rank, idx, _)| (*rank, *idx));
        ranked.get(sel.index).map(|(_, _, node)| *node)
    };

    // 2. Pass 1: exact case-insensitive match on text/content_desc.
    let exact = select_candidate(true);
    if exact.is_some() || want_text.is_none() {
        return exact;
    }

    // 3. Pass 2: case-insensitive substring fallback when text did not match exactly.
    select_candidate(false)
}

fn node_signature(n: &UiNode) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{},{},{},{}",
        n.role,
        n.label,
        n.content_desc,
        n.resource_id,
        n.checked,
        n.enabled,
        n.focused,
        n.bounds.left,
        n.bounds.top,
        n.bounds.right,
        n.bounds.bottom
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{NetworkConfig, PolicyConfig};

    fn test_policy() -> PolicyGuard {
        PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default()).unwrap()
    }

    const SAMPLE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.gtfostudios.radio" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Continue with Google" resource-id="com.gtfostudios.radio:id/btn_google" class="android.widget.Button" package="com.gtfostudios.radio" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[54,1420][1026,1568]" />
    <node index="1" text="hunter2" resource-id="com.gtfostudios.radio:id/et_secret" class="android.widget.EditText" package="com.gtfostudios.radio" content-desc="PIN" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="true" scrollable="false" long-clickable="false" password="true" selected="false" bounds="[54,1000][1026,1120]" />
  </node>
</hierarchy>"#;

    #[test]
    fn parses_android_xml_scrubs_passwords_and_prunes_empty_containers() {
        let policy = test_policy();
        let snap = parse_android_ui_xml(SAMPLE_XML, &policy, ParseUiOptions::default()).unwrap();
        assert_eq!(snap.package.as_deref(), Some("com.gtfostudios.radio"));
        assert_eq!(snap.screen_width, 1080);
        assert_eq!(snap.screen_height, 2400);
        assert_eq!(snap.nodes.len(), 2);
        assert_eq!(snap.nodes[0].ref_id, "e1");
        assert_eq!(snap.nodes[0].role, "button");
        assert_eq!(snap.nodes[0].resource_id, "btn_google");
        assert_eq!(snap.nodes[1].ref_id, "e2");
        assert_eq!(snap.nodes[1].role, "text_field");
        assert_eq!(snap.nodes[1].label, "[PASSWORD]");
        assert!(!snap.keyboard_visible);
        assert!(snap.blocking_dialog.is_none());
        assert!(!format_snapshot(&snap, 8192).contains("hunter2"));
    }

    #[test]
    fn snapshot_diff_reports_only_changed_nodes() {
        let policy = test_policy();
        let snap1 = parse_android_ui_xml(SAMPLE_XML, &policy, ParseUiOptions::default()).unwrap();
        let xml2 = SAMPLE_XML.replace("Continue with Google", "Signed In");
        let snap2 = parse_android_ui_xml(&xml2, &policy, ParseUiOptions::default()).unwrap();
        let diff = format_snapshot_diff(&snap1, &snap2, 8192);
        assert!(diff.contains("- [e1] button \"Continue with Google\""));
        assert!(diff.contains("+ [e1] button \"Signed In\""));
        assert!(!diff.contains("et_secret"));
    }

    #[test]
    fn parses_multi_window_xml_and_strips_ime_keyboard_nodes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy multi_window="true">
  <window id="1" display="0" type="system" active="false" focused="false" title="StatusBar">
    <node text="12:00" class="android.widget.TextView" package="com.android.systemui" bounds="[0,0][1080,80]" />
  </window>
  <window id="2" display="0" type="application" active="true" focused="true" title="Login">
    <node text="Email" resource-id="com.example.app:id/email" class="android.widget.EditText" package="com.example.app" clickable="true" focused="true" bounds="[40,300][1040,420]" />
  </window>
  <window id="3" display="0" type="input_method" active="false" focused="false" title="InputMethod">
    <node text="q" class="android.widget.Button" package="com.google.android.inputmethod.latin" clickable="true" bounds="[0,1800][108,1950]" />
    <node text="w" class="android.widget.Button" package="com.google.android.inputmethod.latin" clickable="true" bounds="[108,1800][216,1950]" />
  </window>
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(
            xml,
            &policy,
            ParseUiOptions {
                screen_width: 1080,
                screen_height: 2400,
                include_all: false,
            },
        )
        .unwrap();

        assert_eq!(snap.display_id, Some(0));
        assert_eq!(snap.package.as_deref(), Some("com.example.app"));
        assert!(snap.keyboard_visible);
        assert!(snap.blocking_dialog.is_none());
        assert_eq!(snap.total_raw_nodes, 4);
        assert!(snap.nodes.iter().all(|n| !n.package.contains("inputmethod")));
        assert!(snap.nodes.iter().any(|n| n.resource_id == "email"));

        let rendered = format_snapshot(&snap, 8192);
        assert!(rendered.contains("display=0"));
        assert!(rendered.contains("keyboard=visible"));

        // include_all retains IME keys while still setting keyboard_visible = true.
        let snap_all = parse_android_ui_xml(
            xml,
            &policy,
            ParseUiOptions {
                screen_width: 1080,
                screen_height: 2400,
                include_all: true,
            },
        )
        .unwrap();
        assert!(snap_all.keyboard_visible);
        assert!(snap_all.nodes.iter().any(|n| n.label == "q"));
    }

    #[test]
    fn strips_ime_by_package_name_in_legacy_tree() {
        let xml = r#"<hierarchy>
  <node text="Search" class="android.widget.EditText" package="com.example.shop" clickable="true" bounds="[40,120][1040,220]" />
  <node text="" class="android.widget.FrameLayout" package="com.samsung.android.honeyboard" bounds="[0,1600][1080,2400]">
    <node text="a" class="android.widget.Button" package="com.samsung.android.honeyboard" clickable="true" bounds="[0,1700][100,1850]" />
  </node>
</hierarchy>"#;
        let policy = test_policy();
        let snap = parse_android_ui_xml(xml, &policy, ParseUiOptions::default()).unwrap();
        assert!(snap.keyboard_visible);
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].label, "Search");
    }

    #[test]
    fn prunes_nodes_under_ten_percent_visible_while_keeping_visible_children_and_focused_nodes() {
        let xml = r#"<hierarchy>
  <node text="Offscreen parent" class="android.widget.LinearLayout" package="com.example.list" clickable="false" bounds="[0,2350][1080,3500]">
    <node text="Visible child" class="android.widget.Button" package="com.example.list" clickable="true" bounds="[40,2200][1040,2360]" />
  </node>
  <node text="Mostly offscreen" class="android.widget.Button" package="com.example.list" clickable="true" bounds="[0,2390][1080,2600]" />
  <node text="Focused offscreen" class="android.widget.EditText" package="com.example.list" clickable="true" focused="true" bounds="[0,2390][1080,2600]" />
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(
            xml,
            &policy,
            ParseUiOptions {
                screen_width: 1080,
                screen_height: 2400,
                include_all: false,
            },
        )
        .unwrap();

        let labels: Vec<&str> = snap.nodes.iter().map(|n| n.label.as_str()).collect();
        assert_eq!(labels, vec!["Visible child", "Focused offscreen"]);
    }

    #[test]
    fn promotes_child_caption_and_deduplicates_non_clickable_child_textviews() {
        let xml = r#"<hierarchy>
  <node text="" content-desc="" class="android.widget.LinearLayout" package="com.example.settings" clickable="true" bounds="[0,200][1080,360]">
    <node text="Notifications" resource-id="android:id/title" class="android.widget.TextView" package="com.example.settings" clickable="false" bounds="[48,220][500,280]" />
    <node text="Enabled" resource-id="android:id/summary" class="android.widget.TextView" package="com.example.settings" clickable="false" bounds="[48,285][300,340]" />
    <node text="" class="android.widget.Switch" package="com.example.settings" checkable="true" checked="true" clickable="false" bounds="[900,230][1040,330]" />
  </node>
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(xml, &policy, ParseUiOptions::default()).unwrap();
        assert_eq!(snap.nodes.len(), 2);
        assert_eq!(snap.nodes[0].role, "button");
        assert_eq!(snap.nodes[0].label, "Notifications · Enabled");
        assert_eq!(snap.nodes[1].role, "switch");
        assert!(snap.nodes[1].checked);
    }

    #[test]
    fn detects_permission_and_anr_blocking_dialogs_and_renders_banner() {
        let perm_xml = r#"<hierarchy multi_window="true">
  <window id="1" display="0" type="application" active="false" focused="false" title="Main">
    <node text="Camera" class="android.widget.Button" package="com.example.cam" clickable="true" bounds="[40,200][400,320]" />
  </window>
  <window id="2" display="0" type="application" active="true" focused="true" title="GrantPermissionsActivity">
    <node text="Allow Cam to take pictures?" resource-id="com.android.permissioncontroller:id/permission_message" class="android.widget.TextView" package="com.google.android.permissioncontroller" bounds="[100,900][980,1040]" />
    <node text="While using the app" resource-id="com.android.permissioncontroller:id/permission_allow_foreground_only_button" class="android.widget.Button" package="com.google.android.permissioncontroller" clickable="true" bounds="[100,1100][980,1220]" />
  </window>
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(perm_xml, &policy, ParseUiOptions::default()).unwrap();
        assert_eq!(
            snap.blocking_dialog.as_deref(),
            Some("Allow Cam to take pictures?")
        );
        let rendered = format_snapshot(&snap, 8192);
        assert!(rendered.contains("[blocking_dialog: Allow Cam to take pictures?]\n"));

        let anr_xml = r#"<hierarchy>
  <node text="MyApp isn't responding" resource-id="android:id/alertTitle" class="android.widget.TextView" package="android" bounds="[100,900][980,1000]" />
  <node text="Close app" class="android.widget.Button" package="android" clickable="true" bounds="[100,1100][980,1200]" />
</hierarchy>"#;
        let anr_snap = parse_android_ui_xml(anr_xml, &policy, ParseUiOptions::default()).unwrap();
        assert_eq!(
            anr_snap.blocking_dialog.as_deref(),
            Some("MyApp isn't responding")
        );
    }

    #[test]
    fn format_best_delta_picks_byte_smallest_and_extracts_new_status_text() {
        let policy = test_policy();
        let base_xml = r#"<hierarchy>
  <node text="Title" class="android.widget.TextView" package="com.example.app" bounds="[40,100][1040,180]" />
  <node text="Item 1" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,200][1040,320]" />
  <node text="Item 2" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,340][1040,460]" />
  <node text="Item 3" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,480][1040,600]" />
  <node text="Item 4" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,620][1040,740]" />
  <node text="Save" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,800][1040,920]" />
</hierarchy>"#;
        let after_save_xml = r#"<hierarchy>
  <node text="Title" class="android.widget.TextView" package="com.example.app" bounds="[40,100][1040,180]" />
  <node text="Item 1" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,200][1040,320]" />
  <node text="Item 2" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,340][1040,460]" />
  <node text="Item 3" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,480][1040,600]" />
  <node text="Item 4" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,620][1040,740]" />
  <node text="Save" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,800][1040,920]" />
  <node text="Saved successfully" class="android.widget.TextView" package="com.example.app" bounds="[40,2100][1040,2200]" />
</hierarchy>"#;

        let prev = parse_android_ui_xml(base_xml, &policy, ParseUiOptions::default()).unwrap();
        let curr =
            parse_android_ui_xml(after_save_xml, &policy, ParseUiOptions::default()).unwrap();

        // Small incremental change -> diff is strictly smaller than full snapshot.
        let delta = format_best_delta(Some(&prev), &curr, 8192);
        assert!(delta.is_diff);
        assert_eq!(delta.status_text, vec!["Saved successfully".to_string()]);
        assert!(delta.text.starts_with("@snapshot-diff"));

        // Completely new tiny screen -> full snapshot is smaller than diff (which lists all removals).
        let new_screen_xml = r#"<hierarchy>
  <node text="Done" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,400][1040,520]" />
</hierarchy>"#;
        let next = parse_android_ui_xml(new_screen_xml, &policy, ParseUiOptions::default()).unwrap();
        let full_delta = format_best_delta(Some(&prev), &next, 8192);
        assert!(!full_delta.is_diff);
        assert!(full_delta.text.starts_with("@snapshot "));
    }

    #[test]
    fn find_by_selector_matches_text_id_role_and_index() {
        let xml = r#"<hierarchy>
  <node text="Save" resource-id="com.example.app:id/btn_primary" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,200][500,320]" />
  <node text="Save Draft" resource-id="com.example.app:id/btn_secondary" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[540,200][1040,320]" />
  <node text="Save" class="android.widget.TextView" package="com.example.app" clickable="false" bounds="[40,400][500,480]" />
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(xml, &policy, ParseUiOptions::default()).unwrap();

        // Exact text + role match.
        let found = find_by_selector(
            &snap,
            &UiSelector {
                text: Some("save".to_string()),
                role: Some("button".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(found.resource_id, "btn_primary");

        // Resource ID accepts full Android `pkg:id/name` syntax.
        let by_id = find_by_selector(
            &snap,
            &UiSelector {
                resource_id: Some("com.example.app:id/btn_secondary".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(by_id.label, "Save Draft");

        // Index selection across multiple exact matches.
        let second = find_by_selector(
            &snap,
            &UiSelector {
                text: Some("Save".to_string()),
                index: 1,
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(second.role, "text");

        // Substring fallback when no exact match exists.
        let sub = find_by_selector(
            &snap,
            &UiSelector {
                text: Some("Draft".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(sub.resource_id, "btn_secondary");

        // Empty selector returns None.
        assert!(find_by_selector(&snap, &UiSelector::default()).is_none());
    }

    #[test]
    fn find_by_selector_supports_regex_checked_enabled_and_spatial_relations() {
        let xml = r#"<hierarchy>
  <node text="Notifications" class="android.widget.TextView" package="com.example.app" enabled="true" bounds="[40,200][500,280]" />
  <node text="" resource-id="com.example.app:id/sw_notif" class="android.widget.Switch" package="com.example.app" checkable="true" checked="true" enabled="true" clickable="true" bounds="[860,200][1020,280]" />
  <node text="Dark Mode" class="android.widget.TextView" package="com.example.app" enabled="true" bounds="[40,360][500,440]" />
  <node text="" resource-id="com.example.app:id/sw_dark" class="android.widget.Switch" package="com.example.app" checkable="true" checked="false" enabled="true" clickable="true" bounds="[860,360][1020,440]" />
  <node text="Beta Feature" class="android.widget.TextView" package="com.example.app" enabled="true" bounds="[40,520][500,600]" />
  <node text="" resource-id="com.example.app:id/sw_beta" class="android.widget.Switch" package="com.example.app" checkable="true" checked="false" enabled="false" clickable="true" bounds="[860,520][1020,600]" />
  <node text="Order #4821" resource-id="com.example.app:id/btn_order" class="android.widget.Button" package="com.example.app" clickable="true" enabled="true" bounds="[40,700][500,820]" />
  <node text="Cancel" resource-id="com.example.app:id/btn_cancel" class="android.widget.Button" package="com.example.app" clickable="true" enabled="true" bounds="[560,700][1020,820]" />
</hierarchy>"#;

        let policy = test_policy();
        let snap = parse_android_ui_xml(xml, &policy, ParseUiOptions::default()).unwrap();

        // right_of resolves the switch on the same row as "Dark Mode".
        let sw_dark = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("switch".to_string()),
                right_of: Some(Box::new(UiSelector {
                    text: Some("Dark Mode".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(sw_dark.resource_id, "sw_dark");

        // below prefers the closest horizontally aligned node beneath "Notifications".
        let below_notif = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("text".to_string()),
                below: Some(Box::new(UiSelector {
                    text: Some("Notifications".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(below_notif.label, "Dark Mode");

        // above resolves the node directly above "Beta Feature".
        let above_beta = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("text".to_string()),
                above: Some(Box::new(UiSelector {
                    text: Some("Beta Feature".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(above_beta.label, "Dark Mode");

        // left_of resolves the button to the left of "Cancel".
        let left_of_cancel = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("button".to_string()),
                left_of: Some(Box::new(UiSelector {
                    text: Some("Cancel".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(left_of_cancel.resource_id, "btn_order");

        // checked & enabled filters.
        let checked_sw = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("switch".to_string()),
                checked: Some(true),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(checked_sw.resource_id, "sw_notif");

        let disabled_sw = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("switch".to_string()),
                enabled: Some(false),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(disabled_sw.resource_id, "sw_beta");

        // Pure-Rust regex selector (`^Order #\d{4}$` and case-insensitive `(?i)dark\s+mode`).
        let by_regex = find_by_selector(
            &snap,
            &UiSelector {
                regex: Some(r"^Order #[0-9]+$".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(by_regex.resource_id, "btn_order");

        let by_ci_regex = find_by_selector(
            &snap,
            &UiSelector {
                regex: Some(r"(?i)^(dark|light)\s+mode$".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(by_ci_regex.label, "Dark Mode");

        // Invalid regex returns None safely instead of panicking.
        assert!(find_by_selector(
            &snap,
            &UiSelector {
                regex: Some("[unclosed".to_string()),
                ..UiSelector::default()
            },
        )
        .is_none());

        // Missing relational anchor returns None.
        assert!(find_by_selector(
            &snap,
            &UiSelector {
                role: Some("switch".to_string()),
                right_of: Some(Box::new(UiSelector {
                    text: Some("Nonexistent".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .is_none());

        // Combined spatial predicates (below Notifications + right_of Dark Mode -> sw_dark).
        let combined = find_by_selector(
            &snap,
            &UiSelector {
                role: Some("switch".to_string()),
                below: Some(Box::new(UiSelector {
                    text: Some("Notifications".to_string()),
                    ..UiSelector::default()
                })),
                right_of: Some(Box::new(UiSelector {
                    text: Some("Dark Mode".to_string()),
                    ..UiSelector::default()
                })),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(combined.resource_id, "sw_dark");

        // ReDoS-prone pattern completes instantaneously in linear time without panic.
        let redos_re = MiniRegex::compile("(a+)+b").unwrap();
        assert!(!redos_re.is_match(&"a".repeat(64)));
    }

    #[test]
    fn find_by_selector_matches_compose_test_tag_variants() {
        let xml = r#"<hierarchy>
  <node text="Sign In" resource-id="login_btn" class="android.view.View" package="com.example.app" clickable="true" bounds="[40,200][500,320]" />
  <node text="Submit" resource-id="com.example.app:id/submit_btn" class="android.widget.Button" package="com.example.app" clickable="true" bounds="[40,360][500,480]" />
  <node text="Duplicate Suffix" resource-id="my_login_btn" class="android.view.View" package="com.example.app" clickable="true" bounds="[40,520][500,640]" />
  <node text="Continue" content-desc="desc_fallback_tag" resource-id="" class="android.view.View" package="com.example.app" clickable="true" bounds="[40,680][500,800]" />
  <node text="" content-desc="icon_close_tag" resource-id="" class="android.view.View" package="com.example.app" clickable="true" bounds="[900,80][1040,220]" />
  <node text="Shadowed" content-desc="shadowed_tag" resource-id="com.example.app:id/other_id" class="android.view.View" package="com.example.app" clickable="true" bounds="[40,840][500,960]" />
</hierarchy>"#;

        let policy = test_policy();
        let mut snap = parse_android_ui_xml(xml, &policy, ParseUiOptions::default()).unwrap();

        // Add raw unshortened `pkg:id/tag`, `pkg:tag`, and direct `content_desc` nodes to cover
        // snapshots constructed outside XML parsing (or non-`:id/` separators).
        snap.nodes.push(UiNode {
            ref_id: "e7".to_string(),
            role: "button".to_string(),
            label: "Profile".to_string(),
            content_desc: String::new(),
            resource_id: "com.example.app:id/profile_btn".to_string(),
            class_name: "android.view.View".to_string(),
            package: "com.example.app".to_string(),
            bounds: Rect::new(40, 1000, 500, 1120),
            depth: 1,
            clickable: true,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        });
        snap.nodes.push(UiNode {
            ref_id: "e8".to_string(),
            role: "button".to_string(),
            label: "Settings".to_string(),
            content_desc: String::new(),
            resource_id: "com.example.app:settings_btn".to_string(),
            class_name: "android.view.View".to_string(),
            package: "com.example.app".to_string(),
            bounds: Rect::new(40, 1160, 500, 1280),
            depth: 1,
            clickable: true,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        });
        snap.nodes.push(UiNode {
            ref_id: "e9".to_string(),
            role: "button".to_string(),
            label: String::new(),
            content_desc: "direct_desc_tag".to_string(),
            resource_id: String::new(),
            class_name: "android.view.View".to_string(),
            package: "com.example.app".to_string(),
            bounds: Rect::new(40, 1320, 500, 1440),
            depth: 1,
            clickable: true,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        });

        // 1. Exact bare Compose testTag (`testTagsAsResourceId = true`).
        let bare = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("login_btn".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(bare.label, "Sign In");

        // Must NOT match an unrelated suffix like `my_login_btn` when searching `login_btn` at index 1.
        assert!(find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("login_btn".to_string()),
                index: 1,
                ..UiSelector::default()
            },
        )
        .is_none());

        // 2. Package-qualified Android resource-id (both XML-shortened and raw `/{tag}` / `:{tag}`).
        let xml_qualified = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("submit_btn".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(xml_qualified.label, "Submit");

        let slash_qualified = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("profile_btn".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(slash_qualified.ref_id, "e7");

        let colon_qualified = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("settings_btn".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(colon_qualified.ref_id, "e8");

        // 3. content-desc fallback when resource_id is empty (text+desc, desc-only XML, direct struct).
        let desc_with_text = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("desc_fallback_tag".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(desc_with_text.label, "Continue");

        let desc_only_xml = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("icon_close_tag".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(desc_only_xml.label, "icon_close_tag");

        let direct_desc = find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("direct_desc_tag".to_string()),
                ..UiSelector::default()
            },
        )
        .unwrap();
        assert_eq!(direct_desc.ref_id, "e9");

        // When resource_id is non-empty, content_desc fallback MUST NOT trigger.
        assert!(find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("shadowed_tag".to_string()),
                ..UiSelector::default()
            },
        )
        .is_none());

        // When content_desc is distinct from label, label MUST NOT falsely match test_tag.
        assert!(find_by_selector(
            &snap,
            &UiSelector {
                test_tag: Some("Continue".to_string()),
                ..UiSelector::default()
            },
        )
        .is_none());
    }

    #[test]
    fn ui_selector_serde_remains_backwards_compatible() {
        let legacy = UiSelector {
            text: Some("Save".to_string()),
            ..UiSelector::default()
        };
        assert!(legacy.test_tag.is_none());
        let rendered = format!("{legacy:?}");
        assert!(rendered.contains("Save"));
    }

    #[test]
    fn format_node_line_emits_only_non_default_states() {
        let default_checkbox = UiNode {
            ref_id: "e1".to_string(),
            role: "checkbox".to_string(),
            label: "Auto-sync".to_string(),
            content_desc: String::new(),
            resource_id: "cb_sync".to_string(),
            class_name: "android.widget.CheckBox".to_string(),
            package: "com.example.app".to_string(),
            bounds: Rect::new(10, 20, 110, 70),
            depth: 2,
            clickable: true,
            editable: false,
            scrollable: false,
            checkable: true,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        };
        let default_line = format_node_line(&default_checkbox);
        assert!(default_line.contains("[click]"));
        assert!(!default_line.contains("unchecked"));
        assert!(!default_line.contains("enabled"));
        assert!(!default_line.contains("focused"));
        assert!(!default_line.contains("selected"));
        assert!(!default_line.contains("disabled"));

        let active_checkbox = UiNode {
            checked: true,
            enabled: false,
            focused: true,
            selected: true,
            ..default_checkbox
        };
        let active_line = format_node_line(&active_checkbox);
        assert!(active_line.contains("[click,checked,focused,selected,disabled]"));
    }
}
