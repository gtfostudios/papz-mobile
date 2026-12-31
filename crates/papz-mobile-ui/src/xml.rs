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
    pub role: Option<String>,
    #[serde(default)]
    pub index: usize,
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
    if node.checkable {
        flags.push(if node.checked { "checked" } else { "unchecked" });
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

/// Resolves a node in `snap` matching a stable `UiSelector` (`text`, `resource_id`, `role`, `index`).
///
/// Exact case-insensitive text matches take precedence over substring matches when `text` is set.
#[must_use]
pub fn find_by_selector<'a>(snap: &'a UiSnapshot, sel: &UiSelector) -> Option<&'a UiNode> {
    let want_text = sel
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let want_id = sel
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(shorten_resource_id);
    let want_role = sel
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if want_text.is_none() && want_id.is_none() && want_role.is_none() {
        return None;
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
        true
    };

    // Pass 1: exact case-insensitive match on text/content_desc.
    let exact = snap
        .nodes
        .iter()
        .filter(|n| {
            if !matches_base(n) {
                return false;
            }
            if let Some(txt) = want_text {
                n.label.eq_ignore_ascii_case(txt) || n.content_desc.eq_ignore_ascii_case(txt)
            } else {
                true
            }
        })
        .nth(sel.index);
    if exact.is_some() || want_text.is_none() {
        return exact;
    }

    // Pass 2: case-insensitive substring fallback when text did not match exactly.
    let needle = want_text.unwrap_or_default().to_ascii_lowercase();
    snap.nodes
        .iter()
        .filter(|n| {
            if !matches_base(n) {
                return false;
            }
            n.label.to_ascii_lowercase().contains(&needle)
                || n.content_desc.to_ascii_lowercase().contains(&needle)
        })
        .nth(sel.index)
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
}
