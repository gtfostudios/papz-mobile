//! Zero-copy Android Accessibility XML -> ref-addressed `UiSnapshot` parser (`yabby-xml`),
//! compact formatter, and token-saving snapshot diff engine.

use papz_mobile_core::{Platform, PolicyGuard, Rect, UiNode, UiSnapshot};
use std::collections::BTreeSet;
use thiserror::Error;
use yabby_xml::{Document, Node};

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

/// Parses an Android `uiautomator` XML hierarchy using `yabby-xml` into a compact `UiSnapshot`.
pub fn parse_android_ui_xml(
    xml: &str,
    policy: &PolicyGuard,
    opts: ParseUiOptions,
) -> Result<UiSnapshot, UiParseError> {
    let doc = Document::parse(xml).map_err(|e| UiParseError::Xml(e.to_string()))?;
    let mut nodes = Vec::with_capacity(64);
    let mut total_raw_nodes = 0usize;
    let mut detected_package: Option<String> = None;
    let mut max_right = opts.screen_width as i32;
    let mut max_bottom = opts.screen_height as i32;

    if let Some(root) = doc.root_element() {
        walk_node(
            root,
            0,
            policy,
            opts.include_all,
            &mut total_raw_nodes,
            &mut detected_package,
            &mut max_right,
            &mut max_bottom,
            &mut nodes,
        );
    }

    Ok(UiSnapshot {
        platform: Platform::Android,
        package: detected_package,
        screen_width: max_right.max(0) as u32,
        screen_height: max_bottom.max(0) as u32,
        total_raw_nodes,
        nodes,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_node(
    node: Node<'_, '_>,
    depth: u16,
    policy: &PolicyGuard,
    include_all: bool,
    total_raw_nodes: &mut usize,
    detected_package: &mut Option<String>,
    max_right: &mut i32,
    max_bottom: &mut i32,
    out: &mut Vec<UiNode>,
) {
    if node.is_element() && node.tag_name() == "node" {
        *total_raw_nodes += 1;
        let bounds = node
            .attribute("bounds")
            .and_then(parse_android_bounds)
            .unwrap_or_default();
        if bounds.right > *max_right {
            *max_right = bounds.right;
        }
        if bounds.bottom > *max_bottom {
            *max_bottom = bounds.bottom;
        }

        let pkg = node.attribute("package").unwrap_or("").trim();
        if detected_package.is_none()
            && !pkg.is_empty()
            && pkg != "com.android.systemui"
        {
            *detected_package = Some(pkg.to_string());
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
        let visible = node
            .attribute("visible-to-user")
            .map(|v| v != "false")
            .unwrap_or(true);
        let editable = is_editable_class(class_name);

        let raw_text = node.attribute("text").unwrap_or("").trim();
        let raw_desc = node.attribute("content-desc").unwrap_or("").trim();
        let raw_id = node.attribute("resource-id").unwrap_or("").trim();

        let clean_text = if password && policy.scrub_passwords && !raw_text.is_empty() {
            "[PASSWORD]".to_string()
        } else {
            collapse_whitespace(&policy.sanitize_untrusted(raw_text))
        };
        let clean_desc = collapse_whitespace(&policy.sanitize_untrusted(raw_desc));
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

        // Android TalkBack aggregates child TextView labels onto clickable non-scrollable
        // row containers (e.g. RecyclerView / Material Preference rows).
        if label.is_empty() && (clickable || checkable) && !scrollable {
            label = collect_descendant_label(node, policy);
        }

        let role = normalize_android_role(class_name, clickable, editable, checkable, scrollable);
        let meaningful = visible
            && !bounds.is_empty()
            && (include_all
                || clickable
                || editable
                || checkable
                || scrollable
                || !label.is_empty()
                || !short_id.is_empty());

        if meaningful {
            let ref_id = format!("e{}", out.len() + 1);
            out.push(UiNode {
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

    for child in node.children() {
        if child.is_element() {
            walk_node(
                child,
                depth.saturating_add(1),
                policy,
                include_all,
                total_raw_nodes,
                detected_package,
                max_right,
                max_bottom,
                out,
            );
        }
    }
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
fn collect_descendant_label(container: Node<'_, '_>, policy: &PolicyGuard) -> String {
    let mut parts = Vec::new();
    collect_descendant_parts(container, policy, &mut parts, 0);
    parts.join(" · ")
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
        if !child.is_element() || child.tag_name() != "node" {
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

/// Renders a full compact semantic snapshot with bounded `max_chars` and omission receipt.
#[must_use]
pub fn format_snapshot(snapshot: &UiSnapshot, max_chars: usize) -> String {
    let pkg = snapshot.package.as_deref().unwrap_or("unknown");
    let mut out = format!(
        "@snapshot platform={} pkg={} screen={}x{} nodes={} raw={}\n",
        snapshot.platform,
        pkg,
        snapshot.screen_width,
        snapshot.screen_height,
        snapshot.nodes.len(),
        snapshot.total_raw_nodes
    );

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
        "@snapshot-diff platform={} pkg={} screen={}x{} added={} removed={} total={}\n",
        curr.platform,
        pkg,
        curr.screen_width,
        curr.screen_height,
        added.len(),
        removed.len(),
        curr.nodes.len()
    );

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

    const SAMPLE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.gtfostudios.radio" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Continue with Google" resource-id="com.gtfostudios.radio:id/btn_google" class="android.widget.Button" package="com.gtfostudios.radio" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[54,1420][1026,1568]" />
    <node index="1" text="hunter2" resource-id="com.gtfostudios.radio:id/et_secret" class="android.widget.EditText" package="com.gtfostudios.radio" content-desc="PIN" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="true" scrollable="false" long-clickable="false" password="true" selected="false" bounds="[54,1000][1026,1120]" />
  </node>
</hierarchy>"#;

    #[test]
    fn parses_android_xml_scrubs_passwords_and_prunes_empty_containers() {
        let policy = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default()).unwrap();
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
        assert!(!format_snapshot(&snap, 8192).contains("hunter2"));
    }

    #[test]
    fn snapshot_diff_reports_only_changed_nodes() {
        let policy = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default()).unwrap();
        let snap1 = parse_android_ui_xml(SAMPLE_XML, &policy, ParseUiOptions::default()).unwrap();
        let xml2 = SAMPLE_XML.replace("Continue with Google", "Signed In");
        let snap2 = parse_android_ui_xml(&xml2, &policy, ParseUiOptions::default()).unwrap();
        let diff = format_snapshot_diff(&snap1, &snap2, 8192);
        assert!(diff.contains("- [e1] button \"Continue with Google\""));
        assert!(diff.contains("+ [e1] button \"Signed In\""));
        assert!(!diff.contains("et_secret"));
    }
}
