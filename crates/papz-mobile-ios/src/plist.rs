//! Pure-Rust XML Property List (`plist` 1.0) encoder and decoder backed by `roxmltree`.
//!
//! Used by `usbmuxd`, `lockdownd`, and Remote Service Discovery (`RSD`) handshakes with zero
//! unsafe code and zero additional external crate dependencies.

use crate::error::IosError;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Standard Apple XML Property List 1.0 header.
const PLIST_XML_HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n";

/// Strongly typed XML Property List value.
#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Dict(BTreeMap<String, PlistValue>),
    Array(Vec<PlistValue>),
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
}

impl PlistValue {
    /// Creates an empty plist dictionary.
    #[must_use]
    pub fn empty_dict() -> Self {
        Self::Dict(BTreeMap::new())
    }

    /// Returns a reference to the underlying map if this value is a `Dict`.
    #[must_use]
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }

    /// Returns a mutable reference to the underlying map if this value is a `Dict`.
    pub fn as_dict_mut(&mut self) -> Option<&mut BTreeMap<String, PlistValue>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the slice of items if this value is an `Array`.
    #[must_use]
    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the string slice if this value is a `String`.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the integer value if this value is an `Integer`.
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns a `u32` if this value is a non-negative `Integer` fitting in `u32`.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        self.as_i64().and_then(|n| u32::try_from(n).ok())
    }

    /// Returns a `u16` if this value is a non-negative `Integer` fitting in `u16`.
    #[must_use]
    pub fn as_u16(&self) -> Option<u16> {
        self.as_i64().and_then(|n| u16::try_from(n).ok())
    }

    /// Returns the floating-point value if this value is a `Real` (or lossless `Integer`).
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Real(v) => Some(*v),
            Self::Integer(n) => Some(*n as f64),
            _ => None,
        }
    }

    /// Returns the boolean value if this value is a `Bool`.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns raw binary bytes if this value is `Data`.
    #[must_use]
    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Looks up a dictionary entry by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.as_dict().and_then(|d| d.get(key))
    }

    /// Looks up a string entry in a dictionary.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    /// Looks up an integer entry in a dictionary.
    #[must_use]
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(Self::as_i64)
    }

    /// Looks up a boolean entry in a dictionary.
    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Self::as_bool)
    }

    /// Looks up an array entry in a dictionary.
    #[must_use]
    pub fn get_array(&self, key: &str) -> Option<&[PlistValue]> {
        self.get(key).and_then(Self::as_array)
    }

    /// Looks up a nested dictionary entry.
    #[must_use]
    pub fn get_dict(&self, key: &str) -> Option<&BTreeMap<String, PlistValue>> {
        self.get(key).and_then(Self::as_dict)
    }

    /// Serializes this value into a complete UTF-8 XML Property List 1.0 document.
    #[must_use]
    pub fn to_xml_string(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(PLIST_XML_HEADER);
        write_xml_value(self, 0, &mut out);
        out.push_str("</plist>\n");
        out
    }

    /// Serializes this value into UTF-8 XML Property List 1.0 bytes.
    #[must_use]
    pub fn to_xml_bytes(&self) -> Vec<u8> {
        self.to_xml_string().into_bytes()
    }

    /// Parses an XML Property List 1.0 document into a [`PlistValue`].
    ///
    /// # Errors
    /// Returns [`IosError::Plist`] if the XML is malformed, lacks a `<plist>` root, contains
    /// malformed `<dict>` key/value pairs, invalid numeric literals, or invalid base64 `<data>`.
    pub fn from_xml_str(xml: &str) -> Result<Self, IosError> {
        // Apple XML plists carry a `<!DOCTYPE plist ...>` declaration; `allow_dtd` is required.
        let opts = ParsingOptions {
            allow_dtd: true,
            ..ParsingOptions::default()
        };
        let doc = Document::parse_with_options(xml, opts)
            .map_err(|e| IosError::Plist(format!("XML parse error: {e}")))?;

        let root = doc.root_element();
        if root.tag_name().name() != "plist" {
            return Err(IosError::Plist(format!(
                "expected <plist> root element, got <{}>",
                root.tag_name().name()
            )));
        }

        let mut elements = root.children().filter(Node::is_element);
        let first = elements
            .next()
            .ok_or_else(|| IosError::Plist("empty <plist> document".to_string()))?;
        if elements.next().is_some() {
            return Err(IosError::Plist(
                "<plist> must contain exactly one top-level value".to_string(),
            ));
        }

        parse_xml_node(first)
    }

    /// Parses UTF-8 XML Property List bytes into a [`PlistValue`].
    ///
    /// # Errors
    /// Returns [`IosError::Plist`] if `bytes` are not valid UTF-8 or valid XML plist.
    pub fn from_xml_bytes(bytes: &[u8]) -> Result<Self, IosError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| IosError::Plist(format!("plist payload is not valid UTF-8: {e}")))?;
        Self::from_xml_str(text)
    }
}

fn parse_xml_node(node: Node<'_, '_>) -> Result<PlistValue, IosError> {
    match node.tag_name().name() {
        "dict" => {
            let mut map = BTreeMap::new();
            let mut iter = node.children().filter(Node::is_element);
            while let Some(key_node) = iter.next() {
                if key_node.tag_name().name() != "key" {
                    return Err(IosError::Plist(format!(
                        "expected <key> inside <dict>, got <{}>",
                        key_node.tag_name().name()
                    )));
                }
                let key = collect_text(key_node);
                let val_node = iter.next().ok_or_else(|| {
                    IosError::Plist(format!("dangling <key>{key}</key> with no value in <dict>"))
                })?;
                let val = parse_xml_node(val_node)?;
                map.insert(key, val);
            }
            Ok(PlistValue::Dict(map))
        }
        "array" => {
            let mut items = Vec::new();
            for child in node.children().filter(Node::is_element) {
                items.push(parse_xml_node(child)?);
            }
            Ok(PlistValue::Array(items))
        }
        "string" | "date" => Ok(PlistValue::String(collect_text(node))),
        "integer" => {
            let raw = collect_text(node);
            let trimmed = raw.trim();
            let parsed = if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                i64::from_str_radix(hex, 16)
            } else {
                trimmed.parse::<i64>()
            }
            .map_err(|e| IosError::Plist(format!("invalid <integer> '{trimmed}': {e}")))?;
            Ok(PlistValue::Integer(parsed))
        }
        "real" => {
            let raw = collect_text(node);
            let trimmed = raw.trim();
            let parsed = trimmed
                .parse::<f64>()
                .map_err(|e| IosError::Plist(format!("invalid <real> '{trimmed}': {e}")))?;
            Ok(PlistValue::Real(parsed))
        }
        "true" => Ok(PlistValue::Bool(true)),
        "false" => Ok(PlistValue::Bool(false)),
        "data" => {
            let raw = collect_text(node);
            // Apple XML plists frequently line-wrap and indent base64 inside <data>.
            let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let bytes = BASE64_STANDARD
                .decode(compact.as_bytes())
                .map_err(|e| IosError::Plist(format!("invalid base64 in <data>: {e}")))?;
            Ok(PlistValue::Data(bytes))
        }
        other => Err(IosError::Plist(format!("unsupported plist tag <{other}>"))),
    }
}

fn collect_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in node.children() {
        if let Some(t) = child.text() {
            out.push_str(t);
        }
    }
    out
}

fn write_indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_xml_escaped(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

fn write_xml_value(value: &PlistValue, depth: usize, out: &mut String) {
    write_indent(depth, out);
    match value {
        PlistValue::Dict(map) => {
            if map.is_empty() {
                out.push_str("<dict/>\n");
                return;
            }
            out.push_str("<dict>\n");
            for (k, v) in map {
                write_indent(depth + 1, out);
                out.push_str("<key>");
                write_xml_escaped(k, out);
                out.push_str("</key>\n");
                write_xml_value(v, depth + 1, out);
            }
            write_indent(depth, out);
            out.push_str("</dict>\n");
        }
        PlistValue::Array(items) => {
            if items.is_empty() {
                out.push_str("<array/>\n");
                return;
            }
            out.push_str("<array>\n");
            for item in items {
                write_xml_value(item, depth + 1, out);
            }
            write_indent(depth, out);
            out.push_str("</array>\n");
        }
        PlistValue::String(s) => {
            out.push_str("<string>");
            write_xml_escaped(s, out);
            out.push_str("</string>\n");
        }
        PlistValue::Integer(n) => {
            let _ = writeln!(out, "<integer>{n}</integer>");
        }
        PlistValue::Real(v) => {
            let _ = writeln!(out, "<real>{v}</real>");
        }
        PlistValue::Bool(true) => out.push_str("<true/>\n"),
        PlistValue::Bool(false) => out.push_str("<false/>\n"),
        PlistValue::Data(bytes) => {
            out.push_str("<data>");
            out.push_str(&BASE64_STANDARD.encode(bytes));
            out.push_str("</data>\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_xml_roundtrip_all_types_and_escaping() {
        let mut inner = BTreeMap::new();
        inner.insert("nested_bool".to_string(), PlistValue::Bool(false));
        inner.insert("ratio".to_string(), PlistValue::Real(3.25));

        let mut root = BTreeMap::new();
        root.insert(
            "escaped".to_string(),
            PlistValue::String("a < b & c > d \"quoted\" 'single'".to_string()),
        );
        root.insert("count".to_string(), PlistValue::Integer(-42));
        root.insert("flag".to_string(), PlistValue::Bool(true));
        root.insert(
            "payload".to_string(),
            PlistValue::Data(vec![0x00, 0x01, 0xfe, 0xff, b'P', b'Z']),
        );
        root.insert(
            "items".to_string(),
            PlistValue::Array(vec![
                PlistValue::String("alpha".to_string()),
                PlistValue::Integer(7),
                PlistValue::Dict(inner),
            ]),
        );
        root.insert("empty_dict".to_string(), PlistValue::empty_dict());
        root.insert("empty_arr".to_string(), PlistValue::Array(Vec::new()));

        let original = PlistValue::Dict(root);
        let bytes = original.to_xml_bytes();
        let xml = std::str::from_utf8(&bytes).unwrap();
        assert!(xml.contains("&lt;"));
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&quot;"));
        assert!(xml.contains("&apos;"));

        let decoded = PlistValue::from_xml_str(xml).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn plist_parses_multiline_base64_and_date() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Cert</key>
    <data>
        SGVs
        bG8h
    </data>
    <key>Created</key>
    <date>2026-04-12T10:00:00Z</date>
    <key>HexInt</key>
    <integer>0x20</integer>
</dict>
</plist>"#;
        let parsed = PlistValue::from_xml_str(xml).unwrap();
        assert_eq!(parsed.get("Cert").and_then(PlistValue::as_data), Some(b"Hello!".as_slice()));
        assert_eq!(parsed.get_str("Created"), Some("2026-04-12T10:00:00Z"));
        assert_eq!(parsed.get_i64("HexInt"), Some(32));
    }

    #[test]
    fn plist_rejects_dangling_dict_key() {
        let bad = "<plist version=\"1.0\"><dict><key>Lonely</key></dict></plist>";
        let err = PlistValue::from_xml_str(bad).unwrap_err();
        assert!(matches!(err, IosError::Plist(_)));
    }
}
