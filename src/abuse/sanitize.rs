use quick_xml::events::Event;
use quick_xml::{Reader, Writer};
use std::io::Cursor;

const SVG_BLOCKED_ELEMENTS: &[&str] = &["script", "foreignobject", "iframe", "object", "embed"];

#[must_use]
pub fn sanitize_svg(input: &str) -> String {
    let mut reader = Reader::from_str(input);
    reader.config_mut().check_end_names = false;

    let mut out = Cursor::new(Vec::<u8>::new());
    let mut writer = Writer::new(&mut out);
    let mut buf = Vec::new();

    let mut skip_depth: u32 = 0;

    loop {
        let Ok(event) = reader.read_event_into(&mut buf) else {
            return String::new();
        };
        match event {
            Event::Eof => break,

            Event::Start(ref start) => {
                let lname = local_name_lower(start.local_name().as_ref());
                if SVG_BLOCKED_ELEMENTS.contains(&lname.as_str()) || skip_depth > 0 {
                    skip_depth = skip_depth.saturating_add(1);
                } else {
                    let filtered = filter_svg_attrs(start);
                    let _ = writer.write_event(Event::Start(filtered));
                }
            }

            Event::End(_) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                } else {
                    let _ = writer.write_event(event);
                }
            }

            Event::Empty(ref start) => {
                let lname = local_name_lower(start.local_name().as_ref());
                if skip_depth == 0 && !SVG_BLOCKED_ELEMENTS.contains(&lname.as_str()) {
                    let filtered = filter_svg_attrs(start);
                    let _ = writer.write_event(Event::Empty(filtered));
                }
            }

            _ => {
                if skip_depth == 0 {
                    let _ = writer.write_event(event);
                }
            }
        }

        buf.clear();
    }

    String::from_utf8(out.into_inner()).unwrap_or_default()
}

fn local_name_lower(raw: &[u8]) -> String {
    std::str::from_utf8(raw).unwrap_or("").to_ascii_lowercase()
}

fn filter_svg_attrs(
    start: &quick_xml::events::BytesStart<'_>,
) -> quick_xml::events::BytesStart<'static> {
    let name_bytes = start.name();
    let qname = std::str::from_utf8(name_bytes.as_ref()).unwrap_or("unknown");
    let mut new = quick_xml::events::BytesStart::new(qname.to_string());

    for attr_result in start.attributes() {
        let attr = match attr_result {
            Ok(a) => a,
            Err(_) => continue,
        };

        let key_str = std::str::from_utf8(attr.key.as_ref()).unwrap_or("");
        let key_lower = key_str.to_ascii_lowercase();

        if key_lower.starts_with("on") {
            continue;
        }

        if key_lower == "href" || key_lower == "xlink:href" {
            let value = std::str::from_utf8(attr.value.as_ref()).unwrap_or("");
            if !is_safe_svg_href(value) {
                continue;
            }
        }

        if key_lower == "style" {
            let value = std::str::from_utf8(attr.value.as_ref()).unwrap_or("");
            if has_dangerous_css(value) {
                continue;
            }
        }

        new.push_attribute((attr.key.as_ref(), attr.value.as_ref()));
    }

    new
}

fn is_safe_svg_href(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn has_dangerous_css(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    CSS_DANGEROUS_PATTERNS.iter().any(|p| lower.contains(p))
}

const CSS_DANGEROUS_PATTERNS: &[&str] = &[
    "expression(",
    "javascript:",
    "behavior:",
    "-moz-binding",
    "url(data:",
    "url(javascript:",
    "-ms-filter",
    "progid:",
];

#[must_use]
pub fn sanitize_css(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut buf = String::new();
    let mut blocks: Vec<bool> = Vec::new();
    let mut dropped_depth: usize = 0;
    let mut scan = CssScan::default();

    for ch in input.chars() {
        if !scan.is_structural(ch) {
            buf.push(ch);
            continue;
        }
        match ch {
            ';' => {
                buf.push(';');
                if dropped_depth == 0 && css_statement_is_safe(&buf) {
                    output.push_str(&buf);
                }
                buf.clear();
            }
            '{' => {
                if dropped_depth == 0 && css_statement_is_safe(&buf) {
                    output.push_str(&buf);
                    output.push('{');
                    blocks.push(true);
                } else {
                    dropped_depth += 1;
                    blocks.push(false);
                }
                buf.clear();
            }
            _ => {
                match blocks.pop() {
                    Some(true) => {
                        if css_statement_is_safe(&buf) {
                            output.push_str(&buf);
                        }
                        output.push('}');
                    }
                    Some(false) => dropped_depth -= 1,
                    None => {
                        if css_statement_is_safe(&buf) {
                            output.push_str(&buf);
                        }
                    }
                }
                buf.clear();
            }
        }
    }

    if dropped_depth == 0 && !buf.contains(['{', '}']) && css_statement_is_safe(&buf) {
        output.push_str(&buf);
    }
    let still_open = blocks.iter().filter(|kept| **kept).count();
    output.extend(std::iter::repeat_n('}', still_open));

    output
}

#[derive(Default)]
struct CssScan {
    in_comment: bool,
    quote: Option<char>,
    escaped: bool,
    parens: u32,
    prev: char,
}

impl CssScan {
    fn is_structural(&mut self, ch: char) -> bool {
        let prev = std::mem::replace(&mut self.prev, ch);
        if self.in_comment {
            if prev == '*' && ch == '/' {
                self.in_comment = false;
                self.prev = '\0';
            }
            return false;
        }
        if let Some(q) = self.quote {
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == q || ch == '\n' {
                self.quote = None;
            }
            return false;
        }
        match ch {
            '*' if prev == '/' => {
                self.in_comment = true;
                false
            }
            '"' | '\'' => {
                self.quote = Some(ch);
                false
            }
            '(' => {
                self.parens = self.parens.saturating_add(1);
                false
            }
            ')' => {
                self.parens = self.parens.saturating_sub(1);
                false
            }
            ';' | '{' | '}' => self.parens == 0,
            _ => false,
        }
    }
}

fn css_statement_is_safe(text: &str) -> bool {
    let lower = strip_css_comments(text).to_ascii_lowercase();
    !lower.trim_start().starts_with("@import")
        && !CSS_DANGEROUS_PATTERNS.iter().any(|p| lower.contains(p))
}

fn strip_css_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        match rest[start + 2..].find("*/") {
            Some(end) => rest = &rest[start + 2 + end + 2..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_svg_clean_svg_preserved() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M12 2L2 22h20L12 2z" fill="#f00"/>
</svg>"##;
        let out = sanitize_svg(svg);
        assert!(out.contains("<path"), "clean path element must survive");
        assert!(out.contains("viewBox"), "viewBox attr must survive");
    }

    #[test]
    fn sanitize_svg_script_element_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><circle r="5"/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(!out.contains("<script"), "script element must be stripped");
        assert!(!out.contains("alert"), "script body must be stripped");
        assert!(out.contains("<circle"), "sibling element must be preserved");
    }

    #[test]
    fn sanitize_svg_event_handler_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><circle r="5" onload="alert(1)" cx="10" cy="10"/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(!out.contains("onload"), "onload handler must be stripped");
        assert!(out.contains("cx="), "safe attr cx must be preserved");
    }

    #[test]
    fn sanitize_svg_external_href_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><use href="https://evil.com/x.svg#icon"/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(
            !out.contains("https://evil.com"),
            "external href must be stripped"
        );
    }

    #[test]
    fn sanitize_svg_data_uri_href_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,abc"/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(!out.contains("data:"), "data: URI href must be stripped");
    }

    #[test]
    fn sanitize_svg_fragment_href_preserved() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg"><use href="#icon"/></svg>"##;
        let out = sanitize_svg(svg);
        assert!(
            out.contains(r##"href="#icon""##),
            "fragment-only href must be preserved"
        );
    }

    #[test]
    fn sanitize_svg_foreign_object_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>xss</div></foreignObject><rect/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(
            !out.to_ascii_lowercase().contains("foreignobject"),
            "foreignObject must be stripped"
        );
        assert!(
            !out.contains("<div"),
            "div inside foreignObject must be stripped"
        );
        assert!(out.contains("<rect"), "sibling rect must be preserved");
    }

    #[test]
    fn sanitize_svg_style_with_expression_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect style="color:expression(alert(1))"/></svg>"#;
        let out = sanitize_svg(svg);
        assert!(
            !out.contains("expression("),
            "expression() in style must be stripped"
        );
    }

    #[test]
    fn sanitize_svg_javascript_href_stripped() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text>click</text></a></svg>"#;
        let out = sanitize_svg(svg);
        assert!(
            !out.contains("javascript:"),
            "javascript: href must be stripped"
        );
    }

    #[test]
    fn sanitize_css_valid_custom_properties_preserved() {
        let css = ":root {\n  --ht-content-brand: #0d9488;\n  --ht-brand-from: #0d9488;\n}";
        let out = sanitize_css(css);
        assert!(
            out.contains("--ht-content-brand"),
            "valid CSS custom property must be preserved"
        );
    }

    #[test]
    fn sanitize_css_expression_stripped() {
        let css = "color: expression(alert(document.cookie));";
        let out = sanitize_css(css);
        assert!(
            !out.contains("expression("),
            "expression() must be stripped"
        );
    }

    #[test]
    fn sanitize_css_javascript_url_stripped() {
        let css = "background: url(javascript:alert(1));";
        let out = sanitize_css(css);
        assert!(
            !out.contains("javascript:"),
            "javascript: in CSS must be stripped"
        );
    }

    #[test]
    fn sanitize_css_behavior_stripped() {
        let css = "behavior: url(http://evil.com/x.htc);";
        let out = sanitize_css(css);
        assert!(!out.contains("behavior:"), "behavior: must be stripped");
    }

    #[test]
    fn sanitize_css_moz_binding_stripped() {
        let css = "-moz-binding: url(http://evil.com/xss.xml);";
        let out = sanitize_css(css);
        assert!(
            !out.contains("-moz-binding"),
            "-moz-binding must be stripped"
        );
    }

    #[test]
    fn sanitize_css_import_stripped() {
        let css = "@import url('https://evil.com/steal.css');\nbody { color: red; }";
        let out = sanitize_css(css);
        assert!(!out.contains("@import"), "@import must be stripped");
        assert!(
            out.contains("color: red"),
            "non-dangerous rule must be preserved"
        );
    }

    #[test]
    fn sanitize_css_safe_siblings_preserved_in_mixed_block() {
        let css =
            ":root { --ht-surface-base: #111; color: expression(alert(1)); --ht-brand: #e85d04; }";
        let out = sanitize_css(css);
        assert!(
            !out.contains("expression("),
            "expression() must be stripped"
        );
        assert!(
            out.contains("--ht-surface-base"),
            "first safe custom prop must survive"
        );
        assert!(
            out.contains("--ht-brand"),
            "second safe custom prop must survive"
        );
    }

    #[test]
    fn sanitize_css_data_url_stripped() {
        let css = "background: url(data:image/svg+xml;base64,abc);";
        let out = sanitize_css(css);
        assert!(!out.contains("url(data:"), "data: URL must be stripped");
    }
}
