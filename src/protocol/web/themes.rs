pub const VALID_THEMES: &[&str] = &["ember", "ocean", "midnight", "forest", "cloud", "slate"];

#[must_use]
pub fn theme_css(name: &str) -> &'static str {
    match name {
        "ocean" => OCEAN,
        "midnight" => MIDNIGHT,
        "forest" => FOREST,
        "cloud" => CLOUD,
        "slate" => SLATE,
        _ => EMBER,
    }
}

#[must_use]
pub fn primary_color_css(color: &str) -> String {
    let on_brand = text_on(color);
    format!(
        ":root {{ --ht-content-brand: {color}; --ht-brand-from: {color}; \
         --ht-brand-via: {color}; --ht-brand-deep: {color}; \
         --ht-content-on-brand: {on_brand}; }}"
    )
}

const DARK_TEXT: &str = "#0e0e12";
const LIGHT_TEXT: &str = "#ffffff";

fn text_on(color: &str) -> &'static str {
    let background = luminance(color);
    let contrast = |text: &str| {
        let text = luminance(text);
        (background.max(text) + 0.05) / (background.min(text) + 0.05)
    };
    if contrast(DARK_TEXT) >= contrast(LIGHT_TEXT) {
        DARK_TEXT
    } else {
        LIGHT_TEXT
    }
}

fn luminance(color: &str) -> f64 {
    let hex = color.trim_start_matches('#');
    let short = hex.len() == 3;
    let channel = |at: usize| {
        let digits = if short {
            hex.get(at..=at).map(|digit| digit.repeat(2))
        } else {
            hex.get(at * 2..at * 2 + 2).map(str::to_string)
        };
        let value = digits.and_then(|digits| u8::from_str_radix(&digits, 16).ok());
        let value = f64::from(value.unwrap_or(0)) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2)
}

#[must_use]
pub fn realm_logo_css(realm_id: &str) -> String {
    format!("img.brand-logo {{ content: url(\"/ui/static/realm-logo/{realm_id}\"); }}")
}

const EMBER: &str = r":root {
  --ht-surface-base:     #141418;
  --ht-surface-raised:   #0e0e12;
  --ht-surface-elevated: #1f1f27;
  --ht-surface-input:    #1f1f27;
  --ht-content-primary:   #f5f1e8;
  --ht-content-secondary: #a8a39a;
  --ht-content-muted:     #8a8a94;  /* WCAG AA 4.79:1 on #1f1f27 */
  --ht-content-brand:     #f5b544;
  --ht-content-on-brand:  #0e0e12;
  --ht-divider: #ffffff;
  --ht-brand-from: #f5b544;
  --ht-brand-via:  #e8743b;
  --ht-brand-deep: #a8321f;
  --ht-teal-bg:    #0f2825;
  --ht-teal-fg:    #7ac4b8;
  --ht-violet-bg:  #1d1a2e;
  --ht-violet-fg:  #b0a5d4;
  --ht-rose-bg:    #2a1920;
  --ht-rose-fg:    #e5a3aa;
  --ht-steel-bg:   #1a2332;
  --ht-steel-fg:   #8fa8c9;
}";

const OCEAN: &str = r":root {
  --ht-content-brand:  #0d9488;
  --ht-brand-from:     #0d9488;
  --ht-brand-via:      #0891b2;
  --ht-brand-deep:     #0e7490;
}";

const MIDNIGHT: &str = r":root {
  --ht-content-brand:  #7c3aed;
  --ht-brand-from:     #7c3aed;
  --ht-brand-via:      #6d28d9;
  --ht-brand-deep:     #4c1d95;
}";

const FOREST: &str = r":root {
  --ht-content-brand:  #059669;
  --ht-brand-from:     #059669;
  --ht-brand-via:      #047857;
  --ht-brand-deep:     #065f46;
}";

const CLOUD: &str = r":root {
  --ht-surface-base:     #e8ebf4;
  --ht-surface-raised:   #f8faff;
  --ht-surface-elevated: #dae0ee;
  --ht-surface-input:    #f8faff;
  --ht-content-primary:  #0e0e12;
  --ht-content-secondary:#444450;
  --ht-content-muted:    #888894;
  --ht-content-brand:    #2563eb;
  --ht-content-on-brand: #ffffff;
  --ht-divider:          #000000;
  --ht-brand-from:       #3b82f6;
  --ht-brand-via:        #2563eb;
  --ht-brand-deep:       #1d4ed8;
  /* Accent ramp overrides for light background */
  --ht-teal-bg:   #ccfbf1;
  --ht-teal-fg:   #0d9488;
  --ht-violet-bg: #ede9fe;
  --ht-violet-fg: #6d28d9;
  --ht-rose-bg:   #ffe4e6;
  --ht-rose-fg:   #be123c;
  --ht-steel-bg:  #dbeafe;
  --ht-steel-fg:  #1d4ed8;
}";

const SLATE: &str = r":root {
  --ht-surface-base:     #e4e8ee;
  --ht-surface-raised:   #f4f6f9;
  --ht-surface-elevated: #d8dde6;
  --ht-surface-input:    #f4f6f9;
  --ht-content-primary:  #0f1923;
  --ht-content-secondary:#3a4a5c;
  --ht-content-muted:    #6b7d90;
  --ht-content-brand:    #1e4d8c;
  --ht-content-on-brand: #ffffff;
  --ht-divider:          #000000;
  --ht-brand-from:       #2563eb;
  --ht-brand-via:        #1d4ed8;
  --ht-brand-deep:       #1e40af;
  /* Accent ramp overrides for light background */
  --ht-teal-bg:   #ccfbf1;
  --ht-teal-fg:   #0d9488;
  --ht-violet-bg: #ede9fe;
  --ht-violet-fg: #6d28d9;
  --ht-rose-bg:   #ffe4e6;
  --ht-rose-fg:   #be123c;
  --ht-steel-bg:  #dbeafe;
  --ht-steel-fg:  #1d4ed8;
}";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ember_returns_root_block() {
        let css = theme_css("ember");
        assert!(css.starts_with(":root {"));
        assert!(css.contains("--ht-surface-base"));
    }

    #[test]
    fn empty_string_falls_back_to_ember() {
        assert_eq!(theme_css(""), theme_css("ember"));
    }

    #[test]
    fn unknown_name_falls_back_to_ember() {
        assert_eq!(theme_css("neon-banana"), theme_css("ember"));
    }

    #[test]
    fn every_valid_theme_emits_root_block() {
        for &name in VALID_THEMES {
            let css = theme_css(name);
            assert!(
                css.contains(":root {") && css.contains("--ht-"),
                "theme {name:?} did not emit a :root block with --ht- vars"
            );
        }
    }

    #[test]
    fn the_text_on_a_primary_color_is_the_readable_one() {
        for (color, text) in [
            ("#ffee88", DARK_TEXT),
            ("#FE8", DARK_TEXT),
            ("#f5b544", DARK_TEXT),
            ("#2563EB", LIGHT_TEXT),
            ("#1e4d8c", LIGHT_TEXT),
            ("#036", LIGHT_TEXT),
            ("#000000", LIGHT_TEXT),
            ("#ffffff", DARK_TEXT),
        ] {
            let css = primary_color_css(color);
            let expected = format!("--ht-content-on-brand: {text};");
            assert!(css.contains(&expected), "{color}: {css}");
        }
    }

    #[test]
    fn valid_themes_contains_expected_names() {
        assert!(VALID_THEMES.contains(&"ember"));
        assert!(VALID_THEMES.contains(&"ocean"));
        assert!(VALID_THEMES.contains(&"midnight"));
        assert!(VALID_THEMES.contains(&"forest"));
        assert!(VALID_THEMES.contains(&"cloud"));
        assert!(VALID_THEMES.contains(&"slate"));
        assert_eq!(VALID_THEMES.len(), 6);
    }
}
