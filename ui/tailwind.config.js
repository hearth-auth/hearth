/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "../templates/**/*.html",
    "../src/protocol/web/**/*.rs",
  ],
  // Safelist dynamic classes composed at runtime (HTMX responses, Rust-side
  // classList builders, theme-picker preview). Static template classes are
  // picked up by `content` globs above; anything listed here is guaranteed
  // present in the compiled CSS regardless of template content.
  safelist: [
    "btn-ember",
    "btn-danger",
    // Alpha-pattern component classes from @layer components in input.css
    "border-divider",
    "border-divider-faint",
    "border-divider-subtle",
    "border-divider-strong",
    "bg-divider",
    "hover-bg-divider",
    "ring-divider-subtle",
    "hover-ring-divider",
    "focus-ring-brand",
    "bg-brand-subtle",
    "bg-brand-muted",
    "bg-elevated-half",
    "border-brand-accent",
    // Semantic surface/content tokens
    { pattern: /^bg-ht-surface-(base|raised|elevated|input)$/ },
    { pattern: /^text-ht-content-(primary|secondary|muted|brand|on-brand)$/ },
    { pattern: /^border-ht-divider$/ },
    // Brand gradient stops (used by btn-ember + ad-hoc gradients)
    { pattern: /^(from|via|to)-ht-brand-(from|via|deep)$/ },
    // Accent ramp bg/fg — used by status_badge macro at runtime
    { pattern: /^bg-(teal|violet|rose|steel)-bg$/ },
    { pattern: /^text-(teal|violet|rose|steel)-fg$/ },
    // Semantic state colors — used inline in status cells
    { pattern: /^(bg|text)-(success|warning|danger|info)(-fg)?$/ },
    // Font families
    "font-sans",
    "font-display",
    "font-mono",
    // Shape tokens commonly composed in Rust/HTMX responses
    { pattern: /^rounded(-sm|-lg|-xl|-full|-md)?$/ },
    // Small icon size utilities (h-2..h-6, w-2..w-6) — guardrail so a new
    // template using e.g. `h-3 w-3` for a chevron doesn't fall back to the
    // SVG default 200×200 if its source file isn't picked up by the content
    // scan. Discovered by the 2026-04-29 UX audit (giant sidebar chevrons).
    { pattern: /^[hw]-([2-6])$/ },
  ],
  theme: {
    // ── Shape tokens (docs/dev/THEME.md § Shape) ──────────────────────────
    borderRadius: {
      none: "0",
      sm: "6px",       // inputs, tags, inline chips
      DEFAULT: "10px", // buttons, standard cards, panels
      md: "10px",
      lg: "14px",      // raised panels, dashboard cards
      xl: "20px",      // hero visuals, feature blocks
      full: "999px",   // pills — reserved for badges
    },
    // ── Shadow tokens (docs/dev/THEME.md § Shadows) ───────────────────────
    boxShadow: {
      none: "none",
      sm: "0 1px 2px rgba(0, 0, 0, 0.3)",
      DEFAULT: "0 4px 16px rgba(0, 0, 0, 0.4)",
      md: "0 4px 16px rgba(0, 0, 0, 0.4)",
      focus: "0 0 0 3px color-mix(in srgb, var(--ht-brand-from) 30%, transparent)",
      "cta-hover": "0 8px 24px -4px color-mix(in srgb, var(--ht-brand-via) 35%, transparent)",
    },
    extend: {
      // ── Color tokens (docs/dev/THEME.md § Colors) ─────────────────────
      colors: {
        // ── Semantic tokens — theme-overridable via CSS vars ──────────
        // Each token maps to a CSS custom property defined in :root in
        // input.css. Named themes override only the vars they need.
        'ht-surface': {
          base:     'var(--ht-surface-base)',
          raised:   'var(--ht-surface-raised)',
          elevated: 'var(--ht-surface-elevated)',
          input:    'var(--ht-surface-input)',
        },
        'ht-content': {
          primary:    'var(--ht-content-primary)',
          secondary:  'var(--ht-content-secondary)',
          muted:      'var(--ht-content-muted)',
          brand:      'var(--ht-content-brand)',
          'on-brand': 'var(--ht-content-on-brand)',
        },
        // Single divider token — base color for borders + low-opacity backgrounds.
        // Alpha patterns use semantic component classes (border-divider, etc.)
        // defined in input.css via color-mix().
        'ht-divider': 'var(--ht-divider)',
        'ht-brand': {
          from: 'var(--ht-brand-from)',
          via:  'var(--ht-brand-via)',
          deep: 'var(--ht-brand-deep)',
        },
        // Foundation — cool graphite
        graphite: {
          950: "#0e0e12",  // deepest base — headers, modals, overlays
          900: "#141418",  // page background
          850: "#191920",  // raised surfaces, panels
          800: "#1f1f27",  // cards, input backgrounds
          750: "#262630",  // hover states on cards
          700: "#2d2d38",  // heavy borders, surface dividers
          600: "#3a3a46",  // default dividers
          500: "#5c5c68",  // disabled text and controls
          400: "#8a8a94",  // tertiary text (hints, microcopy labels) — WCAG AA compliant
          300: "#a8a39a",  // secondary text (body copy on dark surfaces)
          200: "#d2cec5",  // muted cream
          100: "#e8e3d8",  // cream secondary
          50: "#f5f1e8",   // primary text — warm off-white
        },
        // Brand — ember
        ember: {
          gold: "#f5b544",   // primary interactive: focus rings, accent highlights
          orange: "#e8743b", // gradient mid-stop, hover state for ember elements
          deep: "#a8321f",   // gradient deep-stop, decorative only
        },
        // Realm theme swatches in the onboarding wizard's theme picker
        swatch: {
          ember: "#e8743b",
          ocean: "#3b82f6",
          midnight: "#6d68d8",
          forest: "#22a66a",
          slate: "#64748b",
        },
        // Accent ramps — bg/fg are CSS-variable-backed for theme adaptability
        teal: {
          bg:      'var(--ht-teal-bg)',
          DEFAULT: "#2b8073",
          fg:      'var(--ht-teal-fg)',
        },
        violet: {
          bg:      'var(--ht-violet-bg)',
          DEFAULT: "#6b5b95",
          fg:      'var(--ht-violet-fg)',
        },
        rose: {
          bg:      'var(--ht-rose-bg)',
          DEFAULT: "#b86671",
          fg:      'var(--ht-rose-fg)',
        },
        steel: {
          bg:      'var(--ht-steel-bg)',
          DEFAULT: "#3d5a80",
          fg:      'var(--ht-steel-fg)',
        },
        // Semantic states
        success: {
          DEFAULT: "#4a9e78",
          fg: "#6ec198",
        },
        warning: {
          DEFAULT: "#f5b544",
          fg: "#f5b544",
        },
        danger: {
          DEFAULT: "#e05d5d",
          fg: "#ec8080",
        },
        info: {
          DEFAULT: "#5f87d2",
          fg: "#8aa8e0",
        },
      },
      // ── Typography tokens (docs/dev/THEME.md § Typography) ────────────
      fontFamily: {
        sans: ["Manrope", "system-ui", "sans-serif"],
        display: ["Fraunces", "Georgia", "serif"],
        mono: ['"JetBrains Mono"', "monospace"],
      },
      // ── Border tokens (docs/dev/THEME.md § Borders) ───────────────────
      borderColor: {
        subtle: "color-mix(in srgb, var(--ht-divider) 6%, transparent)",
        strong: "color-mix(in srgb, var(--ht-divider) 18%, transparent)",
      },
      // ── Motion tokens (docs/dev/THEME.md § Motion) ────────────────────
      keyframes: {
        "fade-in": {
          from: { opacity: "0", transform: "translateY(-4px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        "toast-in": {
          from: { opacity: "0", transform: "translateX(100%)" },
          to: { opacity: "1", transform: "translateX(0)" },
        },
        "toast-out": {
          from: { opacity: "1", transform: "translateX(0)" },
          to: { opacity: "0", transform: "translateX(100%)" },
        },
        spinner: {
          to: { transform: "rotate(360deg)" },
        },
      },
      animation: {
        "fade-in": "fade-in 0.2s ease-out",
        "toast-in": "toast-in 0.3s ease-out",
        "toast-out": "toast-out 0.3s ease-in forwards",
        spinner: "spinner 0.6s linear infinite",
      },
    },
  },
  plugins: [],
};
