# Vigil 2 — the GuardianAngel design system

Vigil 2 is the visual language of every GuardianAngel screen: the console (`/app/`), the home page (`/`), the user guide (`/guide/`) and the live reference page at **`/design/`**, which renders every token and component in both themes and measures contrast in the browser.

<picture><source media="(prefers-color-scheme: dark)" srcset="../public/img/design-system-dark.webp"><img src="../public/img/design-system-light.webp" alt="The design-system reference page" width="860"></picture>

## Principles

1. **Calm by default, loud only for risk.** Neutral surfaces and hairlines. A screen with nothing wrong looks quiet.
2. **Three voices.** *Watch* indigo marks action and selection. *Halo* gold marks what needs a person. Severity colours (critical, high, medium, low) appear only for findings and failures.
3. **Evidence first.** Numbers use tabular figures; hashes and keys wrap inside their box; every state carries a word, never colour alone.
4. **Two first-class themes.** Day and Night are designed separately, not inverted. Both meet WCAG 2.2 AA.
5. **Tokens only.** Components never use raw colours; themes swap tokens and nothing else.
6. **Strict CSP friendly.** No web fonts, no inline styles or scripts. Everything is served from `'self'`.

## Files

| File | Role |
|---|---|
| `public/tokens.css` | The single source of truth: type, space, radius, motion, layers and the Day / Night colour tokens. Loaded first on every page. |
| `public/theme.js` | Applies the theme before first paint (no flash), remembers the choice, follows the OS in *Auto*, syncs tabs, and renders the Auto / Day / Night switch into any `[data-theme-switch]`. |
| `public/app.css` | Console components (buttons, inputs, chips, severity, tables, dialogs, toasts, tabs, crew, timeline, meters, charts). |
| `public/site.css`, `home.css`, `guide.css` | Public site layout on the same tokens. The *night* band (hero, footer, code) stays dark in both themes. |
| `public/design/` | The reference page. |
| `scripts/contrast.mjs` | Contrast check for every token pair; `npm run contrast` exits non-zero on a failure. |

## Themes

`<html data-theme="light|dark">` is set by `theme.js` in `<head>`. Modes:

- **Auto** (default) follows `prefers-color-scheme` and switches live when the OS does.
- **Day** / **Night** are stored per browser (`localStorage['ga-theme']`).

Any element can carry `data-theme` to render a region in a specific theme (the reference page shows both side by side). From script: `GATheme.mode`, `GATheme.theme`, `GATheme.set('dark')`, and the `ga-theme` window event.

Screenshots in the docs come in pairs (`*-light.webp`, `*-dark.webp`). In pages use `<img class="shot-day">` + `<img class="shot-night">`; in Markdown use `<picture>` with a `prefers-color-scheme` source.

## Tokens

| Group | Tokens |
|---|---|
| Surfaces | `--bg` page · `--surface` cards, dialogs, inputs · `--surface-2` wells, table heads, hover · `--surface-3` pressed · `--line` hairlines · `--line-strong` input borders (≥ 3:1) |
| Text | `--ink` primary · `--ink-2` secondary · `--ink-3` tertiary (all ≥ 4.5:1 on every surface) |
| Brand | `--watch`, `--watch-hover`, `--watch-soft`, `--on-watch` · `--halo` (text), `--halo-bright` (fills), `--halo-soft` · `--night`, `--night-2`, `--on-night*` |
| Status | `--ok` · `--sev-critical` · `--sev-high` · `--sev-medium` · `--sev-low`, each with a `-soft` background · `--chart-1` |
| Type | `--font-body`, `--font-display`, `--font-mono` · sizes `--t-xs` 12 → `--t-4xl` 46 · weights `--w-*` · `--lh-*` · `--track-*` |
| Space | `--s1` 4 · `--s2` 8 · `--s3` 12 · `--s4` 16 · `--s5` 24 · `--s6` 32 · `--s7` 48 · `--s8` 64 · `--s9` 96 |
| Shape & depth | `--r1` 6 · `--r2` 10 · `--r3` 14 · `--r4` 20 · `--pill` · `--shadow-1/2/3` (Night uses inset highlights + deeper shadows) |
| Motion | `--dur-1` 120 ms (hover, press) · `--dur-2` 200 ms (dialogs, toasts) · `--dur-3` 320 ms (page entry, theme change) · `--ease` |
| Focus | `--focus`: a two-ring outline (surface + `--focus-color`) that is visible on any background |

## Components

Buttons (`.btn`, `.primary`, `.halo`, `.danger`, `.ghost`, `.sm`) · form fields (`label.f`, inputs, selects, `.check`, `.switch`) · chips and severities (`.chip.ok|watch|halo`, `.chip.sev.sev-*`, `.sevbar`) · cards and stats (`.card`, `.stat`, `.stat.halo`) · tables (`.table-wrap`) · tabs · banners · dialogs · toasts · meters · `.keybox` for keys and hashes · the crew (`.crew`, `.agent.active|done`) · the timeline · the evidence strip.

Rules of use:

- One primary button per view. Destructive actions confirm.
- Severity is always written out; the square marker keeps it readable without colour.
- Long values (keys, hashes, URLs) go in `.keybox` or `.mono` with wrapping, never overflowing their card.
- Phones (≤ 860 px) get a bottom tab bar and a top bar with the theme switch and sign-out.

## Accessibility

- Contrast: body text ≥ 4.5:1; large text, input borders, focus rings and chart marks ≥ 3:1, in both themes (table below).
- Keyboard: every control is reachable with Tab; focus is always visible.
- Motion: `prefers-reduced-motion` switches animations off.
- Colour is never the only signal.

### Measured contrast (`node scripts/contrast.mjs public/tokens.css md`)

| Theme | Pair | Colours | Ratio | Needs | Result |
|---|---|---|---|---|---|
| Day | `--ink` on `--bg` | #0D1222 / #F5F6FA | 17.26:1 | 4.5:1 | pass |
| Day | `--ink` on `--surface` | #0D1222 / #FFFFFF | 18.64:1 | 4.5:1 | pass |
| Day | `--ink-2` on `--surface` | #3A4358 / #FFFFFF | 9.89:1 | 4.5:1 | pass |
| Day | `--ink-2` on `--bg` | #3A4358 / #F5F6FA | 9.16:1 | 4.5:1 | pass |
| Day | `--ink-3` on `--surface` | #596277 / #FFFFFF | 6.11:1 | 4.5:1 | pass |
| Day | `--ink-3` on `--bg` | #596277 / #F5F6FA | 5.66:1 | 4.5:1 | pass |
| Day | `--ink-3` on `--surface-2` | #596277 / #F0F2F8 | 5.46:1 | 4.5:1 | pass |
| Day | `--watch` on `--surface` | #3140B0 / #FFFFFF | 8.43:1 | 4.5:1 | pass |
| Day | `--watch` on `--bg` | #3140B0 / #F5F6FA | 7.81:1 | 4.5:1 | pass |
| Day | `--watch` on `--watch-soft` | #3140B0 / #E9ECFB | 7.17:1 | 4.5:1 | pass |
| Day | `--on-watch` on `--watch` | #FFFFFF / #3140B0 | 8.43:1 | 4.5:1 | pass |
| Day | `--on-watch` on `--watch-hover` | #FFFFFF / #26338F | 10.76:1 | 4.5:1 | pass |
| Day | `--halo` on `--surface` | #8A5800 / #FFFFFF | 6.04:1 | 4.5:1 | pass |
| Day | `--halo` on `--halo-soft` | #8A5800 / #FDF2D8 | 5.43:1 | 4.5:1 | pass |
| Day | `--ok` on `--surface` | #1D7445 / #FFFFFF | 5.78:1 | 4.5:1 | pass |
| Day | `--ok` on `--ok-soft` | #1D7445 / #E0F3E7 | 4.99:1 | 4.5:1 | pass |
| Day | `--sev-critical` on `--surface` | #B42318 / #FFFFFF | 6.57:1 | 4.5:1 | pass |
| Day | `--sev-critical` on `--sev-critical-soft` | #B42318 / #FDE7E4 | 5.55:1 | 4.5:1 | pass |
| Day | `--sev-high` on `--sev-high-soft` | #A6430A / #FDEADC | 5.24:1 | 4.5:1 | pass |
| Day | `--sev-medium` on `--sev-medium-soft` | #835A00 / #FBF0D1 | 5.39:1 | 4.5:1 | pass |
| Day | `--sev-low` on `--sev-low-soft` | #33664A / #E2EFE7 | 5.65:1 | 4.5:1 | pass |
| Day | `--line-strong` on `--surface` | #858EA5 / #FFFFFF | 3.28:1 | 3:1 | pass |
| Day | `--focus-color` on `--surface` | #3140B0 / #FFFFFF | 8.43:1 | 3:1 | pass |
| Day | `--focus-color` on `--bg` | #3140B0 / #F5F6FA | 7.81:1 | 3:1 | pass |
| Day | `--chart-1` on `--surface` | #2F6FE0 / #FFFFFF | 4.70:1 | 3:1 | pass |
| Day | `--on-night` on `--night` | #EEF1FA / #0F1530 | 15.89:1 | 4.5:1 | pass |
| Day | `--on-night-2` on `--night` | #C3C9E0 / #0F1530 | 10.90:1 | 4.5:1 | pass |
| Day | `--on-night-3` on `--night` | #9AA2C2 / #0F1530 | 7.11:1 | 4.5:1 | pass |
| Day | `--halo-bright` on `--night` | #F0B43C / #0F1530 | 9.65:1 | 4.5:1 | pass |
| Night | `--ink` on `--bg` | #EEF1F8 / #080B13 | 17.40:1 | 4.5:1 | pass |
| Night | `--ink` on `--surface` | #EEF1F8 / #0F131E | 16.40:1 | 4.5:1 | pass |
| Night | `--ink-2` on `--surface` | #B9C1D6 / #0F131E | 10.30:1 | 4.5:1 | pass |
| Night | `--ink-2` on `--bg` | #B9C1D6 / #080B13 | 10.92:1 | 4.5:1 | pass |
| Night | `--ink-3` on `--surface` | #8E97AE / #0F131E | 6.35:1 | 4.5:1 | pass |
| Night | `--ink-3` on `--bg` | #8E97AE / #080B13 | 6.73:1 | 4.5:1 | pass |
| Night | `--ink-3` on `--surface-2` | #8E97AE / #151A28 | 5.94:1 | 4.5:1 | pass |
| Night | `--watch` on `--surface` | #9AA8FF / #0F131E | 8.32:1 | 4.5:1 | pass |
| Night | `--watch` on `--bg` | #9AA8FF / #080B13 | 8.82:1 | 4.5:1 | pass |
| Night | `--watch` on `--watch-soft` | #9AA8FF / #1A2050 | 6.89:1 | 4.5:1 | pass |
| Night | `--on-watch` on `--watch` | #0A0E22 / #9AA8FF | 8.57:1 | 4.5:1 | pass |
| Night | `--on-watch` on `--watch-hover` | #0A0E22 / #B6C0FF | 10.90:1 | 4.5:1 | pass |
| Night | `--halo` on `--surface` | #F2C45C / #0F131E | 11.33:1 | 4.5:1 | pass |
| Night | `--halo` on `--halo-soft` | #F2C45C / #2C2412 | 9.37:1 | 4.5:1 | pass |
| Night | `--ok` on `--surface` | #5ECF8E / #0F131E | 9.53:1 | 4.5:1 | pass |
| Night | `--ok` on `--ok-soft` | #5ECF8E / #0E2A1B | 7.90:1 | 4.5:1 | pass |
| Night | `--sev-critical` on `--surface` | #FF8A7F / #0F131E | 8.12:1 | 4.5:1 | pass |
| Night | `--sev-critical` on `--sev-critical-soft` | #FF8A7F / #3A1513 | 7.09:1 | 4.5:1 | pass |
| Night | `--sev-high` on `--sev-high-soft` | #FFAA6E / #33200F | 8.29:1 | 4.5:1 | pass |
| Night | `--sev-medium` on `--sev-medium-soft` | #EBC65C / #2E2610 | 9.11:1 | 4.5:1 | pass |
| Night | `--sev-low` on `--sev-low-soft` | #90D1A9 / #12271A | 8.93:1 | 4.5:1 | pass |
| Night | `--line-strong` on `--surface` | #5A6582 / #0F131E | 3.20:1 | 3:1 | pass |
| Night | `--focus-color` on `--surface` | #B6C0FF / #0F131E | 10.57:1 | 3:1 | pass |
| Night | `--focus-color` on `--bg` | #B6C0FF / #080B13 | 11.21:1 | 3:1 | pass |
| Night | `--chart-1` on `--surface` | #5B95F5 / #0F131E | 6.24:1 | 3:1 | pass |
| Night | `--on-night` on `--night` | #EEF1FA / #0B1026 | 16.66:1 | 4.5:1 | pass |
| Night | `--on-night-2` on `--night` | #C3C9E0 / #0B1026 | 11.42:1 | 4.5:1 | pass |
| Night | `--on-night-3` on `--night` | #9AA2C2 / #0B1026 | 7.45:1 | 4.5:1 | pass |
| Night | `--halo-bright` on `--night` | #F5C960 / #0B1026 | 12.01:1 | 4.5:1 | pass |

## Adding a component

1. Use only `var(--…)` tokens — no hex values in component rules.
2. Check it on `/design/` in Day and Night.
3. If it introduces a new text/background pair, add it to `scripts/contrast.mjs` and to the list in `public/design/design.js`, and run `npm run contrast`.
4. Regenerate screenshots if the docs show it: start `test/demo.mjs` in the image and run `test/shots.mjs` (see the file headers).
