---
name: Auren
description: A sealed, light desktop instrument for containing AI-agent reach on your machine.
colors:
  pine: "#0e7355"
  pine-hover: "#0b5c44"
  pine-tint: "#eaf4ef"
  pine-line: "#c5ded3"
  amber: "#8a5600"
  amber-tint: "#fdf7e8"
  amber-line: "#ead8b2"
  crimson: "#b42318"
  crimson-tint: "#fdf2f1"
  crimson-line: "#f0ccc9"
  ground: "#f6f7f4"
  rail: "#eff1ed"
  surface: "#ffffff"
  surface-quiet: "#fafbf9"
  ink: "#171b1a"
  ink-2: "#3f4845"
  muted: "#5d6663"
  faint: "#66706b"
  line: "#dfe3df"
  line-soft: "#ecefea"
  control-stroke: "#cfd5cf"
  control-stroke-strong: "#b9c1b9"
  dot-idle: "#aab2ac"
typography:
  display:
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif'
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.028em"
  headline:
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif'
    fontSize: "21px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.025em"
  title:
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif'
    fontSize: "15px"
    fontWeight: 650
    lineHeight: 1.5
    letterSpacing: "-0.015em"
  body:
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif'
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif'
    fontSize: "13px"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "-0.012em"
  mono:
    fontFamily: 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace'
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  surface: "14px"
  control: "9px"
  alert: "12px"
  modal: "16px"
  pill: "999px"
  chip: "5px"
  mark: "7px"
  badge: "10px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  xxl: "24px"
  gutter: "44px"
components:
  button-primary:
    backgroundColor: "{colors.pine}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "0 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.pine-hover}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "0 16px"
    height: "40px"
  button-primary-sm:
    backgroundColor: "{colors.pine}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "0 12px"
    height: "32px"
  button-primary-xl:
    backgroundColor: "{colors.pine}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "0 16px"
    height: "44px"
    width: "100%"
  button-ghost:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.control}"
    padding: "0 12px"
    height: "32px"
  input-field:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "0 12px"
    height: "40px"
  nav-item:
    backgroundColor: "transparent"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.control}"
    padding: "8px 10px"
    height: "52px"
  nav-item-active:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "8px 10px"
    height: "52px"
  protection-switch:
    backgroundColor: "{colors.pine}"
    rounded: "{rounded.pill}"
    width: "52px"
    height: "30px"
  section-card:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.surface}"
    padding: "20px 22px"
  protection-seal:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.surface}"
    padding: "22px 24px"
  alert-card:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.alert}"
    padding: "14px 16px"
  alert-card-warn:
    backgroundColor: "{colors.amber-tint}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.alert}"
    padding: "14px 16px"
  exclusion-chip:
    backgroundColor: "{colors.surface-quiet}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.chip}"
    padding: "2px 6px"
---

# Design System: Auren

## Overview

**Creative North Star: "The Sealed Instrument"**

Auren reads like a calibrated desktop instrument rather than a security dashboard. Its warm paper ground, white working surfaces, and fine 1px rules create a calm, native macOS/Windows settings pane where the single permanent Protection control owns the window and four quiet modules sit beneath it. Nothing glows, floats, or pulses for attention; status is stated in plain language and confirmed by a restrained pine signal.

Density is utilitarian and readable: 14px system UI text on a 1.5 line-height, comfortable 20–24px surface padding, generous 16px spacing between working sections, and tabular mono for everything precise (domains, paths, ports, counts, cooldown seconds). The visual language deliberately refuses the hacker-dashboard vocabulary of ambient orbs, noise textures, glass cards, glows, badge soup, and card-on-card nesting. Shadows are almost absent; hierarchy comes from tonal steps between paper, rail, and white, plus hairline separators.

**Key Characteristics:**
- One deep pine signal (`#0e7355`) carries every affirmative action and active-protection state; amber and crimson are reserved strictly for degraded and blocked conditions.
- Flat 1px-bordered working surfaces on a warm off-white ground, with zero gradients and zero decorative blur.
- Platform system UI font paired with tabular system mono for technical values, no custom or web fonts.
- A persistent Protection seal above the module tabs, with a physically weighted switch as the primary control of the entire app.
- Soft, native radii (14px surfaces, 9px controls, 999px switches), crisp icon strokes, and motion limited to short, springy state transitions.

## Colors

Warm neutral paper and graphite ink carry the interface; a single deep pine signal marks protection, with amber and crimson appearing only as truthful status reports.

### Primary
- **Deep Pine Signal** (`#0e7355`): The one affirmative accent. Fills the primary Protection switch when engaged, primary action buttons, active navigation icon/count, status dots, and "allowed / active" links.
- **Pressed Pine** (`#0b5c44`): Hover darkening for primary buttons and underlined pine text links.
- **Pine Wash** (`#eaf4ef`): Quiet fill for the active Protection seal mark, cooldown strip, success alerts, and extension-tinted chips.
- **Pine Hairline** (`#c5ded3`): Border of the engaged seal, cooldown strip, success alerts, and extension chips.

### Secondary (status only, never decorative)
- **Degraded Amber** (`#8a5600`): Text and icon color for degraded-state banners, inline notes, amber-tinted chips, and agent/command activity markers. Indicates "enforcement cannot be verified, failing closed."
- **Amber Wash** (`#fdf7e8`): Background of degraded banners, inline notes, and sensitive-directory chips.
- **Amber Hairline** (`#ead8b2`): Border of those amber surfaces, including the degraded diagnostic reason box.

### Tertiary (status only, never decorative)
- **Blocked Crimson** (`#b42318`): Text and marker for blocked events, denied path checks, inline errors, and remove-button hover. Indicates something was refused.
- **Crimson Wash** (`#fdf2f1`): Background of error notes, settings warnings, and destructive hover targets.
- **Crimson Hairline** (`#f0ccc9`): Border of error and warning surfaces.

### Neutral
- **Warm Paper Ground** (`#f6f7f4`): Window background and sticky topbar; the underlying field against which white surfaces sit.
- **Sidebar Parchment** (`#eff1ed`): Persistent left navigation rail, one tonal step darker than the ground.
- **Instrument White** (`#ffffff`): Active nav item, Protection seal, and all working sections; the elevated working surface.
- **Quiet Surface** (`#fafbf9`): Recessed fills for the seal mark, diagnostic boxes, hovered ghost buttons, exclusion chips, and onboarding notes.
- **Deep Charcoal Ink** (`#171b1a`): Primary headings, wordmark, input text, and emphasized prose.
- **Secondary Graphite** (`#3f4845`): Mode status sentence, alert body, nav labels at rest, and diagnostic code text.
- **Muted Slate** (`#5d6663`): Supporting descriptions, sidebar footer copy, and inactive status pills.
- **Faint Slate** (`#66706b`): Nav counts, placeholders, mono sub-labels, section asides, kind tags, and footer legal text.
- **Hairline Rule** (`#dfe3df`): Primary 1px separators: rail edge, topbar, seal and section borders, stats strip, footer.
- **Soft Divider** (`#ecefea`): Intra-surface row dividers, auto-protect row separator, inline `code` border, and exclusion chip borders.
- **Control Stroke** (`#cfd5cf`) / **Control Stroke Hover** (`#b9c1b9`): 1px borders of text fields, ghost buttons, and the off-state switch track; the darker value appears on ghost hover.
- **Idle Indicator** (`#aab2ac`): 6px neutral status dots in the topbar, control pills, and activity rows.
- Supporting inline literals: `#cde7dc` text-selection wash, `#eef1ed` inline `code` fill, `#bfc6bf` off-state switch border, `#cdd3cd` onboarding progress markers, `#c6cdc6` scrollbar thumb (`#aeb7ae` on hover), `#b8bfb9` idle nav dot.

**The Single Signal Rule.** Deep pine is the only color used for action, navigation emphasis, and "protection holds." Amber and crimson are evidence, never ornament: amber only for degraded, crimson only for blocked or denied.

**The Tinted Pairing Rule.** Status colors never fill a large panel at full saturation. Every status surface pairs a soft tint background with its own hairline border and a saturated text/icon color, so a degraded or blocked state reads as a calm annotation rather than an alarm.

## Typography

**Display Font:** System UI (`-apple-system`, `BlinkMacSystemFont`, `"SF Pro Text"`, `"Segoe UI Variable Text"`, `"Segoe UI"`, `system-ui`, `sans-serif`)
**Body Font:** Same system UI stack
**Label/Mono Font:** System mono (`ui-monospace`, `SFMono-Regular`, `"SF Mono"`, `Menlo`, `Consolas`, `monospace`)

**Character:** Utilitarian, native, and unshowy. Tightly tracked bold headings sit over neutral-weight explanatory prose, while tabular mono gives domains, paths, ports, and counts an instrument-panel precision without turning the app into a terminal.

### Hierarchy
- **Display** (700, 22px, 1.15, `-0.028em`): The "Protection" seal heading and onboarding step headings. Also used for the lowercase `auren` wordmark at 17px / 700 / `-0.03em`.
- **Headline** (700, 21px, 1.2, `-0.025em`): Module headings (`Network & Domain`, `Apps & Controls`, `File System Guard`, `Runtime & Sandbox`) and their one-sentence intros at 13.5px / muted, capped at 74ch.
- **Title** (650, 15px, `-0.015em`): Working-section headings such as "Sites your agent can't visit"; 13.5px / 600 for control names and settings labels.
- **Body** (400, 14px base / 13.5px for panel copy, 1.5–1.6): Status sentences, explanatory notes, inputs, and list rows; prose capped at 68–74ch.
- **Label** (600, 13px, `-0.012em`, 1.25): Sidebar module labels; 12px for nav subtitles, sidebar footer, section asides, and kind tags.
- **Mono** (400, 12px, `tabular-nums`): Domains and app IDs in lists, filesystem paths, entitlements, diagnostic boxes, nav counts, and activity timestamps. Cooldown seconds use 20px / 700 mono for legible countdown.

**The System Voice Rule.** Never load a web or display font. The platform UI stack is the entire voice, and mono is restricted to machine-readable values and counts — never prose or headings.

**The Tight Tracking Rule.** Headings and bold labels tighten by `-0.012em` to `-0.03em`; body and mono copy stay untightened and full-width readable.

## Layout

A persistent 276px left rail and a single scrollable detail column form a native desktop settings pane. The rail holds the lowercase wordmark and 28px brand mark, four named module tabs with 52px row height, mono counts or a 7px status dot, and a bottom footer pinned with `margin-top: auto` ("Local-only · Encrypted at rest", "Public beta · v0.5.0"). On macOS (`body.is-mac`) the rail top padding rises from 24px to 48px to clear the traffic lights.

The content column is capped at 960px with 44px horizontal padding and 52px bottom padding. A sticky 56px topbar (64px with 12px top padding on macOS) carries the live status pill on the left and "Local-only · Zero-knowledge" on the right, separated by a 1px bottom rule. Below it sit optional alert banners (14px margin), then the permanent Protection seal, then the active tab's module panels (28px top margin). Each module has a `panel-head` (18px bottom margin) followed by flat `.section` blocks spaced 16px apart, then a hairline-topped stats strip.

Inside surfaces, vertical rhythm uses 4/8/12/16/20/24px steps: 20px 22px section padding, 22px 24px seal-top padding, 14px section-head margin, 10–13px row padding, 10px input-to-button gap, and 16px gaps in the two-column exclusion and sandbox grids. Text lines cap at 72–74ch.

Responsive behavior: at 900px the rail becomes a horizontal top bar with a four-column nav grid (sub-labels, counts, and footer hidden) and content padding shrinks to 24px; at 620px the seal stacks with the switch aligned right, forms and sanitizer rows stack, both two-column grids collapse to one column, and control rows stack label-above-pill.

**The Permanent Seal Rule.** Protection status and its switch stay above the module content on every tab. Module sections are flat peers below it, never nested inside the seal or inside each other.

## Elevation & Depth

Flat by default. Depth is expressed through tonal layering (`#f6f7f4` ground → `#eff1ed` rail → `#ffffff` surfaces → `#fafbf9` recessed fills) and 1px hairline borders (`#dfe3df`, `#ecefea`), not through shadows or gradients. The few shadows in the system are functional and neutral: a barely-there lift on the active nav item, a physical thumb shadow on the Protection switch, a popover lift for app-search results, and a modal lift for onboarding.

### Shadow Vocabulary
- **Active nav lift** (`box-shadow: 0 1px 2px rgba(23,27,26,0.04)`): Marks the selected sidebar module alongside its white background and hairline border.
- **Switch thumb** (`box-shadow: 0 1px 3px rgba(23,27,26,0.22), 0 0 0 0.5px rgba(23,27,26,0.06)`): Gives the single physical control a tactile, weighted knob.
- **Autocomplete popover** (`box-shadow: 0 10px 28px rgba(23,27,26,0.10)`): Short-lived installed-app match list; the only floating menu shadow.
- **Onboarding modal** (`box-shadow: 0 24px 64px rgba(23,27,26,0.18)`): Over a `rgba(23,27,26,0.42)` backdrop, the single true modal elevation.
- **Input focus ring** (`box-shadow: 0 0 0 3px rgba(14,115,85,0.12)`): Pine-tinted 3px ring paired with a pine border on `:focus-within`. Global `:focus-visible` uses `2px solid #0e7355` with `2px` offset.

**The Hairline Rule.** Use a 1px border or a tonal step before reaching for a shadow. No glows, no colored shadows, no ambient elevation on resting cards.

## Shapes

Soft, native desktop geometry with consistent radii and crisp iconography. Primary surfaces (seal, working sections) use 14px corners; interactive controls (buttons, inputs, nav items, alert cards) use 9px or 12px; switches, dots, and status pills are fully rounded at 999px; inline `code`, chips, and brand marks use 5–7px; the onboarding dialog uses 16px. Borders are 1px throughout — no double strokes, no cut corners, no decorative clipping. Icons are 16–19px inline SVGs with 1.25–1.7px strokes and `currentColor`, sitting in 28px tinted squares for navigation or 38px bordered squares for the seal mark.

**The Soft Instrument Rule.** Every rectangle is gently curved (5px–16px), every indicator is circular, and no surface nests a second bordered card inside it.

## Components

### Buttons
- **Shape:** Gently curved (9px radius), 40px tall standard, 32px compact (`primary--sm`, `ghost`), 44px full-width onboarding (`primary--xl`); horizontal padding 16px (12px compact).
- **Primary:** Deep pine fill (`#0e7355`), white text, 1px pine border, 13.5px / 600 / `-0.01em`. Hover deepens to pressed pine (`#0b5c44`); `:active` scales to 0.98 over 100ms; disabled drops to 0.55 opacity with `not-allowed` cursor.
- **Secondary / Ghost:** White fill, secondary-graphite text, 1px control-stroke border (`#cfd5cf`), 32px tall, 12.5px / 600. Hover shifts to quiet surface (`#fafbf9`), ink text, and `#b9c1b9` border; same 0.98 active press. Used for "View details", "Not now", "Clear", and approval choices.
- **Link button:** Borderless pine text, 12.5px / 600, underlined with 3px offset; hover to pressed pine. Reserved for inline "Ignore this tool" actions.

### Chips
- **Style:** Exclusion chips are mono 12px, quiet-surface fill, soft-divider border, 5px radius, `2px 6px` padding. Variants tint by category: amber wash / amber hairline / amber text for sensitive directories, pine wash / pine hairline / pine text for key and extension patterns, neutral for browser stores.
- **Control pills:** Borderless 12px / 600 text with a leading 6px dot; pine for on/gated, amber for warn, crimson for off, idle indicator for neutral. They report state and are never clickable.

### Cards / Containers
- **Corner Style:** 14px on the Protection seal and module sections; 12px on alert banners; 16px on onboarding.
- **Background:** Instrument white (`#ffffff`) with quiet-surface (`#fafbf9`) or tinted status fills for inner annotations.
- **Shadow Strategy:** None at rest on seal or sections; see Elevation & Depth for the active nav, popover, and modal exceptions.
- **Border:** 1px hairline (`#dfe3df`); the engaged seal switches to pine hairline (`#c5ded3`).
- **Internal Padding:** 22px 24px for seal-top, 20px 22px for sections, 14px 16px for alert cards.

### Inputs / Fields
- **Style:** 40px tall white field, 1px control-stroke border (`#cfd5cf`), 9px radius, `0 12px` padding, leading 16px faint search or folder icon with 9px gap. Text is 13.5px ink; placeholder is faint slate.
- **Focus:** `:focus-within` shifts the border to deep pine and adds a 3px pine-tinted ring; the caret is pine.
- **Error / Disabled:** Validation errors appear below the field as a crimson-tinted 8px-radius note with a crimson hairline, not as a red field border. Inline `code` uses mono 0.9em on `#eef1ed` with a soft-divider border and 5px radius.

### Navigation
- **Style:** 276px parchment rail with 52px-tall module buttons (9px radius, `8px 10px`, 3px gap), 28px icon square, 13px / 600 label, 12px muted subtitle, and tabular mono count or 7px status dot on the right.
- **States:** At rest text is secondary graphite with a neutral icon square; hover washes with `rgba(255,255,255,0.55)`; active gets white fill, hairline border, ink text, pine icon square on pine wash, pine count, and a 1px lift. Transitions run 140ms ease.
- **Mobile treatment:** Under 900px the rail becomes a horizontal 4-column tab bar; under 620px a 2-column grid with compact icons and no counts or subtitles.

### Protection Seal (signature component)
The window's single primary control. A white 14px-bordered panel whose top row pairs a 38px logo mark, the 22px "Protection" heading, an "Active" pine dot badge, a "Keystrokes hidden" shield badge, and a plain-language status sentence (13.5px ink-2, max 68ch) against the 52×30px switch on the right. When protection holds, the border and mark tint pine. Conditional rows underneath carry no extra card: a pine-wash cooldown strip with 20px mono seconds, and an auto-protect row with a 40×23px small switch, "Auto-protect beta" label, and a pine checkmark that fades in on check (180ms spring).

### Lists, Alerts & Status Rows
Blocklist and activity rows are borderless white rows separated by `--line-soft` hairlines, with a 16px faint icon, 13.5px medium-weight domain/name in mono or UI text, and a 28px remove button that tints crimson on hover. Control rows pair a 13.5px bold name and 12.5px muted explanation with a right-aligned status pill. Alert banners use 12px radius, 19px line icons, a bold 650-weight lead line, mono diagnostic details in a recessed box, and compact primary/ghost recovery actions.

Motion is restrained throughout: `cubic-bezier(0.22, 1, 0.36, 1)` on the 280ms switch thumb travel, 140–220ms eases for color and border changes, and a 180ms opacity fade on tab-panel switch. `prefers-reduced-motion: reduce` removes all animation and transition; `prefers-contrast: more` darkens hairlines and muted text; `prefers-reduced-transparency: reduce` keeps the topbar opaque.

## Do's and Don'ts

### Do:
- **Do** start every screen from the Protection seal and its single pine switch, with module content below as flat 14px-bordered white sections separated by 16px.
- **Do** use 1px hairlines (`#dfe3df`, `#ecefea`) and tonal steps (`#f6f7f4` → `#eff1ed` → `#ffffff`) to establish hierarchy before considering a shadow.
- **Do** pair every status color as a triad of saturated text, soft tint background, and matching hairline border.
- **Do** keep tabular system mono on domains, paths, ports, counts, and diagnostics, with global `:focus-visible` set to `2px solid #0e7355` at `2px` offset.
- **Do** keep motion short (140–280ms), springy on the switch thumb (`cubic-bezier(0.22, 1, 0.36, 1)`), and honor `prefers-reduced-motion`, `prefers-contrast`, and `prefers-reduced-transparency`.

### Don't:
- **Don't** add ambient orbs, noise, gradients, glass cards, glows, colored shadows, or badge soup — this is a sealed instrument, not a hacker dashboard.
- **Don't** nest bordered cards inside cards; place rows, notes, and strips directly inside a single `.section` or `.seal`.
- **Don't** use amber or crimson as decorative accents or for primary actions; they mean degraded and blocked, respectively.
- **Don't** introduce a display or web font, or use mono for explanatory prose.
- **Don't** turn alerts or status signals into permanent ambient animation; state changes are quiet and immediate.
