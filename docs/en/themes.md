# Custom Theme Pack Guide (Schema v1)

Antlane supports declarative JSON theme packs (`.antlane-theme.json`) to customize colors, card shadows, Mica tint opacity, and tiled surface textures. Theme packs are parsed and stored exclusively by the desktop client (standard user privilege — no UAC required); the elevated `antlane-service` never reads theme files.

---

## Quick Start

1. Open **Settings → Theme Style → Manage Themes**.
2. Click **Export** next to any built-in theme (**Default**, **Atelier**, **Spring Festival**, or **New Year's Eve**) to save a colors-only starter `.antlane-theme.json` file (built-in textures, ornaments, and seals are not exported). Installed custom themes also have an **Export** button that saves the original theme pack for sharing.
3. Edit `id`, `name`, and any tokens under `dark` / `light` with your preferred editor.
4. Back in **Manage Themes**, click **Import Theme** and select your `.antlane-theme.json` file.
5. Inspect the dark/light swatches, texture indicator, and WCAG contrast hints in the import preview:
   - **Import & Apply**: saves the theme locally and activates it immediately.
   - **Import Only**: saves the theme without switching away from your current palette.
   - Re-importing a file with the same `id` displays an overwrite notice so you can iterate locally without deleting first.

Installed themes are stored in your local app data directory (`%LOCALAPPDATA%\...\themes\<id>.json`). Deleting the currently active theme automatically reverts to **Default**.

---

## File Format & Schema v1 Specification

Theme packs must be UTF-8 JSON objects with a maximum file size of **768 KB**. Up to **32** custom themes can be installed at once (overwriting an existing `id` is still allowed at the limit).

### Top-Level Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | integer | Yes | Must be `1`. |
| `id` | string | Yes | Unique slug matching `^[a-z0-9][a-z0-9-]{0,39}$` (lowercase ASCII, digits, hyphens, max 40 chars). Reserved IDs `default` and `atelier` are disallowed. Runtime palette ID is `custom:<id>`. |
| `name` | string | Yes | Display name, trimmed length `1..=48` chars, no control characters. |
| `author` | string | No | Author name, max 64 chars, no control characters. |
| `version` | string | No | Version string, max 32 chars, no control characters. |
| `license` | string | No | License identifier (e.g. `MIT`), max 64 chars, no control characters. |
| `description` | string | No | Short description, max 240 chars, no control characters. |
| `dark` | object | At least one | Dark mode variant. If omitted, Dark mode inherits the Default palette. |
| `light` | object | At least one | Light mode variant. If omitted, Light mode inherits the Default palette. |
| `texture` | object | No | Optional tiled background texture. |

Unknown top-level, variant, texture, and color token keys are ignored with non-blocking preview warnings for forward compatibility.

### Variant Fields (`dark` / `light`)

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `colors` | object | No | Map of semantic color tokens. All tokens are optional; omitted tokens inherit Default values. |
| `card_shadow` | string | No | Card elevation preset: `"none"`, `"subtle"`, or `"elevated"`. |
| `mica_tint` | integer | No | Windows 11 Mica tint opacity (`0..=100`). Defaults: dark `89`, light `92`. |

### Allowed Color Formats

To prevent CSS injection, every color value is strictly parsed into RGBA bytes and re-serialized to lowercase `#rrggbb` (opaque) or `#rrggbbaa` (translucent):

- Allowed: `#RGB`, `#RRGGBB`, `#RRGGBBAA`, `rgb(r, g, b)`, `rgba(r, g, b, a)`
- Rejected: named colors (e.g. `red`), `var(...)`, `url(...)`, `!important`, semicolons, or arbitrary CSS expressions

---

## Complete Color Token Reference (38 Tokens)

### Surfaces

| Token | CSS Variable | Purpose |
| :--- | :--- | :--- |
| `shell_bg` | `--custom-shell` / `--shell-bg` | Window shell and sidebar base (Mica tint base on Win11; startup background otherwise) |
| `pane_bg` | `--pane-bg` | Main workspace surface |
| `card_bg` | `--card-bg` | Cards, dialogs, and list panels |
| `card_hover` | `--card-hover` | Card hover surface |
| `input_bg` | `--input-bg` | Inputs and select controls |
| `icon_badge_bg` | `--icon-badge-bg` | Icon backing badges and sidebar counters |
| `nav_active_bg` | `--nav-active-bg` | Active sidebar navigation item |
| `nav_hover_bg` | `--nav-hover-bg` | Hovered sidebar navigation item |
| `seg_track_bg` | `--seg-track-bg` | Segmented control track |
| `seg_active_bg` | `--seg-active-bg` | Active segmented control item |
| `toggle_off_bg` | `--toggle-off-bg` | Toggle switch off track |
| `tooltip_bg` | `--tooltip-bg` | Tooltip background |

### Borders

| Token | CSS Variable | Purpose |
| :--- | :--- | :--- |
| `border` | `--border` | Standard borders and table separators |
| `border_strong` | `--border-strong` | Emphasized/hover borders |
| `divider` | `--divider` | Subtle internal list dividers |
| `toggle_off_border` | `--toggle-off-border` | Toggle switch off border |
| `tooltip_border` | `--tooltip-border` | Tooltip border |

### Typography

| Token | CSS Variable | Purpose |
| :--- | :--- | :--- |
| `text` | `--text` | Primary text |
| `text_secondary` | `--text-secondary` | Secondary descriptive text |
| `muted` | `--muted` | Muted labels, placeholders, and scrollbar base |
| `toggle_off_knob` | `--toggle-off-knob` | Toggle switch off knob |
| `toggle_knob` | `--toggle-knob` | Toggle switch on knob |
| `tooltip_text` | `--tooltip-text` | Tooltip text |

### Brand & Semantic

| Token | CSS Variable | Purpose |
| :--- | :--- | :--- |
| `accent` | `--accent` | Primary brand accent (primary buttons, active states) |
| `accent_hover` | `--accent-hover` | Primary accent hover state |
| `accent_fg` | `--accent-fg` | Foreground text/icons placed on `accent` |
| `ok` | `--ok` | Healthy/online status color (independent from brand `accent`) |
| `info` | `--info` | Informational and direct-route accent |
| `warn` | `--warn` | Warning state color |
| `danger` | `--danger` | Danger/error/block state color |
| `lane_proxy` | `--lane-proxy` | Proxied lane color |
| `lane_direct` | `--lane-direct` | Direct lane color |
| `lane_block` | `--lane-block` | Blocked lane color |
| `traffic_up` | `--traffic-up` | Upload traffic chart color |
| `traffic_down` | `--traffic-down` | Download traffic chart color |
| `proto_udp` | `--proto-udp` | UDP protocol tag color |
| `proto_dns` | `--proto-dns` | DNS protocol tag color |
| `target_host` | `--target-host` | Target host highlight color |

---

## Auto-Derived Tokens

When you define base tokens in a variant, Antlane automatically derives related tokens via `color-mix(in srgb, ...)`:

- `accent` → `--accent-soft` (12%), `--accent-border` (36%), `--subtab-count-active-fg`, plus `--traffic-up` and `--lane-proxy` when omitted
- `accent_fg` → `--toggle-knob` when omitted
- `info` → `--info-soft` (10%), `--info-border` (34%), `--table-stripe-bg` (3%), plus `--traffic-down` and `--lane-direct` when omitted
- `warn` → `--warn-soft` (10%), `--warn-border` (34%)
- `danger` → `--danger-soft` (10%), `--danger-border` (36%), plus `--lane-block` when omitted
- `ok` → `--state-color`, plus `--proto-dns` when omitted
- `icon_badge_bg` → `--nav-count-bg`
- `border` → `--table-header-sep`
- `muted` → `--scrollbar-thumb` (32%), `--scrollbar-thumb-hover` (58%)

---

## Tiled Textures (`texture`)

Themes may embed a single seamless tiled texture applied behind the workspace and cards (the same static surface layer used by Atelier, never layered over text or icons):

```json
"texture": {
  "data_url": "data:image/png;base64,iVBORw0KGgo...",
  "tile_size_px": 160
}
```

Security & size limits:

- Only `data:image/png;base64,...` and `data:image/webp;base64,...` are accepted.
- SVG (`image/svg+xml`) and external URLs (`http://`, `https://`) are strictly rejected.
- Max decoded size: **256 KB**.
- Max dimensions: **1024 × 1024** pixels (validated via PNG magic bytes + `IHDR`, or WebP `RIFF...WEBP` magic bytes + `VP8`/`VP8L`/`VP8X` headers).
- `tile_size_px`: optional integer in `32..=512` (default `160`).
- Texture bytes are re-encoded cleanly with standard Base64 before writing to disk.

---

## Security, Accessibility & Sharing Notes

- **No arbitrary CSS or JavaScript**: Only structured, whitelisted tokens are accepted and compiled into scoped CSS.
- **Zero-flash startup**: The desktop host injects the active custom theme CSS safely via `serde_json` before first paint, paired with `localStorage` caching.
- **WCAG contrast warnings**: Import preview checks `text` vs `pane_bg`/`card_bg` (recommended `>= 4.5:1`) and `accent_fg` vs `accent` (recommended `>= 3.0:1`), emitting non-blocking warnings when below threshold.
- **Backup compatibility**: Backups store `theme_palette` (including `custom:<id>`). Restoring on a machine without that custom theme installed cleanly falls back to **Default** with a friendly notice.
- **Sharing**: Click **Export** next to a custom theme in **Manage Themes** to get the single `.antlane-theme.json` file; recipients import and preview it in **Settings → Theme Style → Manage Themes → Import Theme**.
