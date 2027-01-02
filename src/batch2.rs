//! Batch2: dead-switch validation, settings bundle, favorites/themes logic.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn parse_limit(v: &str) -> Result<(char, u64), String> {
    let mut c = v.chars();
    let kind = c.next().ok_or("-lim needs d|m|t<size>")?;
    if !matches!(kind, 'd' | 'm' | 't') { return Err("-lim kind must be d, m or t".into()); }
    let rest = c.as_str();
    if rest.is_empty() { return Err("-lim needs a size".into()); }
    let (num, mult) = match rest.chars().last().unwrap() {
        'k'|'K' => (&rest[..rest.len()-1], 1024u64),
        'm'|'M' => (&rest[..rest.len()-1], 1024*1024),
        'g'|'G' => (&rest[..rest.len()-1], 1024*1024*1024),
        's'|'S' if kind=='t' => (&rest[..rest.len()-1], 1),
        _ => (rest, 1),
    };
    let n: u64 = num.parse().map_err(|_| format!("bad -lim size {v}"))?;
    if n == 0 { return Err("-lim size must be > 0".into()); }
    Ok((kind, n.checked_mul(mult).ok_or("-lim size overflow")?))
}

/// Returns Some(error) for switches we cannot honor; never silent.
pub fn unsupported_switch(env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let has = |k: &str| env(k).is_some_and(|v| !v.is_empty() && v != "0");
    if has("RUSTAR_IOFF") { return Some("-ioff (power off after operation) is not supported; refusing instead of ignoring it".into()); }
    if has("RUSTAR_MLP") { return Some("-mlp (large memory pages) is not supported on this platform; refusing instead of ignoring it".into()); }
    if let Some(v) = env("RUSTAR_OM") { if !v.is_empty() { return Some(format!("-om{v} (set owner/group) is not supported; refusing instead of ignoring it")); } }
    // Presence is the request, even with an empty/bare value:
    // a bare -mc/-me must refuse, never read as "not set".
    if let Some(v) = env("RUSTAR_MC") { let v = if v == "<bare>" { "" } else { &v }; return Some(format!("-mc{v} (compression parameters) is not supported; use -m/-md/-ms instead")); }
    if let Some(v) = env("RUSTAR_ME") { let v = if v == "<bare>" { "" } else { &v }; return Some(format!("-me{v} (multimedia compression) is not supported; refusing instead of ignoring it")); }
    if env("RUSTAR_MA").as_deref() == Some("4") { return Some("-ma4 (RAR4 archive creation) is not supported; RustRAR creates RAR5 (-ma5)".into()); }
    if let Some(m) = env("RUSTAR_SFX_MODULE") { if !m.is_empty() && m != "default" { return Some(format!("-sfx{m}: custom SFX module '{m}' not found/supported; use bare -sfx for the built-in stub")); } }
    None
}

pub fn favorite_rename(favs: &mut Vec<String>, idx: usize, new_path: &str) -> Result<(), String> {
    if new_path.trim().is_empty() { return Err("favorite name/path is empty".into()); }
    let slot = favs.get_mut(idx).ok_or("favorite index out of range")?;
    *slot = new_path.trim().to_string(); Ok(())
}
pub fn favorite_move(favs: &mut Vec<String>, idx: usize, delta: isize) -> Result<usize, String> {
    if idx >= favs.len() { return Err("favorite index out of range".into()); }
    let to = idx as isize + delta;
    if to < 0 || to as usize >= favs.len() { return Ok(idx); }
    favs.swap(idx, to as usize); Ok(to as usize)
}

/// Settings bundle: sections of key=value, full import/export.
/// Values escape backslash, newline, and carriage return;
/// decoding is a single left-to-right pass, so a literal
/// backslash-n in a value round-trips instead of becoming
/// a newline. Unknown escapes stay literal.
fn bundle_escape_name(name: &str) -> String {
    // Keys and section names escape every character the
    // line grammar treats specially, so a name holding
    // '=', '[', ']', '#', ';', or edge spaces round-trips
    // instead of splitting, commenting out, or trimming.
    let mut out = String::with_capacity(name.len());
    // The character count is taken once: recounting it for
    // every space made escaping a long padded name quadratic.
    let count = name.chars().count();
    for (i, c) in name.chars().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '=' | '[' | ']' | '#' | ';' => {
                out.push('\\');
                out.push(c);
            }
            ' ' if i == 0 || i + 1 == count => {
                out.push_str("\\s");
            }
            _ => out.push(c),
        }
    }
    out
}

fn bundle_unescape_name(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('s') => out.push(' '),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

pub fn bundle_encode(sections: &BTreeMap<String, BTreeMap<String, String>>) -> String {
    let mut out = String::from("# RustRAR settings bundle v1\n");
    for (sec, kv) in sections {
        // Section names are case-insensitive and decode
        // canonicalizes them; encode the canonical spelling
        // so the round-trip is exact.
        out.push_str(&format!(
            "[{}]\n",
            bundle_escape_name(&sec.to_ascii_lowercase())
        ));
        for (k, v) in kv {
            let escaped = v
                .replace('\\', "\\\\")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            out.push_str(&format!("{}={escaped}\n", bundle_escape_name(k)));
        }
    }
    out
}

fn bundle_unescape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

pub fn bundle_decode(text: &str) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut seen_sections: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    // Case-folded keys of the current non-core section,
    // for the duplicate check below: scanning the section
    // for every key made decoding a large bundle quadratic
    // in its key count. Non-core sections never repeat, so
    // the map resets at each section header.
    let mut seen_keys: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut sec = "core".to_string();
    // A byte order mark is framing, not part of the first
    // line: a bundle saved by an editor that writes one
    // must still decode instead of failing on its first
    // comment or section header.
    let text = text.trim_start_matches('\u{feff}');
    for (i, line) in text.lines().enumerate() {
        // Only the line ending is framing: a value's leading
        // or trailing spaces are part of the value.
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') { continue; }
        if trimmed.starts_with('[') {
            // A section header is the whole line. A malformed
            // header refuses instead of letting its keys fall
            // into the previous section. Section names are
            // case-insensitive, so [EXTRA] and [extra] are
            // one section, never two that consumers pick
            // between. An empty section is recorded: it is
            // how a bundle says "clear this", distinct from
            // the section being absent.
            if !trimmed.ends_with(']') || trimmed.len() < 3 {
                return Err(format!("settings bundle line {}: malformed section header", i + 1));
            }
            sec = bundle_unescape_name(trimmed[1..trimmed.len() - 1].trim())
                .to_ascii_lowercase();
            if sec.is_empty() {
                return Err(format!("settings bundle line {}: empty section name", i + 1));
            }
            // A repeated bundle section would merge two
            // blocks into one, with the later keys
            // silently winning; the encoder never writes
            // one, so a bundle carrying one is not exact.
            // The core section is settings grammar, where
            // a repeated header simply continues it.
            if sec != "core" && !seen_sections.insert(sec.clone()) {
                return Err(format!(
                    "settings bundle line {}: duplicate section [{sec}]",
                    i + 1
                ));
            }
            seen_keys.clear();
            out.entry(sec.clone()).or_default();
            continue;
        }
        // The first unescaped '=' splits key from value; an
        // escaped one is part of the key.
        let mut split = None;
        let mut escaped = false;
        for (at, c) in line.char_indices() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '=' {
                split = Some(at);
                break;
            }
        }
        let at = split.ok_or_else(|| {
            format!("settings bundle line {}: expected key=value", i + 1)
        })?;
        let key = bundle_unescape_name(line[..at].trim());
        if key.is_empty() {
            return Err(format!("settings bundle line {}: empty key", i + 1));
        }
        let value = bundle_unescape(&line[at + 1..]);
        let section = out.entry(sec.clone()).or_default();
        // One key, one value outside the core section: a
        // repeated key carrying a different value is
        // ambiguous, and silently keeping the last one
        // would let a stale alias overwrite the intended
        // setting on import. An exact repeat is harmless.
        // Key spellings differing only by case name the
        // same setting to every consumer, so they collide
        // the same way. Core keys keep settings grammar,
        // where the later value wins.
        if sec != "core" {
            let folded = key.to_ascii_lowercase();
            if let Some((existing_key, existing)) = seen_keys.get(&folded) {
                if *existing != value {
                    return Err(format!(
                        "settings bundle line {}: duplicate key {existing_key} in [{sec}] with a different value",
                        i + 1
                    ));
                }
                continue;
            }
            seen_keys.insert(folded, (key.clone(), value.clone()));
        }
        section.insert(key, value);
    }
    if out.is_empty() { return Err("settings bundle is empty".into()); }
    Ok(out)
}

/// The bundle sections of a settings file, when it carries
/// any: Some(bundle) when [extra] or [favorites] is present
/// (an empty section counts, it clears), None for a plain
/// core/ini file, and Err when a bundle section is present
/// but malformed, so import refuses whole instead of
/// applying the core values and silently dropping the rest.
pub fn bundle_sections(
    text: &str,
) -> Result<Option<BTreeMap<String, BTreeMap<String, String>>>, String> {
    match bundle_decode(text) {
        Ok(bundle) => {
            if bundle.contains_key("extra") || bundle.contains_key("favorites") {
                Ok(Some(bundle))
            } else {
                Ok(None)
            }
        }
        Err(e) => {
            let claims_bundle = text.lines().any(|line| {
                // The claim check reads a header the way the
                // decoder does: a byte order mark before it
                // is framing, and an escaped spelling of the
                // section name is still that section, so a
                // malformed bundle in either spelling refuses
                // instead of importing as a plain core file
                // with its bundle half silently dropped.
                let line = line.trim().trim_start_matches('\u{feff}').trim();
                line.strip_prefix('[')
                    .and_then(|rest| rest.split(']').next())
                    .is_some_and(|name| {
                        matches!(
                            bundle_unescape_name(name.trim())
                                .to_ascii_lowercase()
                                .as_str(),
                            "extra" | "favorites"
                        )
                    })
            });
            if claims_bundle {
                Err(e)
            } else {
                Ok(None)
            }
        }
    }
}

/// The favorites slot a bundle key names, when it names
/// one. Section names and extra keys fold ASCII case, so
/// the fav prefix folds too: FAV0 in a [FAVORITES] section
/// is slot 0, not an unrepresentable key. Digits only: a
/// signed spelling (fav+1) parses as a number but is not
/// a slot this writer produces, and accepting it would
/// invent a favorite.
pub fn favorite_slot(key: &str) -> Option<usize> {
    let digits = key.get(3..)?;
    if !key[..3].eq_ignore_ascii_case("fav")
        || digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse::<usize>().ok()
}

/// Favorites from a bundle section, in list order. Keys are
/// fav<index>; sorting them as text scrambles the list
/// past nine entries (fav10 before fav2), so the numeric
/// suffix decides.
pub fn bundle_favorites(section: &BTreeMap<String, String>) -> Vec<String> {
    // Only fav<index> keys are favorites; any other key in
    // the section is not a path and must not become one.
    // fav01 and fav1 name one slot: the canonical spelling
    // wins, so the list never gains a duplicate entry.
    let mut by_index: BTreeMap<usize, (bool, &String)> = BTreeMap::new();
    for (k, v) in section {
        let Some(index) = favorite_slot(k) else {
            continue;
        };
        let canonical = *k == format!("fav{index}");
        match by_index.get(&index) {
            Some(&(existing_canonical, _)) if existing_canonical || !canonical => {}
            _ => {
                by_index.insert(index, (canonical, v));
            }
        }
    }
    // Favorites persist one per line; a value carrying a
    // line break would split into two favorites on save,
    // and an empty value would persist as a blank line
    // that the loader drops, shifting nothing but itself.
    by_index
        .into_values()
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty() && !v.contains(['\n', '\r']))
        .collect()
}

/// Extra-section entries safe to persist in the line-based
/// extra file: identifier keys and single-line values. A
/// bundle value carrying a line break, or a key carrying
/// '=', would otherwise inject further settings on save.
pub fn bundle_extra(
    section: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    // Extra keys are read by their lowercase spelling, so
    // a case-variant key in a bundle is the same setting:
    // canonicalize it instead of persisting a spelling no
    // consumer reads beside the one it does.
    section
        .iter()
        .filter(|(k, v)| {
            !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !v.contains(['\n', '\r'])
        })
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect()
}

/// One value in a line-based settings file (extra key=value
/// files, favorites/history one-per-line files). A plain
/// value stays plain; a value the line grammar would trim
/// or split (edge spaces, a line break, a leading quote)
/// is quoted with backslash escapes, so a padded path
/// round-trips instead of being trimmed to a different
/// path on the next load.
pub fn line_value_encode(value: &str) -> String {
    let plain = !value.is_empty()
        && value.trim() == value
        && !value.starts_with('"')
        && !value.contains(['\n', '\r']);
    if plain {
        return value.to_string();
    }
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Inverse of `line_value_encode`. An unquoted legacy
/// value is trimmed, as it always was; a quoted value
/// keeps its exact contents.
pub fn line_value_decode(raw: &str) -> String {
    let raw = raw.trim();
    let Some(quoted) = raw.strip_prefix('"') else {
        return raw.to_string();
    };
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            },
            _ => out.push(c),
        }
    }
    out
}

/// Theme package: a folder/zip-name with theme.txt key=value colors.
pub fn theme_validate(name: &str, kv: &BTreeMap<String, String>) -> Result<(), String> {
    if name.trim().is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." { return Err("bad theme name".into()); }
    for k in kv.keys() {
        if !matches!(k.as_str(), "theme"|"accent"|"background"|"foreground"|"toolbar_size_set") {
            return Err(format!("unknown theme key {k}"));
        }
    }
    if let Some(t) = kv.get("theme") { if !matches!(t.as_str(), "light"|"dark"|"system"|"default") { return Err(format!("bad theme value {t}")); } }
    for k in ["accent", "background", "foreground"] {
        if let Some(v) = kv.get(k) { theme_color(v).ok_or_else(|| format!("bad theme color {k}={v} (want #RRGGBB)"))?; }
    }
    if let Some(v) = kv.get("toolbar_size_set") {
        if v.parse::<usize>().map(|n| n > 5).unwrap_or(true) { return Err(format!("bad toolbar_size_set {v} (want 0-5)")); }
    }
    Ok(())
}
/// #RRGGBB -> Win32 COLORREF (0x00BBGGRR).
pub fn theme_color(v: &str) -> Option<u32> {
    let h = v.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let n = u32::from_str_radix(h, 16).ok()?;
    Some(((n & 0xff) << 16) | (n & 0xff00) | (n >> 16))
}
/// Chrome palette derived from a theme package `accent` color.
/// All values are Win32 COLORREFs (0x00BBGGRR), like `theme_color`.
/// Pure logic so the contrast rules are unit-testable off Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccentPalette {
    /// Accent adjusted only as far as needed to reach 3:1 contrast
    /// against the surface it sits on (WCAG non-text minimum); an
    /// already-visible accent is kept exactly as the theme wrote it.
    pub accent: u32,
    /// Black or white, whichever reads better on `accent`.
    pub on_accent: u32,
    /// Accent washed over the surface for hover backgrounds; the
    /// wash is thinned until `text` on it keeps 4.5:1 contrast.
    pub tint: u32,
    /// Stronger wash for pressed/selected backgrounds, same rule.
    pub tint_strong: u32,
    /// Lighter accent for the progress-bar sheen half.
    pub sheen: u32,
}
fn rgb(c: u32) -> (f64, f64, f64) {
    ((c & 0xff) as f64, ((c >> 8) & 0xff) as f64, ((c >> 16) & 0xff) as f64)
}
fn colorref(r: f64, g: f64, b: f64) -> u32 {
    let ch = |v: f64| v.round().clamp(0.0, 255.0) as u32;
    ch(r) | (ch(g) << 8) | (ch(b) << 16)
}
/// Blend `a` toward `b` by fraction `t` (0 = a, 1 = b), per channel.
pub fn color_blend(a: u32, b: u32, t: f64) -> u32 {
    let (ar, ag, ab) = rgb(a);
    let (br, bg, bb) = rgb(b);
    let t = t.clamp(0.0, 1.0);
    colorref(ar + (br - ar) * t, ag + (bg - ag) * t, ab + (bb - ab) * t)
}
/// WCAG relative luminance of a COLORREF.
pub fn color_luminance(c: u32) -> f64 {
    let lin = |v: f64| {
        let s = v / 255.0;
        if s <= 0.03928 { s / 12.92 } else { ((s + 0.055) / 1.055).powf(2.4) }
    };
    let (r, g, b) = rgb(c);
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}
/// WCAG contrast ratio (1.0..=21.0) between two COLORREFs.
pub fn color_contrast(a: u32, b: u32) -> f64 {
    let (la, lb) = (color_luminance(a), color_luminance(b));
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}
/// Derive the chrome palette for `accent` painted on `surface`
/// with `text` as the foreground that must stay readable on tints.
pub fn accent_palette(accent: u32, surface: u32, text: u32) -> AccentPalette {
    // Push toward whichever of black/white contrasts more with the
    // surface; that endpoint always reaches >= ~4.58:1, so the 3:1
    // target is always reachable.
    let endpoint = if color_contrast(0x00FF_FFFF, surface) >= color_contrast(0, surface) {
        0x00FF_FFFF
    } else {
        0
    };
    let mut adjusted = accent;
    if color_contrast(accent, surface) < 3.0 {
        for step in 1..=20 {
            adjusted = color_blend(accent, endpoint, step as f64 / 20.0);
            if color_contrast(adjusted, surface) >= 3.0 { break; }
        }
    }
    let on_accent = if color_contrast(0, adjusted) >= color_contrast(0x00FF_FFFF, adjusted) {
        0
    } else {
        0x00FF_FFFF
    };
    // Thin the wash until text keeps 4.5:1; worst case it fades to
    // the bare surface, never worse than no accent at all.
    let wash = |start: f64| {
        let mut t = start;
        loop {
            let c = color_blend(surface, adjusted, t);
            if t <= 0.0 || color_contrast(text, c) >= 4.5 { return c; }
            t -= 0.04;
        }
    };
    AccentPalette {
        accent: adjusted,
        on_accent,
        tint: wash(0.20),
        tint_strong: wash(0.36),
        sheen: color_blend(adjusted, 0x00FF_FFFF, 0.28),
    }
}
pub fn theme_parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let bundle = bundle_decode(text)?;
    bundle.get("theme").or_else(|| bundle.get("core")).cloned()
        .ok_or_else(|| "theme package has no [theme] section".to_string())
}
/// Read a theme file within its 64 KiB budget: the cap is
/// enforced by the read itself, so a file growing past a
/// metadata check, or a non-regular file at the name,
/// refuses instead of loading without bound.
fn read_theme_text(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("theme file is not a regular file".into());
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(64 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 64 * 1024 {
        return Err("theme file is too large".into());
    }
    Ok(text)
}

/// Load an installed theme's validated keys.
pub fn theme_load(dir: &Path, name: &str) -> Result<BTreeMap<String, String>, String> {
    if name.contains(['/', '\\']) || name == "." || name == ".." { return Err("bad theme name".into()); }
    let text = read_theme_text(&dir.join(name).join("theme.txt"))?;
    let kv = theme_parse(&text)?;
    theme_validate(name, &kv)?;
    Ok(kv)
}
/// Install from a picker-chosen file: a theme .txt, or a .zip package
/// containing exactly one theme.txt (any folder depth). Returns the
/// installed theme name (file stem). Only theme.txt is ever read out
/// of the package, capped at 64 KiB, so no entry can escape.
pub fn theme_install_package(dir: &Path, package: &Path) -> Result<String, String> {
    let name = package.file_stem().map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty()).ok_or("theme package has no name")?;
    let is_zip = package.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    let text = if is_zip {
        use std::io::Read;
        let file = std::fs::File::open(package).map_err(|e| e.to_string())?;
        let mut z = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        let mut found: Option<String> = None;
        for i in 0..z.len() {
            let mut entry = z.by_index(i).map_err(|e| e.to_string())?;
            let ename = entry.name().replace('\\', "/");
            if ename == "theme.txt" || ename.ends_with("/theme.txt") {
                if found.is_some() { return Err("theme package has more than one theme.txt".into()); }
                if entry.size() > 64 * 1024 { return Err("theme.txt is too large".into()); }
                let mut s = String::new();
                entry.by_ref().take(64 * 1024 + 1).read_to_string(&mut s).map_err(|e| e.to_string())?;
                if s.len() > 64 * 1024 { return Err("theme.txt is too large".into()); }
                found = Some(s);
            }
        }
        found.ok_or("theme package has no theme.txt")?
    } else {
        read_theme_text(package)?
    };
    theme_install(dir, &name, &text)?;
    Ok(name)
}
pub fn theme_remove(dir: &Path, name: &str) -> Result<(), String> {
    if name.contains(['/', '\\']) || name == "." || name == ".." || name.trim().is_empty() {
        return Err("bad theme name".into());
    }
    std::fs::remove_dir_all(dir.join(name)).map_err(|e| e.to_string())
}
pub fn theme_install(dir: &Path, name: &str, text: &str) -> Result<PathBuf, String> {
    if text.len() > 64 * 1024 {
        return Err("theme file is too large".into());
    }
    let bundle = bundle_decode(text)?;
    let kv = bundle.get("theme").or_else(|| bundle.get("core")).ok_or("theme package has no [theme] section")?;
    theme_validate(name, kv)?;
    let dest = dir.join(name);
    std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let file = dest.join("theme.txt");
    std::fs::write(&file, text).map_err(|e| e.to_string())?;
    Ok(file)
}
pub fn theme_list(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|rd| rd.flatten()
        .filter(|e| e.path().join("theme.txt").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    v.sort(); v
}

/// Settings P1 consumer decisions (pure, testable).
pub fn prohibited_blocked(name: &str, enabled: bool, types: &str) -> bool {
    if !enabled { return false; }
    let ext = Path::new(name).extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    types.split([';', ',']).map(|t| t.trim().trim_start_matches("*.").trim_start_matches('.').to_lowercase())
        .any(|t| !t.is_empty() && t == ext)
}
pub fn motw_applies(name: &str, mode: usize, types: &str) -> bool {
    if mode == 0 { return false; }
    if types.trim().is_empty() { return true; }
    prohibited_blocked(name, true, types)
}
pub fn viewer_choice(kind: &str, name: &str, unpack_for: &str, ignore_for: &str) -> &'static str {
    if prohibited_blocked(name, true, ignore_for) { return "ignore"; }
    if prohibited_blocked(name, true, unpack_for) { return "unpack"; }
    match kind { "external" => "external", "associated" => "associated", "ask" => "ask", _ => "internal" }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn limits() { assert_eq!(parse_limit("m100m").unwrap(), ('m', 100*1024*1024)); assert!(parse_limit("x1").is_err()); assert!(parse_limit("t0").is_err()); }
    #[test] fn unsupported_never_silent() {
        let e = |k: &str| if k=="RUSTAR_MA" { Some("4".into()) } else { None };
        assert!(unsupported_switch(&e).unwrap().contains("-ma4"));
        // Bare/empty -mc/-me presence refuses, never "not set".
        for (key, want) in [("RUSTAR_MC", "-mc"), ("RUSTAR_ME", "-me")] {
            for value in ["", "<bare>", "10"] {
                let e = |k: &str| if k == key { Some(value.into()) } else { None };
                assert!(
                    unsupported_switch(&e).unwrap().contains(want),
                    "{key}={value:?}"
                );
            }
        }
        let e = |k: &str| if k=="RUSTAR_MLP" { Some("1".into()) } else { None };
        assert!(unsupported_switch(&e).unwrap().contains("-mlp"));
    }
    #[test] fn favorites() { let mut f = vec!["a".into(),"b".into()]; favorite_rename(&mut f,0,"c").unwrap(); assert_eq!(favorite_move(&mut f,0,1).unwrap(),1); assert_eq!(f, vec!["b","c"]); }
    #[test] fn bundle_roundtrip() {
        let mut s = BTreeMap::new(); let mut kv = BTreeMap::new(); kv.insert("theme".into(),"dark".into()); s.insert("theme".into(),kv);
        assert_eq!(bundle_decode(&bundle_encode(&s)).unwrap(), s);
        assert!(bundle_decode("nonsense").is_err());
        // Literal backslash sequences, real line breaks, and
        // padded values round-trip exactly.
        let mut s = BTreeMap::new();
        let mut kv = BTreeMap::new();
        kv.insert("literal".into(), "a\\nb\\\\c\\rd".into());
        kv.insert("breaks".into(), "a\nb\rc".into());
        kv.insert("padded".into(), "  spaced  ".into());
        kv.insert("equals".into(), "k=v # not a comment".into());
        s.insert("extra".into(), kv);
        assert_eq!(bundle_decode(&bundle_encode(&s)).unwrap(), s);
        // Favorites keep list order past nine entries.
        let favs: BTreeMap<String, String> = (0..12)
            .map(|i| (format!("fav{i}"), format!("path{i}")))
            .collect();
        assert_eq!(
            bundle_favorites(&favs),
            (0..12).map(|i| format!("path{i}")).collect::<Vec<_>>()
        );
        // Hostile names round-trip; empty sections survive
        // as "clear this"; section case is canonical.
        let mut s = BTreeMap::new();
        let mut kv = BTreeMap::new();
        kv.insert("a=b".into(), "v".into());
        kv.insert("#hash".into(), "v".into());
        kv.insert(" padded ".into(), "v".into());
        kv.insert("[bracket]".into(), "v".into());
        s.insert("extra".into(), kv);
        s.insert("favorites".into(), BTreeMap::new());
        assert_eq!(bundle_decode(&bundle_encode(&s)).unwrap(), s);
        let decoded = bundle_decode("[EXTRA]\nk=v\n[Favorites]\n").unwrap();
        assert_eq!(decoded["extra"]["k"], "v");
        assert!(decoded["favorites"].is_empty());
        // Malformed headers and empty keys refuse instead
        // of leaking keys into the previous section.
        assert!(bundle_decode("[extra] junk\nk=v\n").is_err());
        assert!(bundle_decode("[extra\nk=v\n").is_err());
        assert!(bundle_decode("[]\nk=v\n").is_err());
        assert!(bundle_decode("[extra]\n=v\n").is_err());
        // A repeated bundle section or key is not exact:
        // merging would silently keep only later values.
        // Core settings keep last-wins grammar.
        assert!(bundle_decode("[extra]\nk=v\n[EXTRA]\nj=w\n").is_err());
        assert!(bundle_decode("[extra]\nk=v\nk=w\n").is_err());
        assert!(bundle_decode("[favorites]\nfav0=a\nfav0=b\n").is_err());
        let core = bundle_decode("level=1\nlevel=2\n[extra]\nk=v\n").unwrap();
        assert_eq!(core["core"]["level"], "2");
        // Favorites: only fav<index> keys, one entry per
        // slot, canonical spelling wins.
        let favs: BTreeMap<String, String> = [
            ("fav01".into(), "padded".into()),
            ("fav1".into(), "canonical".into()),
            ("fav0".into(), "first".into()),
            ("note".into(), "not-a-path".into()),
            ("favx".into(), "nope".into()),
        ]
        .into_iter()
        .collect();
        assert_eq!(bundle_favorites(&favs), vec!["first", "canonical"]);
        // A byte order mark is framing; section case
        // canonicalizes on encode as well as decode.
        let decoded =
            bundle_decode("\u{feff}\u{feff}[extra]\ntheme=dark\n").unwrap();
        assert_eq!(decoded["extra"]["theme"], "dark");
        let mut s = BTreeMap::new();
        s.insert(
            "EXTRA".to_string(),
            [("k".to_string(), "v".to_string())].into_iter().collect(),
        );
        assert!(bundle_encode(&s).contains("[extra]"));
        // A repeated key with a different value refuses,
        // across section-case and key-case spellings; an
        // exact repeat is harmless.
        assert!(bundle_decode("[extra]\ntheme=dark\n[EXTRA]\ntheme=light\n").is_err());
        assert!(bundle_decode("[extra]\ntheme=dark\nTheme=light\n").is_err());
        assert!(bundle_decode("[extra]\ntheme=dark\ntheme=dark\n").is_ok());
        // Signed favorite slots and empty favorites are
        // not favorites; extra keys canonicalize to the
        // lowercase spelling consumers read.
        let favs: BTreeMap<String, String> = [
            ("fav+0".into(), "signed".into()),
            ("fav1".into(), "".into()),
            ("fav2".into(), "real".into()),
        ]
        .into_iter()
        .collect();
        assert_eq!(bundle_favorites(&favs), vec!["real"]);
        // The fav prefix folds case like section names and
        // extra keys; the canonical spelling still wins a
        // shared slot.
        let favs: BTreeMap<String, String> = [
            ("FAV0".into(), "upper".into()),
            ("Fav1".into(), "mixed".into()),
            ("FAV2".into(), "shadowed".into()),
            ("fav2".into(), "canonical".into()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            bundle_favorites(&favs),
            vec!["upper", "mixed", "canonical"]
        );
        assert_eq!(favorite_slot("FAV12"), Some(12));
        assert_eq!(favorite_slot("fav+1"), None);
        let extra: BTreeMap<String, String> =
            [("Theme".into(), "dark".into())].into_iter().collect();
        assert_eq!(bundle_extra(&extra)["theme"], "dark");
        // Line values: plain stays plain, padded/quoted/
        // broken values round-trip exactly, legacy
        // unquoted values still trim.
        for value in ["dark", "  padded  ", "\"quoted\"", "a\nb", "", "C:\\My Docs\\x"] {
            assert_eq!(line_value_decode(&line_value_encode(value)), value);
        }
        assert_eq!(line_value_encode("dark"), "dark");
        assert_eq!(line_value_decode("  dark  "), "dark");
        // A malformed bundle behind a byte order mark or
        // an escaped section spelling still claims the
        // bundle, so import refuses instead of dropping
        // the bundle half as a plain core file.
        assert!(bundle_sections("level=1\n\u{feff}[extra]\nk=v\nk=w\n").is_err());
        assert!(bundle_sections("level=1\n[\\extra]\nk=v\nk=w\n").is_err());
        assert!(bundle_sections("level=1\n[notes]\nk=v\nk=w\n").unwrap().is_none());
        // A large section decodes through the folded-key
        // index, and a conflicting repeat at the very end
        // still refuses (the duplicate check is not a
        // per-key scan of everything before it).
        let mut big = String::from("[extra]\n");
        for i in 0..5000 {
            big.push_str(&format!("key{i}=v{i}\n"));
        }
        assert_eq!(bundle_decode(&big).unwrap()["extra"].len(), 5000);
        big.push_str("KEY4999=other\n");
        assert!(bundle_decode(&big).is_err());
        // Long edge-padded names round-trip.
        let mut s = BTreeMap::new();
        let padded = format!("{}x{}", " ".repeat(2000), " ".repeat(2000));
        s.insert(
            "extra".to_string(),
            [(padded, "v".to_string())].into_iter().collect(),
        );
        assert_eq!(bundle_decode(&bundle_encode(&s)).unwrap(), s);
    }
    #[test] fn security_consumers() {
        assert!(prohibited_blocked("x.EXE", true, "*.exe;*.bat"));
        assert!(!prohibited_blocked("x.txt", true, "*.exe"));
        assert!(motw_applies("x.exe", 1, "*.exe")); assert!(!motw_applies("x.exe", 0, ""));
        assert_eq!(viewer_choice("external","a.txt","","*.txt"), "ignore");
    }
    #[test] fn theme_pkg() {
        let dir = std::env::temp_dir().join("rustrar-theme-test");
        let _ = std::fs::remove_dir_all(&dir);
        theme_install(&dir, "mine", "[theme]\ntheme=dark\n").unwrap();
        assert_eq!(theme_list(&dir), vec!["mine"]);
        assert!(theme_install(&dir, "bad", "[theme]\nnope=1\n").is_err());
        assert!(theme_install(&dir, "bad2", "[theme]\nbackground=red\n").is_err());
        assert!(theme_install(&dir, "bad3", "[theme]\ntoolbar_size_set=9\n").is_err());
        assert_eq!(theme_color("#112233"), Some(0x332211));
        assert_eq!(theme_color("112233"), None);
    }
    #[test] fn accent_palette_contrast() {
        // COLORREFs: blue #3a7bd5, white surface, black text (light).
        let blue = theme_color("#3a7bd5").unwrap();
        let p = accent_palette(blue, 0x00FF_FFFF, 0);
        assert_eq!(p.accent, blue, "visible accent kept exactly");
        assert!(color_contrast(p.accent, 0x00FF_FFFF) >= 3.0);
        assert!(color_contrast(0, p.tint) >= 4.5);
        assert!(color_contrast(0, p.tint_strong) >= 4.5);
        // Black on #3a7bd5 is ~5.0:1, white only ~4.2:1.
        assert_eq!(p.on_accent, 0);
        // Dark surface #202020, light text #f0f0f0.
        let p = accent_palette(blue, 0x0020_2020, 0x00F0_F0F0);
        assert!(color_contrast(p.accent, 0x0020_2020) >= 3.0);
        assert!(color_contrast(0x00F0_F0F0, p.tint) >= 4.5);
        assert!(color_contrast(0x00F0_F0F0, p.tint_strong) >= 4.5);
        // Near-white accent on white must darken; near-black on
        // near-black must lighten; both end up visible.
        let p = accent_palette(theme_color("#fefefe").unwrap(), 0x00FF_FFFF, 0);
        assert!(color_contrast(p.accent, 0x00FF_FFFF) >= 3.0);
        assert_eq!(p.on_accent, 0);
        let p = accent_palette(theme_color("#050505").unwrap(), 0x0020_2020, 0x00F0_F0F0);
        assert!(color_contrast(p.accent, 0x0020_2020) >= 3.0);
        assert_eq!(p.on_accent, 0);
        // Saturated yellow: black reads on it, white does not.
        let p = accent_palette(theme_color("#ffd400").unwrap(), 0x0020_2020, 0x00F0_F0F0);
        assert_eq!(p.on_accent, 0);
        // Tint never makes unreadable text worse: fades to surface.
        let p = accent_palette(blue, 0x0080_8080, 0x0088_8888);
        assert!(color_contrast(0x0088_8888, p.tint)
            >= color_contrast(0x0088_8888, 0x0080_8080) - 0.01);
        // Blend/luminance/contrast primitives.
        assert_eq!(color_blend(0, 0x00FF_FFFF, 0.0), 0);
        assert_eq!(color_blend(0, 0x00FF_FFFF, 1.0), 0x00FF_FFFF);
        assert_eq!(color_blend(0x0000_00FF, 0x00FF_0000, 0.5), 0x0080_0080);
        assert!((color_luminance(0x00FF_FFFF) - 1.0).abs() < 1e-9);
        assert_eq!(color_luminance(0), 0.0);
        assert!((color_contrast(0, 0x00FF_FFFF) - 21.0).abs() < 0.01);
    }
    #[test] fn theme_package_picker_files() {
        use std::io::Write;
        let dir = std::env::temp_dir().join("rustrar-theme-pkg-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Plain .txt package.
        let txt = dir.join("ocean.txt");
        std::fs::write(&txt, "[theme]\ntheme=dark\nbackground=#0a1428\nforeground=#e8f0ff\naccent=#3a7bd5\n").unwrap();
        assert_eq!(theme_install_package(&dir.join("themes"), &txt).unwrap(), "ocean");
        let kv = theme_load(&dir.join("themes"), "ocean").unwrap();
        assert_eq!(kv["background"], "#0a1428");
        // .zip package with theme.txt in a subfolder; other entries ignored.
        let zpath = dir.join("sunset.zip");
        {
            let mut z = zip::ZipWriter::new(std::fs::File::create(&zpath).unwrap());
            z.start_file("sunset/theme.txt", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(b"[theme]\ntheme=light\nbackground=#fff4e0\n").unwrap();
            z.start_file("../evil.txt", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(b"nope").unwrap();
            z.finish().unwrap();
        }
        assert_eq!(theme_install_package(&dir.join("themes"), &zpath).unwrap(), "sunset");
        assert_eq!(theme_list(&dir.join("themes")), vec!["ocean", "sunset"]);
        assert!(!dir.join("evil.txt").exists());
        // Zip without theme.txt and traversal names are refused.
        let empty = dir.join("empty.zip");
        { let z = zip::ZipWriter::new(std::fs::File::create(&empty).unwrap()); z.finish().unwrap(); }
        assert!(theme_install_package(&dir.join("themes"), &empty).is_err());
        assert!(theme_load(&dir.join("themes"), "..").is_err());
        theme_remove(&dir.join("themes"), "ocean").unwrap();
        assert_eq!(theme_list(&dir.join("themes")), vec!["sunset"]);
        // An oversized plain theme file refuses at install
        // and at load, within the same 64 KiB budget the
        // zip form already enforced.
        let big = dir.join("big.txt");
        std::fs::write(&big, format!("[theme]\ntheme=dark\n#{}", "x".repeat(70 * 1024))).unwrap();
        assert!(theme_install_package(&dir.join("themes"), &big).is_err());
        let installed = dir.join("themes").join("sunset").join("theme.txt");
        std::fs::write(&installed, "x".repeat(70 * 1024)).unwrap();
        assert!(theme_load(&dir.join("themes"), "sunset").is_err());
    }
}
