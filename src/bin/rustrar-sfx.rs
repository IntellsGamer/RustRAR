//! Small self-extracting stub for ZIP payloads.
//!
//! The full RustRAR executable is several megabytes; prepending
//! it to every SFX archive makes small payloads mostly stub.
//! This dedicated stub extracts a stored/deflate ZIP payload
//! appended to itself and honors the SFX script in the ZIP
//! comment (Title, Text, License, Path, Setup, Silent,
//! Overwrite, TempMode). Anything it cannot honor exactly —
//! RAR payloads, encrypted entries, other compression methods,
//! shortcuts, non-UTF-8 names — is created with the full
//! executable as stub instead; the choice is made by the
//! creator, never guessed here. If this stub ever meets a
//! payload outside its scope it fails with a clear message
//! rather than extracting wrong bytes.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Default)]
struct Script {
    title: Option<String>,
    text: Option<String>,
    license_title: Option<String>,
    license: Option<String>,
    path: Option<String>,
    setup: Option<String>,
    /// 0 = prompts and progress, 1 = no prompts or messages,
    /// 2 = no start prompts, progress messages still shown.
    silent: u8,
    overwrite: Option<String>,
    temp_mode: bool,
    temp_question: Option<String>,
    temp_title: Option<String>,
}

impl Script {
    fn silent(&self) -> bool {
        self.silent > 0
    }
    fn fully_silent(&self) -> bool {
        self.silent == 1
    }
}

/// The one Silent value grammar both stubs share: only an
/// explicit 1, 2, or true suppresses prompts. Anything else
/// (0, false, yes, garbage, empty) prompts like a normal
/// archive, so a damaged or foreign script can never turn
/// into a silent install by accident.
fn silent_level(value: &str) -> u8 {
    match value.trim() {
        "1" => 1,
        "2" => 2,
        v if v.eq_ignore_ascii_case("true") => 1,
        _ => 0,
    }
}

/// An explicit false value for TempMode: the script form is
/// TempMode[=<question>,<title>], so a whole value that
/// plainly says false disables the mode instead of becoming
/// the question text of an enabled one.
fn tempmode_false(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}

/// Plain Text/License values carry line breaks as \n and a
/// literal backslash as \\; every other backslash is plain
/// text. Braces in a plain value are plain text too.
fn unescape_script_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Read one brace block starting at the first '{' in `value`,
/// consuming following lines until the matching '}'. Nested
/// balanced braces are content, not the end of the block, so
/// brace text round-trips and lines inside the block can
/// never be read as script commands. An unterminated block
/// consumes the rest of the script the same way. Returns
/// (head before '{', content, remainder after the matching
/// '}' on its line).
fn read_brace_block<'a>(
    value: &str,
    lines: &mut impl Iterator<Item = &'a str>,
) -> (String, String, String) {
    let open = value.find('{').unwrap_or(value.len());
    let head = value[..open].to_string();
    let mut content = String::new();
    let mut depth = 1usize;
    let mut rest = &value[open + 1..];
    loop {
        for (i, c) in rest.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        content.push_str(&rest[..i]);
                        let remainder = rest[i + 1..].trim().to_string();
                        // The framing line breaks of the
                        // multi-line form are not content.
                        let content = content
                            .strip_prefix('\n')
                            .unwrap_or(&content)
                            .strip_suffix('\n')
                            .unwrap_or(content.strip_prefix('\n').unwrap_or(&content))
                            .to_string();
                        return (head, content, remainder);
                    }
                }
                _ => {}
            }
        }
        content.push_str(rest);
        match lines.next() {
            Some(next) => {
                content.push('\n');
                rest = next;
            }
            None => {
                let content = content
                    .strip_prefix('\n')
                    .unwrap_or(&content)
                    .to_string();
                return (head, content, String::new());
            }
        }
    }
}

fn parse_script(comment: &str) -> Script {
    let mut s = Script::default();
    // A byte-order mark before the first key is framing, not
    // part of the key; without this the first command (which
    // may be Silent or License) would be silently ignored.
    let comment = comment.strip_prefix('\u{feff}').unwrap_or(comment);
    let mut lines = comment.lines();
    loop {
        let Some(raw) = lines.next() else { break };
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("TempMode") {
            s.temp_mode = true;
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim().to_ascii_lowercase();
        let value = line[eq + 1..].trim();
        // Only Text={...} and License=title{...} are brace
        // blocks. A brace in any other value (a Setup command,
        // a title, plain dialog text) is plain text and must
        // not swallow the following script lines.
        let brace_block = match key.as_str() {
            "text" => value.starts_with('{'),
            "license" => value.contains('{'),
            _ => false,
        };
        if brace_block {
            // A remainder after the matching brace on the
            // same line is not a script line: queueing it
            // would let license or dialog text inject
            // commands (Silent=, Setup=) into the script.
            let (head, content, _remainder) =
                read_brace_block(value, &mut lines);
            if key == "license" {
                let title = head.trim();
                if !title.is_empty() {
                    s.license_title = Some(title.to_string());
                }
                s.license = Some(content);
            } else {
                s.text = Some(content);
            }
            continue;
        }
        match key.as_str() {
            "title" => s.title = Some(value.to_string()),
            "text" => s.text = Some(unescape_script_text(value)),
            "license" => s.license = Some(unescape_script_text(value)),
            "path" => s.path = Some(value.to_string()),
            "setup" => s.setup = Some(value.to_string()),
            "silent" => s.silent = silent_level(value),
            "overwrite" => {
                // Classic numeric form: 0 ask, 1 overwrite,
                // 2 skip. An unknown mode is ignored, never
                // guessed into a destructive one.
                let mode = match value.to_ascii_lowercase().as_str() {
                    "0" | "ask" => Some("ask"),
                    "1" | "overwrite" => Some("overwrite"),
                    "2" | "skip" => Some("skip"),
                    _ => None,
                };
                if let Some(mode) = mode {
                    s.overwrite = Some(mode.to_string());
                }
            }
            "tempmode" => {
                if tempmode_false(value) {
                    s.temp_mode = false;
                    s.temp_question = None;
                    s.temp_title = None;
                } else {
                    s.temp_mode = true;
                    s.temp_question = None;
                    s.temp_title = None;
                }
                if s.temp_mode && !value.is_empty() {
                    // TempMode=<question>,<title>: the title
                    // is the short tail after the last comma.
                    match value.rsplit_once(',') {
                        Some((q, t))
                            if !q.trim().is_empty() && !t.trim().is_empty() =>
                        {
                            s.temp_question = Some(q.trim().to_string());
                            s.temp_title = Some(t.trim().to_string());
                        }
                        _ => s.temp_question = Some(value.to_string()),
                    }
                }
            }
            _ => {}
        }
    }
    s
}

/// Fold encoded and lookalike spellings to the plain
/// spelling they present as, and drop invisible marks:
/// fullwidth, mathematical, circled, and small-capital
/// letters, Cyrillic and Greek homoglyphs, accented and
/// ligature forms, combining marks, and zero-width,
/// bidi, variation-selector, and tag characters. A name
/// or key spelled with any of them judges as the name
/// it spells, in both stubs alike.
fn fold_secret_spelling(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let n = c as u32;
        match c {
            // Invisible and combining marks carry no
            // spelling of their own.
            '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}' => {}
            '\u{ff01}'..='\u{ff5e}' => {
                if let Some(folded) = char::from_u32(n - 0xfee0) {
                    out.push(folded);
                }
            }
            '\u{3000}' => out.push(' '),
            // Mathematical alphanumeric blocks: thirteen
            // alphabets of capitals then small letters.
            '\u{1d400}'..='\u{1d6a3}' => {
                let offset = (n - 0x1d400) % 52;
                out.push(if offset < 26 {
                    (b'A' + offset as u8) as char
                } else {
                    (b'a' + (offset - 26) as u8) as char
                });
            }
            '\u{1d7ce}'..='\u{1d7ff}' => {
                out.push((b'0' + ((n - 0x1d7ce) % 10) as u8) as char);
            }
            '\u{24b6}'..='\u{24cf}' => {
                out.push((b'A' + (n - 0x24b6) as u8) as char);
            }
            '\u{24d0}'..='\u{24e9}' => {
                out.push((b'a' + (n - 0x24d0) as u8) as char);
            }
            '\u{249c}'..='\u{24b5}' => {
                out.push((b'a' + (n - 0x249c) as u8) as char);
            }
            // Accented Latin folds to its base letter;
            // ligatures and sharp s expand.
            'À'..='Å' => out.push('A'),
            'È'..='Ë' => out.push('E'),
            'Ì'..='Ï' => out.push('I'),
            'Ò'..='Ö' | 'Ø' => out.push('O'),
            'Ù'..='Ü' => out.push('U'),
            'Ý' | 'Ÿ' => out.push('Y'),
            'Ñ' => out.push('N'),
            'Ç' => out.push('C'),
            'à'..='å' => out.push('a'),
            'è'..='ë' => out.push('e'),
            'ì'..='ï' => out.push('i'),
            'ò'..='ö' | 'ø' => out.push('o'),
            'ù'..='ü' => out.push('u'),
            'ý' | 'ÿ' => out.push('y'),
            'ñ' => out.push('n'),
            'ç' => out.push('c'),
            'Æ' => out.push_str("AE"),
            'æ' => out.push_str("ae"),
            'Œ' => out.push_str("OE"),
            'œ' => out.push_str("oe"),
            'ß' => out.push_str("ss"),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            // Cyrillic and Greek homoglyphs, and Latin
            // lookalike letters.
            'А' | 'Α' => out.push('A'),
            'В' | 'Β' => out.push('B'),
            'Е' | 'Ε' => out.push('E'),
            'Н' | 'Η' => out.push('H'),
            'К' | 'Κ' => out.push('K'),
            'М' | 'Μ' => out.push('M'),
            'О' | 'Ο' => out.push('O'),
            'Р' | 'Ρ' => out.push('P'),
            'С' => out.push('C'),
            'Т' | 'Τ' => out.push('T'),
            'Х' | 'Χ' => out.push('X'),
            'Ѕ' => out.push('S'),
            'І' | 'Ι' => out.push('I'),
            'Ј' => out.push('J'),
            'Һ' => out.push('H'),
            'Ζ' => out.push('Z'),
            'Ν' => out.push('N'),
            'а' | 'α' | 'ɑ' => out.push('a'),
            'е' | 'ε' => out.push('e'),
            'о' | 'ο' | 'օ' => out.push('o'),
            'р' | 'ρ' => out.push('p'),
            'с' => out.push('c'),
            'у' | 'γ' => out.push('y'),
            'х' | 'χ' => out.push('x'),
            'і' | 'ι' | 'ɩ' => out.push('i'),
            'ј' => out.push('j'),
            'ѕ' | 'ſ' => out.push('s'),
            'һ' => out.push('h'),
            'к' | 'κ' => out.push('k'),
            'м' => out.push('m'),
            'н' => out.push('n'),
            'т' | 'τ' => out.push('t'),
            'в' => out.push('b'),
            'ν' | 'ʋ' => out.push('v'),
            'υ' | 'μ' => out.push('u'),
            'ω' => out.push('w'),
            'ɡ' => out.push('g'),
            'ƒ' => out.push('f'),
            // Small capitals.
            'ᴀ' => out.push('A'),
            'ʙ' => out.push('B'),
            'ᴄ' => out.push('C'),
            'ᴅ' => out.push('D'),
            'ᴇ' => out.push('E'),
            'ꜰ' => out.push('F'),
            'ɢ' => out.push('G'),
            'ʜ' => out.push('H'),
            'ɪ' => out.push('I'),
            'ᴊ' => out.push('J'),
            'ᴋ' => out.push('K'),
            'ʟ' => out.push('L'),
            'ᴍ' => out.push('M'),
            'ɴ' => out.push('N'),
            'ᴏ' => out.push('O'),
            'ᴘ' => out.push('P'),
            'ʀ' => out.push('R'),
            'ꜱ' => out.push('S'),
            'ᴛ' => out.push('T'),
            'ᴜ' => out.push('U'),
            'ᴠ' => out.push('V'),
            'ᴡ' => out.push('W'),
            'ʏ' => out.push('Y'),
            'ᴢ' => out.push('Z'),
            _ => out.push(c),
        }
    }
    out
}

/// A carrier name in the form carrier checks judge:
/// folded, separators removed, upper-case. Any spelling
/// of a carrier name names the same carrier, so no path
/// may read, carry, or scrub one spelling while leaving
/// another in place.
fn normalized_carrier_name(name: &str) -> String {
    fold_secret_spelling(name)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Every present spelling of one carrier, canonical
/// first and alias spellings in name order.
fn carrier_env_entries(
    canonical: &str,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let wanted = normalized_carrier_name(canonical);
    let mut entries: Vec<(std::ffi::OsString, std::ffi::OsString)> =
        env::vars_os()
            .filter(|(key, _)| {
                normalized_carrier_name(&key.to_string_lossy())
                    == wanted
            })
            .collect();
    entries.sort_by(|a, b| {
        let rank = |key: &std::ffi::OsString| {
            usize::from(key.to_string_lossy() != canonical)
        };
        rank(&a.0)
            .cmp(&rank(&b.0))
            .then_with(|| a.0.cmp(&b.0))
    });
    entries
}

/// The one secret-name judgment, shared by the script
/// expansion check and the Setup child-environment scrub
/// in both stubs: a name one path treats as secret must
/// never be readable or inheritable through the other.
/// Expanding one into a Setup command line would hand the
/// value to another program and to the process list; such
/// references stay literal, like unknown names. Judged
/// with separators removed (`PASS_WORD`, `API-KEY` spell
/// the words they hide) and as word tokens split on
/// separators and case changes (`DB_PASS`, `myPassword`,
/// `SSHKey`). Short markers match whole tokens only, so
/// `COMPASS`, `KEYBOARD_LAYOUT`, and `AUTHOR` still
/// expand; the session-bus address is configuration, not
/// a credential, and is excepted by its exact name while
/// session identifiers and cookies are secrets.
fn secret_env_name(name: &str) -> bool {
    let name = &fold_secret_spelling(name);
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if matches!(
        normalized.as_str(),
        "PWD" | "OLDPWD" | "DBUSSESSIONBUSADDRESS"
    ) {
        return false;
    }
    if normalized.starts_with("RUSTAR")
        || normalized.starts_with("RUSTRAR")
        || normalized.starts_with("RARINI")
        || [
            "PASSWORD", "PASSWD", "PASSPHRASE", "PASSCODE",
            "SECRET", "TOKEN", "APIKEY", "PRIVATEKEY",
            "CREDENTIAL", "ACCESSKEY", "AUTHKEY", "MASTERKEY",
            "ENCRYPTIONKEY", "SIGNINGKEY", "SESSIONKEY",
            "SECRETKEY", "KEYSTORE", "KEYFILE", "KEYPAIR",
            "COOKIE", "SESSIONID", "SESSID", "BEARER",
            "CERTIFICATE", "CONNECTIONSTRING", "DATABASEURL", "REDISURL",
            "AMQPURL", "MONGODBURI", "WEBHOOK", "KUBECONFIG",
            "SSHAUTHSOCK", "GPGAGENTINFO", "NETRC",
            "SEEDPHRASE", "MNEMONIC", "RECOVERYCODE",
            "BACKUPCODE", "VERIFICATIONCODE", "SECURITYCODE",
            "ACTIVATIONCODE", "CREDITCARD", "CARDNUMBER",
            "BANKACCOUNT", "ROUTINGNUMBER", "AUTHORIZATION",
            "SSHKEY", "GPGKEY", "PGPKEY", "LICENSEKEY",
            "PRODUCTKEY", "ACTIVATIONKEY", "RECOVERYKEY",
            "BACKUPKEY", "CLIENTKEY", "CERTKEY", "AESKEY",
            "RSAKEY", "AUTHCODE",
        ]
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return true;
    }
    // Word tokens: split on non-alphanumerics, on a
    // lower-or-digit to upper case change (`myPassword`,
    // `oauth2Token`), and before the last capital of an
    // acronym run that starts a word (`SSHKey`,
    // `APIKey`, `authHTTPToken`).
    let chars: Vec<char> = name.chars().collect();
    let mut token = String::new();
    let mut tokens: Vec<String> = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !token.is_empty() {
                tokens.push(std::mem::take(&mut token));
            }
            continue;
        }
        if !token.is_empty() && c.is_ascii_uppercase() {
            let prev = chars[i - 1];
            let next_lower = chars
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower)
            {
                tokens.push(std::mem::take(&mut token));
            }
        }
        token.push(c.to_ascii_uppercase());
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    if tokens
        .windows(2)
        .any(|pair| pair[0] == "SESSION" && pair[1] == "ID")
    {
        return true;
    }
    tokens.iter().any(|token| {
        // A numbered or plural secret is the same secret:
        // PASS1, KEY2, KEYS and VAULTS judge as their word.
        let word = token.trim_end_matches(|c: char| c.is_ascii_digit());
        let singular = word.strip_suffix('S').unwrap_or(word);
        [word, singular].iter().any(|word| {
            matches!(
                *word,
                "PASS" | "PWD" | "KEY" | "AUTH" | "PRIVATE" | "CERT"
                    | "JWT" | "OTP" | "TOTP" | "HOTP" | "MFA" | "PIN"
                    | "DSN" | "SALT" | "VAULT" | "OAUTH" | "PGP"
                    | "GPG" | "PEM" | "CVV" | "CVC" | "SSN" | "IBAN"
                    | "MASTER" | "SIGNATURE" | "PAT" | "HMAC"
                    | "SEED" | "SIGNING" | "ENCRYPTION"
                    | "KUBECONFIG" | "NETRC"
            )
        }) || token == "2FA"
    })
}

fn var_is_secret(name: &str) -> bool {
    secret_env_name(name)
}

/// True when a value itself carries a secret, whatever
/// name it was read through: credentials in a URL
/// authority or query, a bearer or basic credential, a
/// cookie header, or a credential assignment under a
/// secret-bearing key in any spelling (snake_case or
/// camelCase). The same judgment the full stub applies
/// to config text and ambient values.
/// Text with encoded spellings read back: percent
/// encoding (repeated, so a doubly encoded separator or
/// key letter still assigns, and percent-encoded UTF-8
/// reads as the characters it encodes), XML and HTML
/// entities in numeric, hexadecimal, and named forms,
/// unicode and hex escapes, bundle backslash escapes
/// (`pass\word`, `master\_password`), and folded
/// lookalike forms. An encoded credential assignment
/// is the assignment it encodes.
fn decoded_secret_text(text: &str) -> String {
    let mut decoded = fold_secret_spelling(text);
    for _ in 0..3 {
        let mut out = String::with_capacity(decoded.len());
        let bytes = decoded.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            // A run of percent-encoded bytes, read as
            // the UTF-8 text it encodes.
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let mut raw = Vec::new();
                while i + 2 < bytes.len()
                    && bytes[i] == b'%'
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit()
                {
                    raw.push(
                        u8::from_str_radix(&decoded[i + 1..i + 3], 16)
                            .unwrap_or(0),
                    );
                    i += 3;
                }
                match String::from_utf8(raw.clone()) {
                    Ok(text) => out.push_str(&text),
                    Err(_) => {
                        for byte in raw {
                            out.push(byte as char);
                        }
                    }
                }
                continue;
            }
            // An XML or HTML entity: numeric, hexadecimal
            // in either case, or a named separator form.
            if bytes[i] == b'&' {
                let rest = &decoded[i + 1..];
                let entity = rest
                    .split_once(';')
                    .filter(|(body, _)| {
                        !body.is_empty()
                            && body.len() <= 10
                            && body
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '#')
                    })
                    .map(|(body, _)| (body, body.len() + 2));
                let numeric = rest.strip_prefix('#').and_then(|digits| {
                    let (radix, digits) =
                        match digits.strip_prefix(['x', 'X']) {
                            Some(hex) => (16, hex),
                            None => (10, digits),
                        };
                    let take = digits
                        .chars()
                        .take_while(|c| c.is_digit(radix))
                        .map(char::len_utf8)
                        .sum::<usize>();
                    (take > 0).then(|| {
                        (
                            u32::from_str_radix(&digits[..take], radix)
                                .ok()
                                .and_then(char::from_u32),
                            take + 2 + usize::from(radix == 16),
                        )
                    })
                });
                if let Some((Some(c), used)) = numeric {
                    out.push(c);
                    i += used
                        + usize::from(
                            decoded[i + used..].starts_with(';'),
                        );
                    continue;
                }
                if let Some((body, used)) = entity {
                    let named = match body.to_ascii_lowercase().as_str() {
                        "equals" => Some('='),
                        "colon" => Some(':'),
                        "amp" => Some('&'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        _ => None,
                    };
                    if let Some(c) = named {
                        out.push(c);
                        i += used;
                        continue;
                    }
                }
            }
            // Unicode escape, braced or fixed-width, and
            // the two-digit hex escape.
            if decoded[i..].starts_with("\\u{") {
                if let Some(end) = decoded[i + 3..].find('}') {
                    let hex = &decoded[i + 3..i + 3 + end];
                    if !hex.is_empty()
                        && hex.len() <= 6
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        if let Some(c) =
                            u32::from_str_radix(hex, 16)
                                .ok()
                                .and_then(char::from_u32)
                        {
                            out.push(c);
                            i += 3 + end + 1;
                            continue;
                        }
                    }
                }
            }
            if (decoded[i..].starts_with("\\u")
                && i + 5 < bytes.len()
                && bytes[i + 2..i + 6]
                    .iter()
                    .all(|b| b.is_ascii_hexdigit()))
                || (decoded[i..].starts_with("\\x")
                    && i + 3 < bytes.len()
                    && bytes[i + 2..i + 4]
                        .iter()
                        .all(|b| b.is_ascii_hexdigit()))
            {
                let width = if bytes[i + 1] == b'u' { 4 } else { 2 };
                if let Some(c) = u32::from_str_radix(
                    &decoded[i + 2..i + 2 + width],
                    16,
                )
                .ok()
                .and_then(char::from_u32)
                {
                    out.push(c);
                    i += 2 + width;
                    continue;
                }
            }
            if bytes[i] == b'\\'
                && i + 1 < bytes.len()
                && bytes[i + 1] != b'\\'
            {
                let next = decoded[i + 1..].chars().next().unwrap();
                out.push(match next {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    's' => ' ',
                    other => other,
                });
                i += 1 + next.len_utf8();
                continue;
            }
            let c = decoded[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
        // A decoded entity or escape can itself spell a
        // lookalike or invisible form.
        let out = fold_secret_spelling(&out);
        if out == decoded {
            break;
        }
        decoded = out;
    }
    decoded
}

/// True when XML-shaped text assigns a credential: a
/// secret-bearing element with text or an attribute
/// value, a secret-bearing attribute, or a key/value
/// element pair naming a secret key beside its value.
/// Namespaces, CDATA, and quoted or unquoted attribute
/// values are the same assignment in other spellings.
/// A boolean or empty value is a flag, not a credential.
fn xml_carries_secret(text: &str) -> bool {
    let flag_shaped = |name: &str| normalized_secret_key(name).split('_').any(|segment| matches!(segment, "has"|"is"|"use"|"uses"|"reuse"|"enable"|"require"|"allow"|"show"|"keep"|"remember"|"auth"));
    let secret_value = |value: &str, flag: bool| {
        let value = value
            .trim()
            .strip_prefix("<![CDATA[")
            .and_then(|rest| rest.strip_suffix("]]>"))
            .unwrap_or(value.trim())
            .trim()
            .trim_matches(['"', '\'']);
        !value.is_empty()
            && !(flag && matches!(
                value.to_ascii_lowercase().as_str(),
                "true" | "false" | "1" | "0" | "yes" | "no" | "on"
                    | "off" | "none" | "null" | "default"
            ))
    };
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else { break };
        let tag = &after[..close];
        let tail = &after[close + 1..];
        rest = tail;
        let tag = tag.trim();
        if tag.starts_with(['/', '!', '?']) {
            continue;
        }
        let self_closing = tag.ends_with('/');
        let tag = tag.trim_end_matches('/').trim();
        let (name, attrs_text) = match tag.find(char::is_whitespace) {
            Some(at) => (&tag[..at], &tag[at..]),
            None => (tag, ""),
        };
        let name = name.rsplit(':').next().unwrap_or(name);
        // Attributes as name/value pairs; a value may be
        // quoted or run to the next space.
        let mut attrs: Vec<(&str, &str)> = Vec::new();
        let mut scan = attrs_text;
        loop {
            scan = scan.trim_start();
            if scan.is_empty() {
                break;
            }
            let name_end = scan
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '=' | '/')
                })
                .unwrap_or(scan.len());
            if name_end == 0 {
                break;
            }
            let attr = &scan[..name_end];
            scan = scan[name_end..].trim_start();
            let Some(value) = scan.strip_prefix('=') else {
                attrs.push((attr, ""));
                continue;
            };
            let remainder = value.trim_start();
            let (value, used) = match remainder.chars().next() {
                Some(quote @ ('"' | '\'')) => {
                    match remainder[1..].find(quote) {
                        Some(end) => {
                            (&remainder[1..1 + end], end + 2)
                        }
                        None => (&remainder[1..], remainder.len()),
                    }
                }
                _ => {
                    let end = remainder
                        .find(char::is_whitespace)
                        .unwrap_or(remainder.len());
                    (&remainder[..end], end)
                }
            };
            attrs.push((attr.rsplit(':').next().unwrap_or(attr), value));
            scan = &remainder[used.min(remainder.len())..];
        }
        let element_text = if self_closing {
            ""
        } else if let Some(cdata) =
            tail.trim_start().strip_prefix("<![CDATA[")
        {
            cdata.split("]]>").next().unwrap_or("")
        } else {
            tail.split('<').next().unwrap_or("")
        };
        if secret_bearing_key(name)
            && (secret_value(element_text, flag_shaped(name))
                || attrs
                    .iter()
                    .any(|(_, value)| secret_value(value, flag_shaped(name))))
        {
            return true;
        }
        if attrs.iter().any(|(attr, value)| {
            secret_bearing_key(attr) && secret_value(value, flag_shaped(attr))
        }) {
            return true;
        }
        // A key/value pair: one attribute names a secret
        // key, another carries its value, or the element
        // text does.
        let names_secret = attrs.iter().any(|(_, value)| {
            secret_bearing_key(value.trim())
        });
        if names_secret
            && (secret_value(element_text, false)
                || attrs.iter().any(|(attr, value)| {
                    matches!(
                        normalized_secret_key(attr).as_str(),
                        "value" | "content" | "text" | "data"
                    ) && secret_value(value, false)
                }))
        {
            return true;
        }
    }
    false
}

fn value_carries_secret(value: &str) -> bool {
    // Judge both spellings, as the full stub does:
    // decoding reads encoded forms back, but it also
    // rewrites plain text that merely looks encoded,
    // and the rewrite must not hide a secret the plain
    // spelling carries.
    let decoded = decoded_secret_text(value);
    if secret_form_carries_secret(&decoded) {
        return true;
    }
    let folded = fold_secret_spelling(value);
    folded != decoded && secret_form_carries_secret(&folded)
}

fn secret_form_carries_secret(text: &str) -> bool {
    if xml_carries_secret(text) {
        return true;
    }
    let decoded = text.to_string();
    let lower = decoded.to_ascii_lowercase();
    // A PEM private-key block is a credential with no
    // assignment around it, and well-known token prefixes
    // are credentials wherever they sit in the text.
    if lower.contains("-----begin ")
        && lower.contains("private key")
    {
        return true;
    }
    if lower.contains("age-secret-key-1") {
        return true;
    }
    for prefix in [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
        "xoxe-", "xapp-", "sk-ant-", "sk-proj-", "dop_v1_",
        "pypi-", "npm_", "hf_", "r8_", "ya29.", "sk_live_",
        "sk_test_", "rk_live_", "rk_test_", "whsec_", "sg.",
        "shpat_", "shpca_", "shppa_", "shpss_", "sq0atp-",
        "sq0csp-", "gsk_", "pplx-", "1//0",
    ] {
        for (at, _) in lower.match_indices(prefix) {
            let rest = &lower[at + prefix.len()..];
            if rest
                .chars()
                .take(8)
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .count()
                >= 8
            {
                return true;
            }
        }
    }
    // A bare provider secret key (`sk-` plus a long
    // body) and a JSON web token are credentials with
    // no assignment around them.
    for (at, _) in lower.match_indices("sk-") {
        let rest = &lower[at + 3..];
        if rest
            .chars()
            .take(20)
            .filter(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
            })
            .count()
            >= 20
        {
            return true;
        }
    }
    for (at, _) in decoded.match_indices("ey") {
        if at > 0 && decoded.as_bytes()[at - 1].is_ascii_alphanumeric() { continue; }
        let mut parts = decoded[at..].splitn(3, '.');
        let segment = |p: &str| p.len() >= 8 && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        let shaped = parts.next().is_some_and(segment) && parts.next().is_some_and(segment) && parts.next().is_some_and(|p| p.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).count() >= 8);
        if shaped {
            return true;
        }
    }
    for marker in ["AKIA", "ASIA", "ABIA", "ACCA"] {
        for (at, _) in decoded.match_indices(marker) {
            let rest = &decoded[at + 4..];
            if rest.len() >= 16
                && rest.as_bytes()[..16].iter().all(|b| {
                    b.is_ascii_uppercase() || b.is_ascii_digit()
                })
            {
                return true;
            }
        }
    }
    for (at, _) in decoded.match_indices("AIza") {
        let rest = &decoded[at + 4..];
        if rest.len() >= 31
            && rest.as_bytes()[..31].iter().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
            })
        {
            return true;
        }
    }
    // A Twilio API key sid: SK plus thirty-two hex
    // digits, standing as its own word.
    for (at, _) in decoded.match_indices("SK") {
        let rest = &decoded[at + 2..];
        let boundary = at == 0
            || !decoded.as_bytes()[at - 1].is_ascii_alphanumeric();
        if boundary
            && rest.len() >= 32
            && rest.as_bytes()[..32]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    for (at, _) in lower.match_indices("://") {
        let rest = &lower[at + 3..];
        let url = rest
            .split([' ', '\t', '"', '\'', '<', '>'])
            .next()
            .unwrap_or("");
        let authority = url.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if let Some((_, password)) = userinfo.split_once(':') {
                if !password.is_empty() {
                    return true;
                }
            } else if (userinfo.len() >= 20
                && userinfo.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '_' | '.')
                }))
                || secret_bearing_key(userinfo)
                || ["token","secret","password","passwd","privatekey","apikey","accesskey","secretkey","authkey","masterkey","sessionkey","signingkey","encryptionkey"]
                    .iter()
                    .any(|word| userinfo.contains(word))
                || (userinfo.len() >= 16
                    && userinfo.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'_' | b'~' | b'-' | b'%')
                    })
                    && userinfo.bytes().any(|b| b.is_ascii_digit())
                    && userinfo
                        .bytes()
                        .any(|b| b.is_ascii_alphabetic()))
            {
                return true;
            }
        }
        for part in url.split(['?', '#', '&', ';']) {
            if let Some((key, param)) = part.split_once('=') {
                let key = key
                    .rsplit(['/', '?', '#', '&', ';'])
                    .next()
                    .unwrap_or(key);
                if !param.is_empty()
                    && (secret_bearing_key(key)
                        || matches!(
                            normalized_secret_key(key).as_str(),
                            "key" | "code" | "x_amz_signature"
                                | "x_goog_signature" | "signature"
                                | "sig" | "auth" | "token"
                        ))
                {
                    return true;
                }
            }
        }
    }
    for name in ["key", "sig", "auth", "session", "cookie"] {
        for marker in ['?', '&', '#', ';'] {
            let pattern = format!("{marker}{name}=");
            for (at, _) in lower.match_indices(&pattern) {
                let value = &lower[at + pattern.len()..];
                if value
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    return true;
                }
            }
        }
    }
    for scheme in ["bearer", "basic"] {
        for (at, _) in lower.match_indices(scheme) {
            let rest = &lower[at + scheme.len()..];
            let mut chars = rest.chars();
            let Some(sep) = chars.next() else { continue };
            if !matches!(sep, ' ' | '\t' | ':') {
                continue;
            }
            let value = chars.as_str().trim_start();
            if value
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                return true;
            }
        }
    }
    // Password switches and credential assignments.
    let bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'_' | b'-'))
        {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric()
                || matches!(bytes[i], b'_' | b'-' | b'.'))
        {
            i += 1;
        }
        let word = &decoded[start..i];
        let word_lower = word.to_ascii_lowercase();
        // A `-p` segment inside a path (`C:\my-project`)
        // is a folder name, not a password switch; a
        // `-hp` segment or a switch-position `-p` counts.
        let prev = decoded[..start].chars().last();
        let switch_position = prev.is_none_or(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '[' | '(' | '{' | '=' | ':'
                        | ';' | ',' | '|'
                )
        });
        if (word_lower.starts_with("-hp") && word.len() > 3)
            || (switch_position
                && word_lower.starts_with("-p")
                && !word_lower.starts_with("-pm")
                && word.len() > 2)
        {
            return true;
        }
        // The spaced form (`-p <value>`, `-hp <value>`)
        // carries its password in the next word.
        if switch_position
            && matches!(word_lower.as_str(), "-p" | "-hp")
            && decoded[i..]
                .split_whitespace()
                .next()
                .is_some_and(|next| !next.starts_with('-'))
        {
            return true;
        }
        if !secret_bearing_key(word.trim_start_matches('-')) {
            continue;
        }
        let long_option = word.starts_with("--");
        let mut j = i;
        while j < bytes.len()
            && matches!(
                bytes[j],
                b' ' | b'\t' | b'"' | b'\'' | b']' | b'}' | b'['
            )
        {
            j += 1;
        }
        let assigned = if j < bytes.len()
            && matches!(bytes[j], b'=' | b':')
        {
            j += 1;
            if bytes[j - 1] == b'='
                && j < bytes.len()
                && bytes[j] == b'>'
            {
                j += 1;
            }
            true
        } else {
            long_option && j > i
        };
        if !assigned {
            continue;
        }
        while j < bytes.len()
            && matches!(bytes[j], b' ' | b'\t' | b'"' | b'\'')
        {
            j += 1;
        }
        let value_start = j;
        while j < bytes.len()
            && !matches!(
                bytes[j],
                b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\''
                    | b';' | b',' | b']' | b'}' | b'#' | b'|'
            )
        {
            j += 1;
        }
        let assigned_value =
            decoded[value_start..j].to_ascii_lowercase();
        if !assigned_value.is_empty()
            && !matches!(
                assigned_value.as_str(),
                "true" | "false" | "1" | "0" | "yes" | "no"
                    | "on" | "off" | "none" | "null" | "default"
            )
        {
            return true;
        }
    }
    false
}

/// A settings key in the form the secret check judges:
/// camelCase and acronym boundaries become separators,
/// hyphens become underscores, lower-case throughout.
fn normalized_secret_key(key: &str) -> String {
    let folded = fold_secret_spelling(key);
    let chars: Vec<char> = folded.chars().collect();
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        if matches!(c, '-' | '.' | '/') {
            out.push('_');
            continue;
        }
        if c.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower)
            {
                out.push('_');
            }
        }
        // A digit standing in for a letter inside a word
        // (`passw0rd`, `t0ken`) spells that letter; a
        // trailing digit is a numbering suffix and stays.
        let leet = if c.is_ascii_digit()
            && i > 0
            && chars[i - 1].is_ascii_alphabetic()
            && chars
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_alphabetic())
        {
            match c {
                '0' => Some('o'),
                '1' => Some('i'),
                '3' => Some('e'),
                '4' => Some('a'),
                '5' => Some('s'),
                '7' => Some('t'),
                _ => None,
            }
        } else {
            None
        };
        out.push(leet.unwrap_or_else(|| c.to_ascii_lowercase()));
    }
    out
}

fn secret_bearing_key(key: &str) -> bool {
    let normalized = normalized_secret_key(key);
    // Numbered, plural, and value-suffixed spellings name
    // the same credential: password1, passwords, and
    // master_password_value are judged as their base key,
    // in any combination (password_values2, tokens_value).
    let mut base = normalized.as_str();
    loop {
        let trimmed =
            base.trim_end_matches(|c: char| c.is_ascii_digit());
        let trimmed = trimmed
            .strip_suffix("_values")
            .or_else(|| trimmed.strip_suffix("_value"))
            .or_else(|| trimmed.strip_suffix("values"))
            .or_else(|| trimmed.strip_suffix("value"))
            .unwrap_or(trimmed);
        if trimmed == base {
            break;
        }
        base = trimmed;
    }
    if secret_bearing_key_exact(base)
        || base
            .strip_suffix('s')
            .is_some_and(secret_bearing_key_exact)
    {
        return true;
    }
    // Separator-free spelling (`accesstoken`,
    // `clientsecret`, `masterpassword`) names the same
    // credential: judge the fused form against the fused
    // exact names and long fused suffixes. Short suffixes
    // stay out, so ordinary words ending in them
    // (`compat`, `secretary`, `tokenizer`) stay plain.
    let fused: String = base.chars().filter(|c| *c != '_').collect();
    let fused = fused.strip_suffix('s').unwrap_or(&fused);
    secret_bearing_key_exact(fused)
        || [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "apikey",
            "secret",
            "token",
            "privatekey",
            "credential",
            "accesskey",
            "sessionkey",
            "encryptionkey",
            "signingkey",
            "masterkey",
            "secretkey",
            "authkey",
            "cookie",
            "sessionid",
            "authorization",
            "signature",
            "licensekey",
            "sshkey",
            "recoverycode",
            "backupcode",
            "verificationcode",
            "securitycode",
            "activationcode",
            "creditcard",
            "cardnumber",
            "bankaccount",
            "routingnumber",
            "seedphrase",
            "connectionstring",
            "databaseurl",
            "redisurl",
            "amqpurl",
            "mongodburi",
            "webhook",
            "keypair",
            "keystore",
            "keyfile",
        ]
        .iter()
        .any(|suffix| fused.len() >= suffix.len() && fused.ends_with(suffix))
}

fn secret_bearing_key_exact(key: &str) -> bool {
    matches!(
        key,
        "password" | "passwd" | "passphrase" | "passcode"
            | "pwd" | "pass" | "api_key" | "apikey" | "secret"
            | "token" | "access_token" | "auth_token"
            | "private_key" | "credential" | "credentials"
            | "auth" | "authorization" | "otp" | "pin"
            | "mnemonic" | "seed_phrase" | "access_key"
            | "secret_access_key" | "session_key"
            | "encryption_key" | "signing_key" | "master_key"
            | "secret_key" | "auth_key" | "cookie" | "cookies"
            | "set_cookie" | "session_cookie" | "signature"
            | "sig" | "client_secret" | "refresh_token"
            | "id_token" | "session_id" | "sessionid"
            | "cookie_value" | "token_value" | "bearer"
            | "session" | "pat" | "hmac" | "jwt" | "dsn"
            | "connection_string" | "database_url"
            | "redis_url" | "amqp_url" | "mongodb_uri"
            | "webhook" | "webhook_url" | "key_pair"
            | "keypair" | "keystore" | "key_file"
            | "license_key" | "ssh_key" | "aes_key"
            | "rsa_key" | "product_key" | "activation_key"
            | "recovery_key" | "backup_key" | "client_key"
            | "cert_key" | "salt" | "recovery_code"
            | "backup_code" | "verification_code"
            | "security_code" | "activation_code"
            | "credit_card" | "card_number" | "bank_account"
            | "routing_number" | "password_hash"
            | "passwd_hash" | "secret_value"
            | "credential_value" | "api_key_value"
    ) || [
        "_password", "_passwd", "_passphrase", "_passcode",
        "_pwd", "_api_key", "_secret", "_token",
        "_private_key", "_credential", "_auth", "_otp",
        "_pin", "_access_key", "_session_key",
        "_encryption_key", "_signing_key", "_master_key",
        "_cookie", "_session", "_session_id", "_pat",
        "_hmac", "_bearer", "_jwt", "_dsn", "_salt",
        "_authorization", "_signature", "_license_key",
        "_ssh_key", "_secret_key", "_auth_key", "_key_pair",
        "_keystore", "_key_file", "_recovery_code",
        "_backup_code", "_verification_code",
        "_security_code", "_activation_code", "_credit_card",
        "_card_number", "_bank_account", "_routing_number",
        "_connection_string", "_database_url", "_redis_url",
        "_amqp_url", "_mongodb_uri", "_webhook",
        "_webhook_url",
    ]
    .iter()
    .any(|suffix| key.ends_with(suffix))
}

/// True when `value` is a credential this process holds,
/// whatever name it was read through: an alias variable
/// carrying the same password, master password, or saved
/// password is the same secret, under any spelling of
/// the carrier name. Containment runs both ways: a value
/// embedding the credential, and a value that is the
/// credential embedded in a carrier string such as an
/// ini switch list, are both the secret.
fn held_in_text(value: &str, held: &str) -> bool {
    if held.is_empty() || value.is_empty() {
        return false;
    }
    let decoded = decoded_secret_text(value);
    if value == held || decoded == held {
        return true;
    }
    if held.len() >= 4
        && (value.contains(held) || decoded.contains(held))
    {
        return true;
    }
    [value, decoded.as_str()].iter().any(|form| {
        form.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | ':' | ';' | ',' | '=' | '"'
                        | '\'' | '[' | ']' | '(' | ')' | '{'
                        | '}' | '<' | '>' | '|' | '#' | '?'
                        | '&' | '@'
                )
        })
        .any(|part| {
            part == held || part.trim_matches(['.', '-', '_']) == held
        })
    })
}

/// Credential carriers this stub takes out of the
/// environment at startup, under every spelling: the
/// archive, master, saved, and new master passwords,
/// and the ini switch string that may embed one.
const CARRIER_ENV_VARS: &[&str] = &[
    "RUSTAR_PASSWORD",
    "RUSTAR_MASTER_PASSWORD",
    "RUSTAR_NEW_MASTER_PASSWORD",
    "RUSTAR_SAVED_PASSWORD",
    "RARINISWITCHES",
];

/// Carrier values taken into memory by
/// `take_carrier_env`, so alias checks keep judging
/// against them after they leave the environment.
static HELD_CARRIER_VALUES: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

/// Move every credential carrier, under any spelling,
/// out of the environment into memory. A carrier left
/// in place would sit in plain form through extraction,
/// an elevation prompt, and every child launch that
/// inherits the environment implicitly; held in memory
/// it still judges alias variables and script
/// expansions, and reaches no child at all.
fn take_carrier_env() {
    let mut captured: Vec<String> = Vec::new();
    for canonical in CARRIER_ENV_VARS {
        for (key, value) in carrier_env_entries(canonical) {
            let value = value.to_string_lossy().into_owned();
            if *canonical == "RARINISWITCHES" {
                captured.extend(ini_password_values(&value));
            }
            if !value.is_empty() {
                captured.push(value);
            }
            env::remove_var(key);
        }
    }
    if let Ok(mut held) = HELD_CARRIER_VALUES.lock() {
        held.extend(captured);
    }
}

/// Password values inside an ini switch string, in
/// attached or spaced form.
fn ini_password_values(ini: &str) -> Vec<String> {
    let mut values = Vec::new();
    let tokens: Vec<&str> = ini.split_whitespace().collect();
    for (index, token) in tokens.iter().enumerate() {
        let attached = token
            .strip_prefix("-hp")
            .map(|pw| pw.strip_prefix('=').unwrap_or(pw))
            .filter(|pw| !pw.is_empty())
            .or_else(|| {
                (!token.starts_with("-pm"))
                    .then(|| token.strip_prefix("-p"))
                    .flatten()
                    .map(|pw| pw.strip_prefix('=').unwrap_or(pw))
                    .filter(|pw| !pw.is_empty())
            });
        let spaced = matches!(*token, "-p" | "-hp")
            .then(|| tokens.get(index + 1))
            .flatten()
            .filter(|next| !next.starts_with('-'))
            .copied();
        if let Some(secret) = attached.or(spaced) {
            values.push(secret.to_string());
        }
    }
    values
}

fn value_is_credential(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value_carries_secret(value) {
        return true;
    }
    // Held credentials: the values taken into memory at
    // startup, plus any carrier still in the environment
    // under any spelling, and any password switch inside
    // the ini switch string in attached or spaced form.
    let mut held_values: Vec<String> = HELD_CARRIER_VALUES
        .lock()
        .map(|held| held.clone())
        .unwrap_or_default();
    for (key, held) in env::vars_os() {
        let normalized =
            normalized_carrier_name(&key.to_string_lossy());
        if ![
            "RUSTARPASSWORD",
            "RUSTARMASTERPASSWORD",
            "RUSTARNEWMASTERPASSWORD",
            "RUSTARSAVEDPASSWORD",
            "RARINISWITCHES",
        ]
        .contains(&normalized.as_str())
        {
            continue;
        }
        let held = held.to_string_lossy().into_owned();
        if normalized == "RARINISWITCHES" {
            held_values.extend(ini_password_values(&held));
        }
        if !held.is_empty() {
            held_values.push(held);
        }
    }
    held_values.iter().any(|held| {
        held_in_text(value, held)
            || (value.len() >= 4 && held.contains(value))
    })
}

/// Mask a script literal for the console or an error:
/// the script text can itself embed a credential, and
/// neither the console nor a log may carry it.
fn mask_secret_text(text: &str) -> String {
    if value_is_credential(text) {
        "***".to_string()
    } else {
        text.to_string()
    }
}

/// Ambient form of the shared judgment, for the Setup
/// child-environment scrub: Setup is archive-authored
/// code and must not inherit the user's ambient secrets
/// along with the ordinary environment.
fn env_name_is_secret(name: &str) -> bool {
    secret_env_name(name)
}

fn expand_vars(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                let found = if var_is_secret(name) {
                    Err(env::VarError::NotPresent)
                } else {
                    env::var(name)
                        .or_else(|_| env::var(name.to_ascii_uppercase()))
                };
                match found {
                    Ok(v) if !value_is_credential(&v) => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

struct Entry {
    name: String,
    method: u16,
    flags: u16,
    crc: u32,
    comp: u64,
    uncomp: u64,
    local_off: u64,
    mode: u32,
    cd_zip64: bool,
}

/// Length of a data descriptor repeating the central CRC and
/// sizes, or None when the bytes do not match. The size width
/// follows the entry's ZIP64 state exactly: accepting either
/// width would let this stub and a ZIP64 reader disagree
/// about where the descriptor ends.
fn descriptor_len(
    peek: &[u8],
    crc: u32,
    comp: u64,
    uncomp: u64,
    zip64: bool,
) -> Option<usize> {
    let (body, sig) = if peek.starts_with(b"PK\x07\x08") {
        (&peek[4..], 4usize)
    } else {
        (peek, 0usize)
    };
    if zip64 {
        (body.len() >= 20
            && u32le(body, 0) == crc
            && u64::from_le_bytes(body[4..12].try_into().unwrap()) == comp
            && u64::from_le_bytes(body[12..20].try_into().unwrap()) == uncomp)
            .then_some(sig + 20)
    } else {
        (body.len() >= 12
            && u32le(body, 0) == crc
            && u32le(body, 4) as u64 == comp
            && u32le(body, 8) as u64 == uncomp)
            .then_some(sig + 12)
    }
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Locate the appended ZIP: scan the tail for the End Of Central
/// Directory record; the stub length is whatever precedes the
/// payload. Returns (entries, comment, payload offset).
fn read_payload(exe: &Path) -> io::Result<(Vec<Entry>, String, u64)> {
    let mut f = File::open(exe)?;
    let len = f.metadata()?.len();
    let tail_len = len.min(65_557 + 22);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let mut eocd = None;
    for i in (0..tail.len().saturating_sub(21)).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(&tail, i + 20) as usize;
            if i + 22 + comment_len == tail.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let i = eocd.ok_or_else(|| {
        bad("no ZIP payload found in this file (damaged or trailing data after the payload)")
    })?;
    // The footer must agree with itself exactly: single disk,
    // both entry counts equal, and the central directory
    // ending where the footer begins. A damaged footer is
    // refused here, before any prompt, extraction, or Setup,
    // never read as a shorter payload that still runs Setup.
    if u16le(&tail, i + 4) != 0
        || u16le(&tail, i + 6) != 0
        || u16le(&tail, i + 8) != u16le(&tail, i + 10)
    {
        return Err(bad("corrupt ZIP payload (footer)"));
    }
    let total = u16le(&tail, i + 10) as usize;
    let cd_size = u32le(&tail, i + 12) as u64;
    let cd_off = u32le(&tail, i + 16) as u64;
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // The creator never chooses this stub for ZIP64-sized
        // payloads; refuse clearly instead of misreading.
        return Err(bad(
            "ZIP64 SFX payload needs the full RustRAR to extract",
        ));
    }
    if total as u64 > cd_size / 47 + 1 && !(total == 0 && cd_size == 0) {
        return Err(bad("corrupt ZIP payload (footer entry count)"));
    }
    // The script comment is text this stub acts on; a lossy
    // decode could mangle a command into a different one.
    let comment = String::from_utf8(tail[i + 22..].to_vec())
        .map_err(|_| bad("SFX script comment is not valid UTF-8"))?;
    let eocd_pos = len - tail_len + i as u64;
    let shift = eocd_pos
        .checked_sub(cd_size)
        .and_then(|n| n.checked_sub(cd_off))
        .ok_or_else(|| bad("corrupt ZIP payload (central directory)"))?;
    f.seek(SeekFrom::Start(cd_off + shift))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd)?;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < cd.len() {
        if entries.len() >= total || pos + 46 > cd.len() {
            return Err(bad("corrupt ZIP payload (central directory count)"));
        }
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            return Err(bad("corrupt ZIP payload (central directory entry)"));
        }
        let flags = u16le(&cd, pos + 8);
        let method = u16le(&cd, pos + 10);
        let crc = u32le(&cd, pos + 16);
        let mut comp = u32le(&cd, pos + 20) as u64;
        let mut uncomp = u32le(&cd, pos + 24) as u64;
        let name_len = u16le(&cd, pos + 28) as usize;
        let extra_len = u16le(&cd, pos + 30) as usize;
        let entry_comment_len = u16le(&cd, pos + 32) as usize;
        // Single-disk only, like the footer: a disk-start
        // naming another disk (or the ZIP64 sentinel with
        // no field carrying the real disk, checked below)
        // is damage, not a value to ignore.
        let disk_start = u16le(&cd, pos + 34);
        if disk_start != 0 && disk_start != 0xFFFF {
            return Err(bad("corrupt ZIP payload (multi-disk entry)"));
        }
        let mode = u32le(&cd, pos + 38) >> 16;
        let mut local_off = u32le(&cd, pos + 42) as u64;
        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let end = extra_start + extra_len + entry_comment_len;
        if end > cd.len() {
            return Err(bad("corrupt ZIP payload (truncated entry)"));
        }
        // ZIP64 extra field carries the real values for any
        // 0xFFFFFFFF field, in uncomp/comp/offset order. An
        // extra field that overruns its record, or a ZIP64
        // field too short for the sentinel values it must
        // carry, is damage, not a value to guess at.
        let extra = &cd[extra_start..extra_start + extra_len];
        let mut ep = 0usize;
        let mut zip64_seen = false;
        while ep < extra.len() {
            if ep + 4 > extra.len() {
                return Err(bad("corrupt ZIP payload (extra field)"));
            }
            let tag = u16le(extra, ep);
            let size = u16le(extra, ep + 2) as usize;
            if ep + 4 + size > extra.len() {
                return Err(bad("corrupt ZIP payload (extra field)"));
            }
            let body = &extra[ep + 4..ep + 4 + size];
            if tag == 0x0001 {
                // A second ZIP64 field is ambiguous: which
                // copy carries the sizes depends on the
                // reader, so it is damage, never last-wins.
                if zip64_seen {
                    return Err(bad("corrupt ZIP payload (duplicate ZIP64 extra field)"));
                }
                zip64_seen = true;
                if body.is_empty()
                    || body.len() > 28
                    || (body.len() % 8 != 0 && body.len() % 8 != 4)
                    || (body.len() == 4 && disk_start != 0xFFFF)
                {
                    return Err(bad("corrupt ZIP payload (ZIP64 extra field)"));
                }
                // A trailing four bytes are the disk number;
                // only disk zero is a single-file payload,
                // and a sentinel disk-start without one has
                // no disk number at all.
                if body.len() % 8 == 4 {
                    if u32le(body, body.len() - 4) != 0 {
                        return Err(bad("corrupt ZIP payload (multi-disk entry)"));
                    }
                } else if disk_start == 0xFFFF {
                    return Err(bad("corrupt ZIP payload (multi-disk entry)"));
                }
                let mut bp = 0usize;
                let mut take = |bp: &mut usize| -> io::Result<u64> {
                    if *bp + 8 <= body.len() {
                        let v = u64::from_le_bytes(
                            body[*bp..*bp + 8].try_into().unwrap(),
                        );
                        *bp += 8;
                        Ok(v)
                    } else {
                        Err(bad("corrupt ZIP payload (ZIP64 extra field)"))
                    }
                };
                // Sentinel fields consume values first, in
                // spec order; values beyond those slots are
                // stale copies of the remaining fields and
                // must agree with them, or a reader that
                // trusts the extra field sees other sizes.
                let fields = [
                    uncomp == 0xFFFF_FFFF,
                    comp == 0xFFFF_FFFF,
                    local_off == 0xFFFF_FFFF,
                ];
                let mut order: Vec<usize> = (0..3).filter(|&i| fields[i]).collect();
                order.extend((0..3).filter(|&i| !fields[i]));
                let mut resolved = [uncomp, comp, local_off];
                for &field in &order {
                    if bp + 8 > body.len() {
                        if fields[field] {
                            return Err(bad("corrupt ZIP payload (ZIP64 extra field)"));
                        }
                        break;
                    }
                    let value = take(&mut bp)?;
                    if fields[field] {
                        resolved[field] = value;
                    } else if resolved[field] != value {
                        return Err(bad("corrupt ZIP payload (stale ZIP64 extra values)"));
                    }
                }
                [uncomp, comp, local_off] = resolved;
            }
            ep += 4 + size;
        }
        if disk_start == 0xFFFF && !zip64_seen {
            return Err(bad("corrupt ZIP payload (multi-disk entry)"));
        }
        // Names this stub cannot decode exactly belong to
        // the full stub; a lossy name could extract to a
        // different path than the payload declares.
        let name_bytes = &cd[name_start..name_start + name_len];
        if name_bytes.is_empty() || name_bytes.contains(&0) {
            return Err(bad("corrupt ZIP payload (entry name)"));
        }
        let name = if flags & 0x800 != 0 || name_bytes.iter().all(|b| b.is_ascii()) {
            String::from_utf8(name_bytes.to_vec())
                .map_err(|_| bad("corrupt ZIP payload (entry name)"))?
        } else {
            return Err(bad(
                "SFX payload with non-UTF-8 names needs the full RustRAR to extract",
            ));
        };
        // The entry data must sit inside the payload, before
        // the central directory, never overlapping the footer.
        if local_off >= cd_off && !(total == 0) {
            return Err(bad("corrupt ZIP payload (entry offset)"));
        }
        entries.push(Entry {
            name: name.replace('\\', "/"),
            method,
            flags,
            crc,
            comp,
            uncomp,
            local_off,
            mode,
            cd_zip64: zip64_seen,
        });
        pos = end;
    }
    if entries.len() != total || pos != cd.len() {
        return Err(bad("corrupt ZIP payload (central directory count)"));
    }
    // Cross-check every local header against its central
    // record before anything extracts: a damaged local
    // header must fail the whole payload, not extract the
    // entries before it and then run Setup on a partial set.
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    for entry in &entries {
        f.seek(SeekFrom::Start(shift + entry.local_off))?;
        let mut head = [0u8; 30];
        f.read_exact(&mut head)
            .map_err(|_| bad("corrupt ZIP payload (local header)"))?;
        if &head[0..4] != b"PK\x03\x04"
            || u16le(&head, 6) != entry.flags
            || u16le(&head, 8) != entry.method
        {
            return Err(bad("corrupt ZIP payload (local header)"));
        }
        // Bit 3 (data descriptor): local CRC/sizes may be zero
        // placeholders, but a nonzero local value must agree
        // with the central record (or be the ZIP64 sentinel).
        let bit3 = entry.flags & 0x08 != 0;
        let local_ok = |value: u64, central: u64| {
            value == central
                || value == 0xFFFF_FFFF
                || (bit3 && value == 0)
        };
        if !(if bit3 {
            u32le(&head, 14) == 0 || u32le(&head, 14) == entry.crc
        } else {
            u32le(&head, 14) == entry.crc
        }) || !local_ok(u32le(&head, 18) as u64, entry.comp)
            || !local_ok(u32le(&head, 22) as u64, entry.uncomp)
        {
            return Err(bad("corrupt ZIP payload (local header)"));
        }
        let lname_len = u16le(&head, 26) as u64;
        let lextra_len = u16le(&head, 28) as u64;
        let data_end = entry
            .local_off
            .checked_add(30 + lname_len + lextra_len)
            .and_then(|n| n.checked_add(entry.comp))
            .ok_or_else(|| bad("corrupt ZIP payload (entry offset)"))?;
        if data_end > cd_off {
            return Err(bad("corrupt ZIP payload (entry offset)"));
        }
        let mut lname = vec![0u8; lname_len as usize];
        f.read_exact(&mut lname)
            .map_err(|_| bad("corrupt ZIP payload (local header)"))?;
        let lname: Vec<u8> = lname
            .iter()
            .map(|&b| if b == b'\\' { b'/' } else { b })
            .collect();
        if lname != entry.name.as_bytes() {
            return Err(bad("corrupt ZIP payload (local header name)"));
        }
        // Local extra fields are validated for every entry:
        // a duplicate or malformed ZIP64 field is ambiguous
        // however the entry is stored.
        {
            let mut lextra = vec![0u8; lextra_len as usize];
            f.read_exact(&mut lextra)
                .map_err(|_| bad("corrupt ZIP payload (local header)"))?;
            let mut local_zip64 = false;
            let mut ep = 0usize;
            while ep < lextra.len() {
                if ep + 4 > lextra.len() {
                    return Err(bad("corrupt ZIP payload (extra field)"));
                }
                let tag = u16le(&lextra, ep);
                let size = u16le(&lextra, ep + 2) as usize;
                if ep + 4 + size > lextra.len() {
                    return Err(bad("corrupt ZIP payload (extra field)"));
                }
                if tag == 0x0001 {
                    if local_zip64 {
                        return Err(bad("corrupt ZIP payload (duplicate ZIP64 extra field)"));
                    }
                    local_zip64 = true;
                    let body = &lextra[ep + 4..ep + 4 + size];
                    if body.is_empty()
                        || body.len() > 28
                        || (body.len() % 8 != 0 && body.len() % 8 != 4)
                        || (body.len() % 8 == 4 && u32le(body, body.len() - 4) != 0)
                    {
                        return Err(bad("corrupt ZIP payload (ZIP64 extra field)"));
                    }
                    // Local ZIP64 values are positional
                    // (uncomp, comp, then offset copies some
                    // writers add) and must agree with the
                    // central record, as in the full reader:
                    // a reader trusting the local header must
                    // not see other sizes. Under bit 3 a zero
                    // is a placeholder the descriptor fills
                    // in. A body holding only a disk number
                    // carries no sizes at all.
                    let values: Vec<u64> = body
                        .chunks_exact(8)
                        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                        .collect();
                    if values.is_empty() || values.len() > 3 {
                        return Err(bad("corrupt ZIP payload (ZIP64 extra field)"));
                    }
                    let expect: &[u64] = if values.len() == 1
                        && u32le(&head, 22) != 0xFFFF_FFFF
                        && u32le(&head, 18) == 0xFFFF_FFFF
                    {
                        &[entry.comp]
                    } else {
                        &[entry.uncomp, entry.comp, entry.local_off]
                    };
                    for (value, &want) in values.iter().zip(expect.iter()) {
                        if *value != want && !(bit3 && *value == 0) {
                            return Err(bad(
                                "corrupt ZIP payload (local ZIP64 sizes differ from central directory)",
                            ));
                        }
                    }
                    // A sentinel local size needs the values
                    // that carry it, descriptor or not.
                    let sentinel_fields = [u32le(&head, 22), u32le(&head, 18)]
                        .iter()
                        .filter(|&&v| v == 0xFFFF_FFFF)
                        .count();
                    if !bit3 && values.len() < sentinel_fields {
                        return Err(bad("corrupt ZIP payload (ZIP64 extra field)"));
                    }
                }
                ep += 4 + size;
            }
            if !bit3
                && !local_zip64
                && (u32le(&head, 18) == 0xFFFF_FFFF
                    || u32le(&head, 22) == 0xFFFF_FFFF)
            {
                return Err(bad(
                    "corrupt ZIP payload (sentinel size without a ZIP64 extra field)",
                ));
            }
            // The descriptor after the data must repeat the
            // central CRC/sizes at the ZIP64 width the
            // entry's state dictates, and sit before the
            // central directory. Ignoring it would extract
            // a payload whose descriptor disagrees with its
            // directory, and a descriptor of the other width
            // is where two readers disagree about the next
            // record.
            let mut rec_end = data_end;
            if bit3 {
                let zip64 = u32le(&head, 18) == 0xFFFF_FFFF
                    || u32le(&head, 22) == 0xFFFF_FFFF
                    || local_zip64
                    || entry.cd_zip64
                    || entry.comp >= 0xFFFF_FFFF
                    || entry.uncomp >= 0xFFFF_FFFF;
                let mut peek = [0u8; 24];
                f.seek(SeekFrom::Start(shift + data_end))?;
                let got = f.read(&mut peek)?;
                let desc_len = descriptor_len(
                    &peek[..got],
                    entry.crc,
                    entry.comp,
                    entry.uncomp,
                    zip64,
                )
                .ok_or_else(|| {
                    bad("corrupt ZIP payload (data descriptor)")
                })?;
                rec_end = data_end + desc_len as u64;
                if rec_end > cd_off {
                    return Err(bad(
                        "corrupt ZIP payload (data descriptor)",
                    ));
                }
            } else if data_end < cd_off {
                // No bit 3, yet a descriptor repeating this
                // entry's CRC and sizes sits right after its
                // data, at either width: readers disagree
                // about where the next record begins.
                let mut peek = [0u8; 24];
                f.seek(SeekFrom::Start(shift + data_end))?;
                let got = f.read(&mut peek)?;
                let stray = [false, true].iter().any(|&zip64| {
                    descriptor_len(
                        &peek[..got],
                        entry.crc,
                        entry.comp,
                        entry.uncomp,
                        zip64,
                    )
                    .is_some_and(|len| data_end + len as u64 <= cd_off)
                });
                if stray {
                    return Err(bad(
                        "corrupt ZIP payload (data descriptor without the descriptor flag)",
                    ));
                }
            }
            intervals.push((entry.local_off, rec_end));
        }
    }
    intervals.sort_unstable();
    if intervals.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(bad("corrupt ZIP payload (overlapping entries)"));
    }
    if entries.is_empty() && cd_off != 0 {
        return Err(bad("corrupt ZIP payload (gap before central directory)"));
    }
    Ok((entries, comment, shift))
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

struct Crc32(u32);
impl Crc32 {
    fn new() -> Self {
        Crc32(0xFFFF_FFFF)
    }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        self.0 = crc;
    }
    fn finish(&self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

fn safe_join(dest: &Path, name: &str) -> Option<PathBuf> {
    // The same component rules the full stub extracts by:
    // a colon is a drive/ADS separator, Windows-illegal
    // characters and reserved device names refuse, and a
    // trailing dot or space would land on a different
    // file than the entry names. The creator never picks
    // this stub for such names, but a payload appended to
    // it by hand must not extract them either.
    // Backslash traversal refuses on every platform,
    // even where the separator is a literal character:
    // the same payload must not extract differently
    // depending on which stub runs it.
    if name.starts_with('\\')
        || name.split('\\').any(|part| part == "..")
    {
        return None;
    }
    let mut out = dest.to_path_buf();
    let mut any = false;
    for part in Path::new(name).components() {
        match part {
            Component::Normal(p) => {
                let text = p.to_string_lossy();
                if text
                    .chars()
                    .any(|c| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') || c.is_control())
                    || text.ends_with(['.', ' '])
                {
                    return None;
                }
                let stem = text
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(['.', ' '])
                    .to_uppercase();
                if matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                        | "COM0" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5"
                        | "COM6" | "COM7" | "COM8" | "COM9" | "LPT0" | "LPT1"
                        | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7"
                        | "LPT8" | "LPT9" | "COM\u{00b9}" | "COM\u{00b2}"
                        | "COM\u{00b3}" | "LPT\u{00b9}" | "LPT\u{00b2}"
                        | "LPT\u{00b3}"
                ) {
                    return None;
                }
                out.push(p);
                any = true;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    any.then_some(out)
}

/// True when an existing component of `target` under
/// `dest` is a symlink resolving outside the destination
/// (or nowhere): writing through it would extract outside
/// the folder the user chose.
#[cfg(test)]
fn symlink_escape(dest: &Path, target: &Path) -> bool {
    let Ok(dest_canon) = fs::canonicalize(dest) else {
        return false;
    };
    symlink_escape_cached(
        dest,
        &dest_canon,
        target,
        &mut std::collections::HashMap::new(),
    )
}

/// As `symlink_escape`, with the destination canonicalized
/// once and each component's verdict cached: many entries
/// under one folder otherwise re-canonicalize the same
/// components per entry.
fn symlink_escape_cached(
    dest: &Path,
    dest_canon: &Path,
    target: &Path,
    cache: &mut std::collections::HashMap<PathBuf, bool>,
) -> bool {
    let Ok(rel) = target.strip_prefix(dest) else {
        return true;
    };
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Some(&escape) = cache.get(&cur) {
            if escape {
                return true;
            }
            continue;
        }
        let mut escape = false;
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                match fs::canonicalize(&cur) {
                    Ok(resolved) if resolved.starts_with(dest_canon) => {}
                    _ => escape = true,
                }
            }
        }
        cache.insert(cur.clone(), escape);
        if escape {
            return true;
        }
    }
    false
}

fn extract(
    exe: &Path,
    entries: &[Entry],
    shift: u64,
    dest: &Path,
    overwrite: bool,
    progress: bool,
) -> io::Result<usize> {
    // Every entry is checked before any file is written, so
    // an entry this stub cannot honor fails the payload
    // whole instead of leaving a partial extraction behind.
    if fs::metadata(dest).is_ok_and(|m| !m.is_dir()) {
        return Err(bad("extraction destination is not a folder"));
    }
    let dest_canon = fs::canonicalize(dest).ok();
    let exe_canon = fs::canonicalize(exe).ok();
    let mut symlink_cache: std::collections::HashMap<PathBuf, bool> =
        std::collections::HashMap::new();
    // Target kinds by folded relative path: a file where
    // another entry needs a folder (or the reverse) cannot
    // extract whole, in either order, and must fail here
    // rather than midway with a partial set behind it.
    // Duplicate files keep the first-wins rule below.
    let mut kinds: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for entry in entries {
        if entry.flags & 1 != 0 {
            return Err(bad(
                "encrypted SFX payload needs the full RustRAR to extract",
            ));
        }
        if entry.mode & 0o170000 == 0o120000 {
            return Err(bad(
                "SFX payload with links needs the full RustRAR to extract",
            ));
        }
        if !matches!(entry.method, 0 | 8) {
            return Err(bad(&format!(
                "SFX payload method {} needs the full RustRAR to extract",
                entry.method
            )));
        }
        let Some(target) = safe_join(dest, &entry.name) else {
            return Err(bad(&format!("unsafe path in payload: {}", entry.name)));
        };
        if let Some(dest_canon) = &dest_canon {
            if symlink_escape_cached(
                dest,
                dest_canon,
                &target,
                &mut symlink_cache,
            ) {
                return Err(bad(&format!(
                    "refusing to extract {} through a symlink outside the destination",
                    entry.name
                )));
            }
        }
        // An entry landing on the running SFX file itself
        // is never extracted over it, whatever the
        // overwrite mode.
        if exe_canon.is_some()
            && fs::canonicalize(&target).ok() == exe_canon
        {
            return Err(bad(&format!(
                "entry {} would overwrite the running SFX archive; refusing to extract it",
                entry.name
            )));
        }
        let is_dir = entry.name.ends_with('/');
        let rel = target.strip_prefix(dest).unwrap_or(&target);
        let raw_parts: Vec<std::ffi::OsString> = rel
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        let parts: Vec<String> = raw_parts
            .iter()
            .map(|c| c.to_string_lossy().to_lowercase())
            .collect();
        let key = parts.join("/");
        if !is_dir && kinds.get(&key) == Some(&false) {
            continue; // duplicate file: first wins below
        }
        for depth in 1..parts.len() {
            let ancestor = parts[..depth].join("/");
            match kinds.get(&ancestor) {
                Some(false) => {
                    return Err(bad(&format!(
                        "corrupt ZIP payload (entry {} is below a file entry)",
                        entry.name
                    )));
                }
                Some(true) => {}
                None => {
                    kinds.insert(ancestor, true);
                }
            }
            let ancestor_path: PathBuf =
                dest.join(raw_parts[..depth].iter().collect::<PathBuf>());
            if fs::metadata(&ancestor_path)
                .is_ok_and(|m| !m.is_dir())
            {
                return Err(bad(&format!(
                    "cannot extract {}: {} is not a folder",
                    entry.name,
                    ancestor_path.display()
                )));
            }
        }
        match kinds.get(&key) {
            Some(&was_dir) if was_dir != is_dir => {
                return Err(bad(&format!(
                    "corrupt ZIP payload (entry {} collides with a {} entry)",
                    entry.name,
                    if was_dir { "folder" } else { "file" }
                )));
            }
            _ => {
                kinds.insert(key, is_dir);
            }
        }
        if is_dir {
            if fs::metadata(&target).is_ok_and(|m| !m.is_dir()) {
                return Err(bad(&format!(
                    "cannot extract {}: {} is not a folder",
                    entry.name,
                    target.display()
                )));
            }
        } else if overwrite
            && fs::metadata(&target).is_ok_and(|m| m.is_dir())
        {
            return Err(bad(&format!(
                "cannot extract {}: {} is a folder",
                entry.name,
                target.display()
            )));
        }
    }
    let mut skipped = 0usize;
    let mut seen: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // Canonical targets already extracted: a duplicate
    // spelled as a case or normalization variant is one
    // file on the filesystems that equate them, and the
    // name key alone would let it overwrite the first.
    let mut extracted: Vec<PathBuf> = Vec::new();
    let mut f = File::open(exe)?;
    for entry in entries {
        // First duplicate wins, later ones are skipped, the
        // same rule the full stub extracts by.
        if !entry.name.ends_with('/')
            && !seen.insert(entry.name.to_ascii_lowercase())
        {
            skipped += 1;
            continue;
        }
        let Some(target) = safe_join(dest, &entry.name) else {
            return Err(bad(&format!("unsafe path in payload: {}", entry.name)));
        };
        if entry.name.ends_with('/') {
            fs::create_dir_all(&target)?;
            continue;
        }
        if fs::canonicalize(&target)
            .is_ok_and(|canon| extracted.contains(&canon))
        {
            skipped += 1;
            continue;
        }
        if target.exists() && !overwrite {
            skipped += 1;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Local header: fixed 30 bytes + name + extra.
        f.seek(SeekFrom::Start(entry.local_off + shift))?;
        let mut head = [0u8; 30];
        f.read_exact(&mut head)?;
        if &head[0..4] != b"PK\x03\x04" {
            return Err(bad("corrupt ZIP payload (local header)"));
        }
        let skip = u16le(&head, 26) as u64 + u16le(&head, 28) as u64;
        f.seek(SeekFrom::Current(skip as i64))?;
        let mut packed = (&mut f).take(entry.comp);
        let mut out = io::BufWriter::new(File::create(&target)?);
        let mut crc = Crc32::new();
        let mut written = 0u64;
        let mut buf = [0u8; 65_536];
        let result = (|| -> io::Result<()> {
            let mut copy = |reader: &mut dyn Read| -> io::Result<()> {
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    crc.update(&buf[..n]);
                    out.write_all(&buf[..n])?;
                    written += n as u64;
                    if written > entry.uncomp {
                        return Err(bad(&format!(
                            "corrupt ZIP payload (entry size in {})",
                            entry.name
                        )));
                    }
                }
                Ok(())
            };
            match entry.method {
                0 => copy(&mut packed)?,
                8 => {
                    let mut decoder =
                        flate2::read::DeflateDecoder::new(&mut packed);
                    copy(&mut decoder)?;
                }
                other => {
                    return Err(bad(&format!(
                        "SFX payload method {other} needs the full RustRAR to extract"
                    )))
                }
            }
            out.flush()
        })();
        drop(out);
        if let Err(e) = result {
            // A failed entry leaves no partial file for a
            // later run (or Setup) to mistake for the real one.
            let _ = fs::remove_file(&target);
            return Err(e);
        }
        if written != entry.uncomp || crc.finish() != entry.crc {
            let _ = fs::remove_file(&target);
            return Err(bad(&format!("CRC error in {}", entry.name)));
        }
        if let Ok(canon) = fs::canonicalize(&target) {
            extracted.push(canon);
        }
        if progress {
            println!("{}", target.display());
        }
    }
    Ok(skipped)
}

fn temp_dir() -> io::Result<PathBuf> {
    let base = env::temp_dir();
    for n in 0..1000 {
        let dir = base.join(format!("rustrar-sfx-{}-{n}", std::process::id()));
        if fs::create_dir(&dir).is_ok() {
            return Ok(dir);
        }
    }
    Err(bad("cannot create a temporary folder for SFX TempMode"))
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            kind: u32,
        ) -> i32;
        fn SendMessageW(
            hwnd: *mut std::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
    }

    /// BFFM_INITIALIZED: preselect the scripted/default folder
    /// (lparam points at its wide path) so the picker opens
    /// where extraction would have gone anyway.
    extern "system" fn browse_callback(
        hwnd: *mut std::ffi::c_void,
        msg: u32,
        _lparam: isize,
        data: isize,
    ) -> i32 {
        if msg == 1 && data != 0 {
            // BFFM_SETSELECTIONW
            unsafe { SendMessageW(hwnd, 0x0467, 1, data) };
        }
        0
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHBrowseForFolderW(info: *mut BrowseInfo) -> *mut std::ffi::c_void;
        fn SHGetPathFromIDListW(
            pidl: *const std::ffi::c_void,
            path: *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut std::ffi::c_void);
        fn OleInitialize(reserved: *mut std::ffi::c_void) -> i32;
        fn OleUninitialize();
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
        fn GetExitCodeProcess(
            handle: *mut std::ffi::c_void,
            code: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process: *mut std::ffi::c_void,
            access: u32,
            token: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token: *mut std::ffi::c_void,
            class: u32,
            info: *mut u8,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
    }

    #[repr(C)]
    struct ShellExecuteInfo {
        cb_size: u32,
        mask: u32,
        hwnd: *mut std::ffi::c_void,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        inst_app: *mut std::ffi::c_void,
        id_list: *mut std::ffi::c_void,
        class: *const u16,
        class_key: *mut std::ffi::c_void,
        hot_key: u32,
        icon: *mut std::ffi::c_void,
        process: *mut std::ffi::c_void,
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
            // TOKEN_QUERY = 0x0008, TokenElevation = 20.
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
                return false;
            }
            let mut elevation: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                20,
                &mut elevation as *mut u32 as *mut u8,
                4,
                &mut ret_len,
            ) != 0;
            CloseHandle(token);
            ok && elevation != 0
        }
    }

    pub enum Elevation {
        /// The elevated copy ran; its exit code is ours.
        Ran(u32),
        /// The consent prompt was declined.
        Declined,
        Failed(String),
    }

    /// Relaunch this stub elevated with one guard argument,
    /// wait for it, and report its exit code. This is the
    /// only elevation prompt a run ever shows: the guard
    /// argument keeps the elevated copy from prompting again.
    /// The executable and working directory arrive already
    /// resolved off any mapped or substituted drive, which
    /// the elevated copy cannot see.
    pub fn relaunch_elevated(
        exe: &std::path::Path,
        guard: &str,
        directory_path: &std::path::Path,
    ) -> Elevation {
        let verb = wide("runas");
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params = wide(guard);
        let directory: Vec<u16> = directory_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut info = ShellExecuteInfo {
            cb_size: std::mem::size_of::<ShellExecuteInfo>() as u32,
            // SEE_MASK_NOCLOSEPROCESS
            mask: 0x0000_0040,
            hwnd: std::ptr::null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: params.as_ptr(),
            directory: directory.as_ptr(),
            show: 1, // SW_SHOWNORMAL
            inst_app: std::ptr::null_mut(),
            id_list: std::ptr::null_mut(),
            class: std::ptr::null(),
            class_key: std::ptr::null_mut(),
            hot_key: 0,
            icon: std::ptr::null_mut(),
            process: std::ptr::null_mut(),
        };
        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                let code = GetLastError();
                // ERROR_CANCELLED: consent was declined.
                return if code == 1223 {
                    Elevation::Declined
                } else {
                    Elevation::Failed(format!(
                        "could not start elevated process (Windows error {code}); the target needs administrator rights"
                    ))
                };
            }
            if info.process.is_null() {
                return Elevation::Failed(
                    "elevated process may have started but returned no handle; outcome unknown"
                        .to_string(),
                );
            }
            WaitForSingleObject(info.process, u32::MAX);
            let mut code: u32 = 1;
            GetExitCodeProcess(info.process, &mut code);
            CloseHandle(info.process);
            Elevation::Ran(code)
        }
    }

    #[repr(C)]
    struct BrowseInfo {
        owner: *mut std::ffi::c_void,
        root: *mut std::ffi::c_void,
        display_name: *mut u16,
        title: *const u16,
        flags: u32,
        callback: Option<extern "system" fn(*mut std::ffi::c_void, u32, isize, isize) -> i32>,
        lparam: isize,
        image: i32,
    }

    fn wide(s: &str) -> Vec<u16> {
        OsString::from(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// OK/Cancel prompt; true on OK.
    pub fn confirm(title: &str, text: &str) -> bool {
        let (t, c) = (wide(text), wide(title));
        // MB_OKCANCEL | MB_ICONINFORMATION
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                t.as_ptr(),
                c.as_ptr(),
                0x0000_0001 | 0x0000_0040,
            ) == 1
        }
    }

    pub fn error(title: &str, text: &str) {
        let (t, c) = (wide(text), wide(title));
        // MB_OK | MB_ICONERROR
        unsafe {
            MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x10);
        }
    }

    pub fn info(title: &str, text: &str) {
        let (t, c) = (wide(text), wide(title));
        // MB_OK | MB_ICONINFORMATION
        unsafe {
            MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x40);
        }
    }

    /// Folder picker starting at `initial`; None on cancel.
    pub fn pick_folder(title: &str, initial: &std::path::Path) -> Option<PathBuf> {
        let title_w = wide(title);
        let initial_w = wide(&initial.to_string_lossy());
        let mut display = [0u16; 260];
        let mut info = BrowseInfo {
            owner: std::ptr::null_mut(),
            root: std::ptr::null_mut(),
            display_name: display.as_mut_ptr(),
            title: title_w.as_ptr(),
            // BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
            flags: 0x0001 | 0x0040,
            callback: Some(browse_callback),
            lparam: initial_w.as_ptr() as isize,
            image: 0,
        };
        unsafe {
            // BIF_NEWDIALOGSTYLE needs OLE initialized on
            // this thread; without it the picker can fail
            // or fall back instead of opening. S_OK and
            // S_FALSE both pair with one uninitialize; a
            // changed-mode error means another apartment
            // model already owns the thread and nothing is
            // ours to release.
            let ole = OleInitialize(std::ptr::null_mut());
            let pidl = SHBrowseForFolderW(&mut info);
            let picked = if pidl.is_null() {
                None
            } else {
                let mut buf = [0u16; 32_768];
                let ok = SHGetPathFromIDListW(pidl, buf.as_mut_ptr());
                CoTaskMemFree(pidl);
                if ok == 0 {
                    None
                } else {
                    let len =
                        buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    Some(PathBuf::from(OsString::from_wide(&buf[..len])))
                }
            };
            if ole == 0 || ole == 1 {
                OleUninitialize();
            }
            picked
        }
    }
}

fn confirm(title: &str, text: &str) -> bool {
    #[cfg(windows)]
    {
        win::confirm(title, text)
    }
    #[cfg(not(windows))]
    {
        println!("{title}\n{text}");
        print!("Continue? [y/N] ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

/// Guard argument of the elevated copy: it never prompts
/// for elevation again.
const ELEVATED_ARG: &str = "--rustrar-sfx-elevated";
/// Guard argument after a partial extraction failed with
/// access denied: the elevated copy overwrites, so files the
/// first attempt wrote partially are extracted whole before
/// Setup runs.
const ELEVATED_RETRY_ARG: &str = "--rustrar-sfx-elevated-retry";

static SILENT_LEVEL: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);
static SETUP_ATTEMPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn is_access_denied(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
}

/// Split a Setup command into program and arguments,
/// honoring double quotes around paths with spaces.
fn setup_parts(setup: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in setup.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    parts.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        parts.push(cur);
    }
    parts
}

/// A Setup command as program and arguments with %VAR%
/// references expanded. The command is split first and
/// each part expanded on its own: expanding the whole
/// string first let a value containing spaces or quotes
/// move the program boundary and inject arguments the
/// script never wrote.
fn setup_parts_expanded(setup: &str) -> Vec<String> {
    setup_parts(setup)
        .iter()
        .map(|part| expand_vars(part))
        .collect()
}

/// Resolve a Setup program without a search path: an
/// explicit drive, UNC, or absolute form names its own
/// location; a relative form must name a file inside the
/// extraction destination (canonical, so a link or a
/// parent component cannot redirect it outside), with the
/// classic extensionless form naming the `.exe` beside
/// it. A plain name absent from the destination may name
/// a system program in the system directory only. The
/// working directory and the search path never decide
/// which program runs, and a drive-relative or rooted
/// form, whose drive the working directory would supply,
/// refuses.
fn resolve_setup_program(
    program: &str,
    dest: &Path,
) -> io::Result<PathBuf> {
    if program.is_empty() {
        return Err(bad("SFX Setup command is empty"));
    }
    if is_drive_path(program) {
        if is_drive_relative(program) {
            return Err(bad(
                "SFX Setup program is a drive-relative path; use a full path or a program in the destination",
            ));
        }
        return Ok(PathBuf::from(program));
    }
    if program.starts_with("\\\\") || program.starts_with("//") {
        return Ok(PathBuf::from(program));
    }
    if program.starts_with(['\\', '/']) {
        return Err(bad(
            "SFX Setup program is a rooted path without a drive; use a full path or a program in the destination",
        ));
    }
    if Path::new(program).is_absolute() {
        return Ok(PathBuf::from(program));
    }
    if program.contains(':') {
        return Err(bad(
            "SFX Setup program names an alternate stream or a drive form that cannot be resolved safely",
        ));
    }
    let mut candidates = vec![dest.join(program)];
    if Path::new(program).extension().is_none() {
        candidates.push(dest.join(format!("{program}.exe")));
    }
    for candidate in &candidates {
        if candidate.is_file() {
            let inside = fs::canonicalize(dest)
                .ok()
                .zip(fs::canonicalize(candidate).ok())
                .is_some_and(|(base, path)| path.starts_with(base));
            if !inside {
                return Err(bad(
                    "SFX Setup program resolves outside the destination; refusing to run it",
                ));
            }
            return Ok(fs::canonicalize(candidate)
                .unwrap_or_else(|_| candidate.clone()));
        }
    }
    if !program.contains(['/', '\\']) {
        let mut system_dirs: Vec<PathBuf> = Vec::new();
        #[cfg(windows)]
        {
            for key in ["SystemRoot", "WINDIR"] {
                if let Some(root) = env::var_os(key) {
                    let root = PathBuf::from(root);
                    if root.is_absolute() {
                        system_dirs.push(root.join("System32"));
                    }
                }
            }
            if system_dirs.is_empty() {
                system_dirs
                    .push(PathBuf::from("C:\\Windows\\System32"));
            }
        }
        #[cfg(not(windows))]
        {
            system_dirs.push(PathBuf::from("/usr/bin"));
            system_dirs.push(PathBuf::from("/bin"));
        }
        for dir in system_dirs {
            let mut names = vec![program.to_string()];
            if Path::new(program).extension().is_none() {
                names.push(format!("{program}.exe"));
            }
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(bad(
        "SFX Setup program was not found in the destination; refusing to search for it elsewhere",
    ))
}

fn probe_dir(dir: &Path) -> io::Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".rustrar-sfx-probe-{}-{nanos}",
        std::process::id()
    ));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    drop(file);
    fs::remove_file(&probe)
}

/// Check the destination is writable before anything
/// extracts: the nearest existing ancestor, every existing
/// folder an entry lands in, and every existing file an
/// overwrite would replace. A privileged destination (the
/// Program Files case) is found here, while elevation can
/// still rerun the whole install cleanly, instead of after
/// a partial extraction.
fn probe_writable(
    dest: &Path,
    entries: &[Entry],
    overwrite: bool,
) -> io::Result<()> {
    let mut ancestor = dest;
    while !ancestor.is_dir() {
        match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => ancestor = parent,
            _ => {
                ancestor = Path::new(".");
                break;
            }
        }
    }
    probe_dir(ancestor)?;
    let mut probed: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();
    for entry in entries {
        let Some(target) = safe_join(dest, &entry.name) else {
            continue;
        };
        let mut dir = target.parent().map(|p| p.to_path_buf());
        while let Some(d) = dir {
            if d == dest || !d.starts_with(dest) {
                break;
            }
            if d.is_dir() && probed.insert(d.clone()) {
                probe_dir(&d)?;
            }
            dir = d.parent().map(|p| p.to_path_buf());
        }
        if overwrite && target.is_file() {
            // Opening for write without truncating tests the
            // file itself without changing it.
            fs::OpenOptions::new().write(true).open(&target)?;
        }
    }
    Ok(())
}

/// Elevate once for a denied destination and exit with the
/// elevated copy's code, or return the error to report when
/// elevation is unavailable, already used, or declined. A
/// declined prompt under Silent=1 stays quiet: main reads
/// the silent level and shows no error dialog for it.
/// Classic SFX command-line overrides: -s[1|2] silent,
/// -d<path> destination, -o+ overwrite / -o- skip, -y
/// assume yes. Anything else is refused before extraction:
/// an unknown flag must never be silently ignored while
/// Setup runs. The elevation guard is honoured only in
/// the leading position the relaunch itself puts it in.
#[derive(Default)]
struct StubArgv {
    silent: u8,
    dest: Option<String>,
    overwrite: Option<String>,
}

fn parse_stub_argv(
    args: &[String],
) -> io::Result<(bool, bool, StubArgv, Vec<String>)> {
    let mut rest = args;
    let mut elevated = false;
    let mut elevated_retry = false;
    if let Some(first) = rest.first() {
        if first == ELEVATED_ARG {
            elevated = true;
            rest = &rest[1..];
        } else if first == ELEVATED_RETRY_ARG {
            elevated_retry = true;
            rest = &rest[1..];
        }
    }
    let mut out = StubArgv::default();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        match a.as_str() {
            "-s" | "-s1" => out.silent = out.silent.max(1),
            "-s2" => out.silent = out.silent.max(2),
            "-o+" => out.overwrite = Some("overwrite".into()),
            "-o-" => out.overwrite = Some("skip".into()),
            "-y" => {
                out.overwrite = Some("overwrite".into());
                out.silent = out.silent.max(2);
            }
            "-d" => {
                i += 1;
                let dest = rest.get(i).filter(|d| !d.is_empty()).ok_or_else(|| {
                    bad("SFX -d needs a destination path")
                })?;
                out.dest = Some(dest.clone());
            }
            _ if a.starts_with("-d") && a.len() > 2 => {
                out.dest = Some(a[2..].to_string());
            }
            _ => {
                return Err(bad(
                    "unsupported SFX argument (use -s, -d<path>, -o+, -o- or -y)",
                ))
            }
        }
        i += 1;
    }
    Ok((elevated, elevated_retry, out, rest.to_vec()))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\r', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn is_drive_path(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Drive-relative form (`Z:foo`, `Z:`): relative to the
/// current directory on that drive, not to its root.
#[allow(dead_code)]
fn is_drive_relative(arg: &str) -> bool {
    is_drive_path(arg)
        && (arg.len() == 2 || !matches!(arg.as_bytes()[2], b'\\' | b'/'))
}

/// Record one drive letter in a substitution resolution
/// chain. A repeat is a cycle and refuses instead of
/// recursing until the stack gives out.
#[cfg_attr(not(windows), allow(dead_code))]
fn drive_visit(
    visited: &mut Vec<char>,
    drive: char,
    arg: &str,
) -> Result<(), String> {
    let drive = drive.to_ascii_uppercase();
    if visited.contains(&drive) {
        return Err(format!(
            "drive {drive}: resolves through a SUBST cycle, so {arg} cannot be carried into an elevated relaunch; use a UNC or local path or re-run elevated"
        ));
    }
    visited.push(drive);
    Ok(())
}

/// Rewrite a mapped or substituted drive path to the form
/// the elevated copy can see (UNC for a network mapping,
/// the target path for a substitution). A drive whose
/// mapping cannot be resolved is an error, never a
/// pass-through: the same letter in the elevated copy is
/// absent or points somewhere else.
#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_drive_path(arg: &str) -> Result<String, String> {
    resolve_drive_inner(arg, &mut Vec::new(), 0)
}

fn resolve_drive_inner(
    arg: &str,
    #[cfg_attr(not(windows), allow(unused_variables))] visited: &mut Vec<char>,
    depth: u32,
) -> Result<String, String> {
    if depth > 16 {
        return Err(format!(
            "drive mapping for {arg} resolves in a circle or through too many substitutions, so it cannot be carried into an elevated relaunch; use the UNC or local path or re-run elevated"
        ));
    }
    #[cfg(windows)]
    {
        for prefix in ["\\\\?\\", "\\\\.\\"] {
            if let Some(inner) = arg.strip_prefix(prefix) {
                if is_drive_path(inner) {
                    let resolved =
                        resolve_drive_inner(inner, visited, depth + 1)?;
                    if resolved == inner {
                        return Ok(arg.to_string());
                    }
                    return Ok(match resolved.strip_prefix("\\\\") {
                        Some(unc) => format!("\\\\?\\UNC\\{unc}"),
                        None => resolved,
                    });
                }
                return Ok(arg.to_string());
            }
        }
        if is_drive_relative(arg) {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetFullPathNameW(
                    file: *const u16,
                    len: u32,
                    buffer: *mut u16,
                    file_part: *mut *mut u16,
                ) -> u32;
            }
            let wide_arg: Vec<u16> =
                arg.encode_utf16().chain([0]).collect();
            let mut buf = vec![0u16; 32768];
            let got = unsafe {
                GetFullPathNameW(
                    wide_arg.as_ptr(),
                    buf.len() as u32,
                    buf.as_mut_ptr(),
                    std::ptr::null_mut(),
                )
            };
            if got > 0 && (got as usize) < buf.len() {
                let full = String::from_utf16_lossy(&buf[..got as usize]);
                if !is_drive_relative(&full) {
                    return resolve_drive_inner(&full, visited, depth + 1);
                }
            }
            return Err(format!(
                "cannot resolve drive-relative path {arg} for an elevated relaunch; use a full path or re-run elevated"
            ));
        }
        if is_drive_path(arg) {
            // Each import is declared under the library
            // that provides it: WNetGetConnectionW lives in
            // mpr.dll, which is not linked by default, and
            // QueryDosDeviceW is in kernel32.
            #[link(name = "mpr")]
            extern "system" {
                fn WNetGetConnectionW(
                    local: *const u16,
                    remote: *mut u16,
                    len: *mut u32,
                ) -> u32;
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn QueryDosDeviceW(
                    device: *const u16,
                    target: *mut u16,
                    max: u32,
                ) -> u32;
            }
            let drive = arg.as_bytes()[0] as char;
            drive_visit(visited, drive, arg)?;
            let local: Vec<u16> =
                format!("{drive}:").encode_utf16().chain([0]).collect();
            let rest = &arg[2..];
            let suffix = if rest.is_empty() {
                "\\".to_string()
            } else if rest.starts_with(['\\', '/']) {
                rest.to_string()
            } else {
                format!("\\{rest}")
            };
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let mut rc = unsafe {
                WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len)
            };
            if rc == 234 && len > buf.len() as u32 {
                buf = vec![0u16; len as usize];
                rc = unsafe {
                    WNetGetConnectionW(
                        local.as_ptr(),
                        buf.as_mut_ptr(),
                        &mut len,
                    )
                };
            }
            if rc == 0 {
                let end =
                    buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let unc = String::from_utf16_lossy(&buf[..end]);
                if unc.starts_with("\\\\") {
                    return Ok(format!(
                        "{}{}",
                        unc.trim_end_matches('\\'),
                        suffix
                    ));
                }
            }
            let mut dev = vec![0u16; 32768];
            let got = unsafe {
                QueryDosDeviceW(
                    local.as_ptr(),
                    dev.as_mut_ptr(),
                    dev.len() as u32,
                )
            };
            if got == 0 {
                return Err(format!(
                    "drive {drive}: is not present in this session, so {arg} cannot be carried into an elevated relaunch; use a UNC or local path or re-run elevated"
                ));
            }
            let end = dev.iter().position(|&c| c == 0).unwrap_or(dev.len());
            let target = String::from_utf16_lossy(&dev[..end]);
            if let Some(path) = target.strip_prefix("\\??\\") {
                if let Some(unc) = path.strip_prefix("UNC\\") {
                    return Ok(format!(
                        "\\\\{}{}",
                        unc.trim_end_matches('\\'),
                        suffix
                    ));
                }
                if is_drive_path(path) {
                    let base = resolve_drive_inner(
                        path.trim_end_matches('\\'),
                        visited,
                        depth + 1,
                    )?;
                    return Ok(format!(
                        "{}{}",
                        base.trim_end_matches('\\'),
                        suffix
                    ));
                }
            }
            for redirector in
                ["\\Device\\LanmanRedirector\\", "\\Device\\Mup\\"]
            {
                if let Some(rest) = target.strip_prefix(redirector) {
                    let rest = if let Some(tagged) = rest.strip_prefix(';') {
                        tagged.split_once('\\').map(|(_, r)| r).unwrap_or("")
                    } else {
                        rest
                    };
                    let mut parts = rest.splitn(3, '\\');
                    if let (Some(server), Some(share)) =
                        (parts.next(), parts.next())
                    {
                        if !server.is_empty() && !share.is_empty() {
                            let tail = parts.next().unwrap_or("");
                            let tail = if tail.is_empty() {
                                String::new()
                            } else {
                                format!("\\{}", tail.trim_end_matches('\\'))
                            };
                            return Ok(format!(
                                "\\\\{server}\\{share}{tail}{suffix}"
                            ));
                        }
                    }
                    return Err(format!(
                        "drive {drive}: is a network mapping whose UNC target cannot be determined, so {arg} cannot be carried into an elevated relaunch; use the UNC path or re-run elevated"
                    ));
                }
            }
            if target.starts_with("\\Device\\HarddiskVolume")
                || target.starts_with("\\Device\\CdRom")
                || target.starts_with("\\Device\\Floppy")
                || target.starts_with("\\Device\\Ramdisk")
                || target.starts_with("\\Device\\Vhd")
            {
                return Ok(arg.to_string());
            }
            return Err(format!(
                "drive {drive}: resolves to an unrecognised device ({target}), so {arg} cannot be carried into an elevated relaunch; use a UNC or local path or re-run elevated"
            ));
        }
    }
    Ok(arg.to_string())
}

/// The carried SFX overrides with every destination
/// resolved off a mapped or substituted drive. When the
/// effective destination is known (script path or the
/// folder the user picked) it replaces any carried `-d`,
/// so the elevated copy installs to the same folder
/// instead of re-deriving a script path it cannot see.
#[cfg_attr(not(windows), allow(dead_code))]
fn rewrite_elevation_carry(
    carry: &[String],
    dest_override: Option<&str>,
    resolve: &dyn Fn(&str) -> Result<String, String>,
) -> Result<Vec<String>, String> {
    let resolved_dest = match dest_override {
        Some(dest) => Some(resolve(dest)?),
        None => None,
    };
    let mut out = Vec::with_capacity(carry.len() + 1);
    let mut dest_seen = false;
    let mut i = 0;
    while i < carry.len() {
        let arg = &carry[i];
        if arg == "-d" {
            dest_seen = true;
            let value = carry.get(i + 1).cloned().unwrap_or_default();
            let dest = match &resolved_dest {
                Some(dest) => dest.clone(),
                None => resolve(&value)?,
            };
            out.push(format!("-d{dest}"));
            i += 2;
        } else if let Some(value) =
            arg.strip_prefix("-d").filter(|v| !v.is_empty())
        {
            dest_seen = true;
            let dest = match &resolved_dest {
                Some(dest) => dest.clone(),
                None => resolve(value)?,
            };
            out.push(format!("-d{dest}"));
            i += 1;
        } else {
            out.push(arg.clone());
            i += 1;
        }
    }
    if !dest_seen {
        if let Some(dest) = resolved_dest {
            out.push(format!("-d{dest}"));
        }
    }
    Ok(out)
}

/// Refusal when the script Setup command names a mapped
/// or substituted drive: the script travels inside the
/// payload unchanged, so the elevated copy would look for
/// the program on a drive it cannot see, after extracting.
#[cfg_attr(not(windows), allow(dead_code))]
fn setup_drive_refusal(
    setup: &str,
    resolve: &dyn Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    // The script travels inside the payload unchanged, so
    // the elevated copy re-expands it in a different
    // environment: a reference to anything but a stable
    // system variable would name a different program or
    // argument there, and a mapped or SUBST drive would
    // not be visible at all. Both refuse before the
    // prompt instead of running changed code elevated.
    for token in setup_parts(setup) {
        let mut rest = token.as_str();
        while let Some(start) = rest.find('%') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('%') else { break };
            if end == 0 {
                rest = after;
                continue;
            }
            let name = after[..end].to_ascii_uppercase();
            if !matches!(
                name.as_str(),
                "PROGRAMFILES"
                    | "PROGRAMFILES(X86)"
                    | "COMMONPROGRAMFILES"
                    | "COMMONPROGRAMFILES(X86)"
                    | "PROGRAMDATA"
                    | "SYSTEMROOT"
                    | "WINDIR"
                    | "SYSTEMDRIVE"
                    | "COMSPEC"
            ) {
                return Err(
                    "the SFX Setup command expands an environment variable an elevated relaunch cannot carry faithfully; use a literal or system path in the script or re-run elevated"
                        .to_string(),
                );
            }
            rest = &after[end + 1..];
        }
    }
    for token in setup_parts_expanded(setup) {
        // A drive path anywhere in a token counts: the
        // program, an `--path=Z:\...` value, a
        // `file:///Z:/...` form, a verbatim prefix.
        let bytes = token.as_bytes();
        for at in 0..bytes.len().saturating_sub(1) {
            if !bytes[at].is_ascii_alphabetic() || bytes[at + 1] != b':' {
                continue;
            }
            // A drive form after a separator, or attached
            // to a switch (`-dZ:\app`), counts. A scheme
            // colon (`https://`) does not: its slash is
            // doubled, a drive path's is not.
            let prev_ok = at == 0
                || matches!(
                    bytes[at - 1],
                    b'=' | b':' | b';' | b',' | b'"' | b'\''
                        | b'(' | b'[' | b'{' | b'<' | b'|'
                        | b'/' | b'\\'
                )
                || bytes.get(at + 2) == Some(&b'\\')
                || (bytes.get(at + 2) == Some(&b'/')
                    && bytes.get(at + 3) != Some(&b'/'));
            if !prev_ok {
                continue;
            }
            let candidate = token[at..].trim_end_matches([
                ',', ';', ')', ']', '}', '>', '"', '\'',
            ]);
            if resolve(candidate)? != candidate {
                return Err(
                    "the SFX Setup command names a mapped or SUBST drive, which an elevated relaunch cannot carry; use a UNC or local path in the script or re-run elevated"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// The carried elevation arguments, resolved and
/// checked: a destination or override carrying a held
/// credential or a secret-shaped value would put it in
/// the elevated command line in plain form, so the
/// relaunch refuses instead of exposing it there.
#[cfg_attr(not(windows), allow(dead_code))]
fn elevation_params_checked(
    carry: &[String],
    dest_override: Option<&str>,
    resolve: &dyn Fn(&str) -> Result<String, String>,
) -> Result<Vec<String>, String> {
    let params =
        rewrite_elevation_carry(carry, dest_override, resolve)?;
    if params.iter().any(|arg| value_is_credential(arg)) {
        return Err(
            "the SFX destination carries a secret, so it cannot be carried into an elevated relaunch without exposing it in the elevated command line; re-run elevated"
                .to_string(),
        );
    }
    Ok(params)
}

fn elevate_once(
    exe: &Path,
    guard: &str,
    carry: &[String],
    dest: Option<&Path>,
    setup: Option<&str>,
    already: bool,
    denied: io::Error,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        if !already && !win::is_elevated() {
            // The executable, working directory, and
            // destination may sit on a mapped or substituted
            // drive the elevated copy cannot see: resolve
            // each before the prompt, and refuse clearly
            // when one cannot be resolved (or cannot travel
            // as text without mangling) instead of launching
            // a copy that installs elsewhere.
            fn utf8<'a>(path: &'a Path, what: &str) -> io::Result<&'a str> {
                path.to_str().ok_or_else(|| {
                    bad(&format!(
                        "{what} is not valid UTF-8, so it cannot be carried into an elevated relaunch; re-run elevated"
                    ))
                })
            }
            let exe_resolved =
                resolve_drive_path(utf8(exe, "executable path")?)
                    .map_err(|e| bad(&e))?;
            let cwd = env::current_dir().map_err(|e| {
                bad(&format!(
                    "cannot determine the working directory for an elevated relaunch ({e}); re-run elevated"
                ))
            })?;
            let cwd_resolved =
                resolve_drive_path(utf8(&cwd, "working directory")?)
                    .map_err(|e| bad(&e))?;
            if let Some(setup) = setup {
                setup_drive_refusal(setup, &resolve_drive_path)
                    .map_err(|e| bad(&e))?;
            }
            let dest_text = match dest {
                Some(dest) => {
                    Some(utf8(dest, "destination")?.to_string())
                }
                None => None,
            };
            let carry = elevation_params_checked(
                carry,
                dest_text.as_deref(),
                &resolve_drive_path,
            )
            .map_err(|e| bad(&e))?;
            // The guard leads; the SFX overrides follow, so
            // the elevated copy installs to the same place
            // with the same silence and overwrite mode.
            let mut params = vec![guard.to_string()];
            params.extend(carry.iter().cloned());
            let params = params
                .iter()
                .map(|a| quote_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            match win::relaunch_elevated(
                Path::new(&exe_resolved),
                &params,
                Path::new(&cwd_resolved),
            ) {
                win::Elevation::Ran(code) => std::process::exit(code as i32),
                win::Elevation::Declined => {
                    return Err(bad(
                        "elevation was declined; the target needs administrator rights",
                    ));
                }
                win::Elevation::Failed(msg) => return Err(bad(&msg)),
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, guard, carry, dest, setup, already);
    }
    Err(denied)
}

fn run() -> io::Result<()> {
    // Credential carriers leave the environment before
    // anything can inherit or expand them, under every
    // spelling; their values stay held in memory for
    // alias checks.
    take_carrier_env();
    // args_os: a non-UTF-8 argument must not panic the
    // stub (env::args does); it simply matches no guard.
    let args: Vec<String> = env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let (elevated, elevated_retry, argv, carry) = parse_stub_argv(&args)?;
    let exe = env::current_exe()?;
    let (entries, comment, shift) = read_payload(&exe)?;
    let mut script = parse_script(&comment);
    // Command-line overrides win over the script.
    if argv.silent > 0 {
        script.silent = script.silent.max(argv.silent);
    }
    if let Some(dest) = &argv.dest {
        script.path = Some(dest.clone());
        script.temp_mode = false;
    }
    if let Some(overwrite) = &argv.overwrite {
        script.overwrite = Some(overwrite.clone());
    }
    SILENT_LEVEL.store(script.silent, std::sync::atomic::Ordering::Relaxed);
    // A malformed script fails before prompts or extraction,
    // never after files are already written.
    if let Some(setup) = &script.setup {
        if setup_parts_expanded(setup).is_empty() {
            return Err(bad("SFX Setup command is empty"));
        }
    }
    if script.path.as_deref().is_some_and(|p| p.trim().is_empty()) {
        return Err(bad("SFX Path is empty"));
    }
    let title = script
        .title
        .clone()
        .unwrap_or_else(|| "RustRAR SFX".to_string());
    let default_dest = match &script.path {
        Some(p) => {
            let expanded = expand_vars(p);
            let p = PathBuf::from(&expanded);
            // A drive-relative path (`Z:app`) resolves
            // against that drive's current folder, not
            // this process's working folder.
            if p.is_absolute() || is_drive_path(&expanded) {
                p
            } else {
                env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(p)
            }
        }
        None => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let dest = if script.silent() {
        if script.temp_mode {
            temp_dir()?
        } else {
            default_dest
        }
    } else {
        if let Some(license) = &script.license {
            // An empty license title falls back to the archive
            // title, the same default the full stub's dialog
            // uses, so both stubs title the prompt alike.
            let license_title = script
                .license_title
                .clone()
                .unwrap_or_else(|| title.clone());
            if !confirm(
                &license_title,
                &format!("{license}\n\nAccept the license and continue?"),
            ) {
                return Err(bad("cancelled"));
            }
        }
        if script.temp_mode {
            let question = script
                .temp_question
                .clone()
                .unwrap_or_else(|| {
                    "Extract to a temporary folder and run setup?".to_string()
                });
            let temp_title = script.temp_title.clone().unwrap_or_else(|| title.clone());
            let mut text = question;
            if let Some(t) = &script.text {
                text = format!("{t}\n\n{text}");
            }
            if !confirm(&temp_title, &text) {
                return Err(bad("cancelled"));
            }
            temp_dir()?
        } else {
            #[cfg(windows)]
            {
                let mut prompt = format!(
                    "Choose the destination folder.\nDefault: {}",
                    default_dest.display()
                );
                if let Some(t) = &script.text {
                    prompt = format!("{t}\n\n{prompt}");
                }
                match win::pick_folder(
                    &format!("{title} - {prompt}"),
                    &default_dest,
                ) {
                    Some(d) => d,
                    None => return Err(bad("cancelled")),
                }
            }
            #[cfg(not(windows))]
            {
                if let Some(t) = &script.text {
                    println!("{t}");
                }
                default_dest
            }
        }
    };
    let mut overwrite = elevated_retry
        || script.overwrite.as_deref() == Some("overwrite");
    // Overwrite=ask (the default) asks once when existing
    // files are in the way; a silent run cannot ask and
    // keeps the existing files, saying so in the skip count.
    if !overwrite
        && script.overwrite.as_deref() != Some("skip")
        && !script.silent()
        && entries.iter().any(|entry| {
            !entry.name.ends_with('/')
                && safe_join(&dest, &entry.name)
                    .is_some_and(|target| target.exists())
        })
    {
        overwrite = confirm(
            &title,
            "Some destination files already exist. Overwrite them?",
        );
    }
    // A denied destination elevates before anything is
    // written, so the elevated copy is the only run that
    // extracts or runs Setup. TempMode extracts to a fresh
    // temp folder, which needs no probe.
    if !script.temp_mode {
        if let Err(e) = probe_writable(&dest, &entries, overwrite) {
            if is_access_denied(&e) {
                return elevate_once(
                    &exe,
                    ELEVATED_ARG,
                    &carry,
                    // TempMode recreates its folder in the
                    // elevated copy; any other destination
                    // is carried explicitly.
                    if script.temp_mode {
                        None
                    } else {
                        Some(dest.as_path())
                    },
                    script.setup.as_deref(),
                    elevated || elevated_retry,
                    e,
                );
            }
            return Err(e);
        }
    }
    fs::create_dir_all(&dest)?;
    let result = (|| -> io::Result<()> {
        // Silent=1 shows nothing; Silent=2 and a normal run
        // show extraction progress.
        let progress = !script.fully_silent();
        let skipped =
            extract(&exe, &entries, shift, &dest, overwrite, progress)?;
        if skipped > 0 && progress {
            let msg = format!(
                "{skipped} existing file(s) were kept (overwrite mode is not \"overwrite\")."
            );
            #[cfg(windows)]
            win::info(&title, &msg);
            #[cfg(not(windows))]
            eprintln!("{msg}");
        }
        if let Some(script_setup) = &script.setup {
            let parts = setup_parts_expanded(script_setup);
            let Some((program, args)) = parts.split_first() else {
                return Err(bad("SFX Setup command is empty"));
            };
            // Script text, not the expanded form, masked:
            // a script literal can itself embed a credential.
            let shown_setup = mask_secret_text(script_setup);
            if progress {
                println!("Running setup: {shown_setup}");
            }
            let program_path =
                resolve_setup_program(program, &dest)?;
            SETUP_ATTEMPTED
                .store(true, std::sync::atomic::Ordering::Relaxed);
            // Setup is another program: it inherits no
            // credential or operation environment. Every
            // variable under this program's own prefixes,
            // whatever its spelling, is operation state for
            // this stub, not configuration for the child.
            // Ambient secret variables and alias variables
            // carrying a held credential go too: Setup is
            // archive-authored code running with the user's
            // environment.
            let mut setup_cmd = std::process::Command::new(&program_path);
            for (key, value) in env::vars_os() {
                let normalized: String =
                    fold_secret_spelling(&key.to_string_lossy())
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .map(|c| c.to_ascii_uppercase())
                        .collect();
                if normalized.starts_with("RUSTAR")
                    || normalized.starts_with("RUSTRAR")
                    || normalized.starts_with("RARINI")
                    || env_name_is_secret(&key.to_string_lossy())
                    || value_is_credential(&value.to_string_lossy())
                {
                    setup_cmd.env_remove(&key);
                }
            }
            setup_cmd.env_remove("RARINISWITCHES");
            let status = setup_cmd
                .args(args)
                .current_dir(&dest)
                .env_remove("RUSTAR_PASSWORD")
                .env_remove("RUSTAR_MASTER_PASSWORD")
                .env_remove("RUSTAR_SAVED_PASSWORD")
                .env_remove("RUSTAR_NEW_MASTER_PASSWORD")
                .status()
                .map_err(|e| bad(&format!("SFX Setup {shown_setup}: {e}")))?;
            if !status.success() {
                return Err(bad(&format!(
                    "SFX Setup {shown_setup} exited with {status}"
                )));
            }
        }
        if progress {
            println!("Extracted to {}", dest.display());
        }
        Ok(())
    })();
    if script.temp_mode {
        let _ = fs::remove_dir_all(&dest);
    }
    // A denied extraction may rerun elevated once, because
    // Setup has not run yet. Once Setup has been attempted
    // there is no rerun: Setup runs at most once, and only
    // after a successful extraction.
    if let Err(e) = result {
        if is_access_denied(&e)
            && !SETUP_ATTEMPTED.load(std::sync::atomic::Ordering::Relaxed)
        {
            return elevate_once(
                &exe,
                ELEVATED_RETRY_ARG,
                &carry,
                if script.temp_mode {
                    None
                } else {
                    Some(dest.as_path())
                },
                script.setup.as_deref(),
                elevated || elevated_retry,
                e,
            );
        }
        return Err(e);
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        let msg = e.to_string();
        // Cancelling a prompt is not an error to report, and
        // Silent=1 reports nothing at all: the exit code is
        // the message. Silent=2 and normal runs show it.
        let quiet = msg == "cancelled"
            || SILENT_LEVEL.load(std::sync::atomic::Ordering::Relaxed) == 1;
        if !quiet {
            #[cfg(windows)]
            win::error("RustRAR SFX", &msg);
            #[cfg(not(windows))]
            eprintln!("SFX error: {e}");
        }
        std::process::exit(if msg.starts_with("elevation was declined") {
            5
        } else {
            1
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_and_setup_confinement_match_main() {
        // The same crafted spellings the main detector
        // judges secret must judge secret here: numbered,
        // plural, value-suffixed, dotted, bracketed,
        // fat-arrow, encoded, entity, unicode-escape,
        // bundle-escaped, and fullwidth assignments, plus
        // key blocks and well-known token shapes.
        for text in [
            "masterPasswordValue = hunter2",
            "password_values2 = hunter2",
            "tokens_value = hunter2",
            "master.password = hunter2",
            "[token] = hunter2",
            "token[] = hunter2",
            "token => hunter2",
            "tok%65n = hunter2",
            "token%25253Dhunter2",
            "token&#61;hunter2",
            "token\\u003dhunter2",
            "pass\\word = hunter2",
            "master\\_password = hunter2",
            "\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}\u{ff1d}hunter2",
            "session = hunter2",
            "databaseUrl = hunter2",
            "licenseKey = hunter2",
            "https://example.invalid/?x-amz-signature=abc123",
            "https://example.invalid/?key=abc123",
            "Authorization: Bearer: abc123",
            "-----BEGIN RSA PRIVATE KEY-----",
            "ghp_abcdefgh12345678",
            "AKIAIOSFODNN7EXAMPLE",
            "AIza0123456789012345678901234567890",
        ] {
            assert!(value_carries_secret(text), "{text}");
        }
        for text in [
            "has_password = true",
            "token_count = 5",
            "password_manager = vault",
            "sort_key = name",
            "https://user@example.invalid/x",
            "C:\\my-project\\bin",
        ] {
            assert!(!value_carries_secret(text), "{text}");
        }
        for name in [
            "\u{ff30}\u{ff21}\u{ff33}\u{ff33}\u{ff37}\u{ff2f}\u{ff32}\u{ff24}",
            "SSH_KEYS",
            "VAULTS",
            "SSHKEY",
            "EXAMPLE-MASTER-PASSWORD",
            "session.id",
        ] {
            assert!(secret_env_name(name), "{name}");
        }
        for name in ["COMPASS", "KEYBOARD_LAYOUT", "AUTHOR"] {
            assert!(!secret_env_name(name), "{name}");
        }
        // Held values match embedded, as a component, and
        // encoded; a short held value matches components
        // only.
        assert!(held_in_text(
            "prefix alias-master-42 suffix",
            "alias-master-42"
        ));
        assert!(held_in_text("alias%2Dmaster%2D42", "alias-master-42"));
        assert!(held_in_text("folder/abc/file", "abc"));
        assert!(!held_in_text("folder/xabcx/file", "abc"));
        // Setup resolution confines relative programs to
        // the destination and never searches.
        let dir = std::env::temp_dir().join(format!(
            "rustrar-sfx-setup-test-{}",
            std::process::id()
        ));
        let dest = dir.join("dest");
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(dest.join("setup.exe"), b"x").unwrap();
        fs::write(dest.join("sub").join("tool.exe"), b"x").unwrap();
        fs::write(dir.join("evil.exe"), b"x").unwrap();
        assert!(resolve_setup_program("setup.exe", &dest).is_ok());
        assert!(resolve_setup_program("setup", &dest).is_ok());
        assert!(resolve_setup_program("sub/tool.exe", &dest).is_ok());
        for program in [
            "../evil.exe",
            "C:setup.exe",
            "\\setup.exe",
            "/setup.exe",
            "setup.exe:hidden",
            "absent-program-xyz.exe",
            "sub/../../evil.exe",
        ] {
            assert!(
                resolve_setup_program(program, &dest).is_err(),
                "{program}"
            );
        }
        assert_eq!(
            resolve_setup_program("C:\\Tools\\setup.exe", &dest)
                .unwrap(),
            PathBuf::from("C:\\Tools\\setup.exe")
        );
        assert_eq!(
            resolve_setup_program("\\\\server\\share\\setup.exe", &dest)
                .unwrap(),
            PathBuf::from("\\\\server\\share\\setup.exe")
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                dir.join("evil.exe"),
                dest.join("linked.exe"),
            )
            .unwrap();
            assert!(resolve_setup_program("linked.exe", &dest).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alias_carrier_and_detector_forms_match_main() {
        // Confusable, invisible, mathematical, XML, entity,
        // and provider-shaped credential forms judge as
        // the credentials they spell, as in the full stub.
        for text in [
            "p\u{430}ssword = hunter2",
            "pass\u{2060}word = hunter2",
            "pass\u{00ad}word = hunter2",
            "pass\u{202e}word = hunter2",
            "\u{1d429}\u{1d41a}ssword = hunter2",
            "<password>hunter2</password>",
            "<x:apiKey>hunter2</x:apiKey>",
            "<password value=\"hunter2\" />",
            "<add key=\"api_key\" value=\"hunter2\" />",
            "<password><![CDATA[hunter2]]></password>",
            "note = sk_live_51H7example",
            "note = sk_test_51H7example",
            "note = rk_live_51H7example",
            "note = whsec_example1",
            "token&#x3D;hunter2",
            "token\\x3dhunter2",
            "passw0rd = hunter2",
            "note = \u{455}k_live_51H7example",
            "<password>&#104;unter2</password>",
        ] {
            assert!(value_carries_secret(text), "{text}");
        }
        for text in [
            "<has_password>true</has_password>",
            "<token_count>5</token_count>",
            "<password_hint>visible</password_hint>",
            "note = sk_live_short",
        ] {
            assert!(!value_carries_secret(text), "{text}");
        }
        assert!(secret_env_name("P\u{430}SSWORD"));
        assert!(secret_env_name("pass\u{2060}word"));
        // An alias spelling of a credential carrier leaves
        // the environment at startup, while its value stays
        // held for alias checks and never travels in an
        // elevation destination.
        env::set_var("RUSTAR-PASSWORD", "stub-alias-secret");
        env::set_var("EXAMPLE_ALIAS_X", "stub-alias-secret");
        take_carrier_env();
        assert!(env::var_os("RUSTAR-PASSWORD").is_none());
        assert_eq!(
            expand_vars("%EXAMPLE_ALIAS_X%"),
            "%EXAMPLE_ALIAS_X%"
        );
        let identity = |arg: &str| -> Result<String, String> {
            Ok(arg.to_string())
        };
        assert!(elevation_params_checked(
            &["-s".into()],
            Some("C:\\stub-alias-secret"),
            &identity,
        )
        .is_err());
        assert!(elevation_params_checked(
            &["-s".into()],
            Some("C:\\app"),
            &identity,
        )
        .is_ok());
        env::remove_var("EXAMPLE_ALIAS_X");
    }

    #[test]
    fn win32_imports_declared_under_their_library() {
        // Each import sits in a block linked against the
        // library that provides it, and the folder picker
        // initializes OLE for its dialog style. The blocks
        // are Windows-only, so the declaration shape is
        // checked in the source the Windows build compiles.
        let source = include_str!("rustrar-sfx.rs");
        for (library, import) in [
            ("ole32", "fn OleInitialize"),
            ("ole32", "fn OleUninitialize"),
            ("ole32", "fn CoTaskMemFree"),
            ("mpr", "fn WNetGetConnectionW"),
            ("kernel32", "fn QueryDosDeviceW"),
            ("kernel32", "fn GetFullPathNameW"),
            ("shell32", "fn SHBrowseForFolderW"),
            ("shell32", "fn ShellExecuteExW"),
            ("advapi32", "fn OpenProcessToken"),
            ("user32", "fn MessageBoxW"),
        ] {
            let block = format!("#[link(name = \"{library}\")]");
            let declared = source.match_indices(&block).any(|(at, _)| {
                let rest = &source[at..];
                let end = rest.find("\n            }").unwrap_or(rest.len());
                let end = end.min(rest.find("\n    }").unwrap_or(rest.len()));
                rest[..end].contains(import)
            });
            assert!(declared, "{import} not declared under {library}");
        }
        assert!(source.contains("OleInitialize(std::ptr::null_mut())"));
        assert!(source.contains("OleUninitialize()"));
    }

    #[test]
    fn script_forms_parse() {
        let s = parse_script(
            ";RustRAR SFX script\nTitle=My App\nText=line one\\nline two\n\
             License=EULA{Be nice.\nSecond line.}\nPath=%temp%\\myapp\n\
             Setup=setup.exe /quiet\nOverwrite=1\nTempMode=Install?,Setup\n",
        );
        assert_eq!(s.title.as_deref(), Some("My App"));
        assert_eq!(s.text.as_deref(), Some("line one\nline two"));
        assert_eq!(s.license_title.as_deref(), Some("EULA"));
        assert_eq!(s.license.as_deref(), Some("Be nice.\nSecond line."));
        assert_eq!(s.overwrite.as_deref(), Some("overwrite"));
        assert!(s.temp_mode);
        assert_eq!(s.temp_question.as_deref(), Some("Install?"));
        let s = parse_script("Text={braced\nblock}\nSilent=1\n");
        assert_eq!(s.text.as_deref(), Some("braced\nblock"));
        assert_eq!(s.silent, 1);
        // Braces outside Text/License are plain values and
        // never swallow the commands after them.
        let s = parse_script(
            "Title={App\nSetup=run {now\nSilent=1\nPath=C:\\app\n",
        );
        assert_eq!(s.title.as_deref(), Some("{App"));
        assert_eq!(s.setup.as_deref(), Some("run {now"));
        assert_eq!(s.silent, 1);
        assert_eq!(s.path.as_deref(), Some("C:\\app"));
        let s = parse_script("Text=plain {text\nSetup=setup.exe\n");
        assert_eq!(s.text.as_deref(), Some("plain {text"));
        assert_eq!(s.setup.as_deref(), Some("setup.exe"));
    }

    #[test]
    fn silent_only_explicit_values_suppress_prompts() {
        for (value, level) in [
            ("1", 1),
            ("2", 2),
            ("true", 1),
            ("TRUE", 1),
            ("0", 0),
            ("false", 0),
            ("yes", 0),
            ("garbage", 0),
            ("", 0),
            ("01", 0),
            ("1junk", 0),
            ("-1", 0),
            ("3", 0),
        ] {
            let s = parse_script(&format!("Silent={value}\nSetup=setup.exe\n"));
            assert_eq!(s.silent, level, "Silent={value}");
            assert_eq!(s.silent(), level > 0, "Silent={value}");
            assert_eq!(s.fully_silent(), level == 1, "Silent={value}");
        }
        // A later explicit value wins over an earlier one,
        // in both directions.
        assert_eq!(parse_script("Silent=1\nSilent=false\n").silent, 0);
        assert_eq!(parse_script("Silent=false\nSilent=2\n").silent, 2);
        // Unknown overwrite modes are ignored, never guessed.
        assert_eq!(parse_script("Overwrite=garbage\n").overwrite, None);
        assert_eq!(
            parse_script("Overwrite=2\n").overwrite.as_deref(),
            Some("skip")
        );
        // TempMode=false disables the mode instead of
        // enabling it with "false" as the question.
        for value in ["false", "FALSE", "0", "no", "off"] {
            let s = parse_script(&format!("TempMode={value}\n"));
            assert!(!s.temp_mode, "TempMode={value}");
            assert_eq!(s.temp_question, None);
        }
        assert!(!parse_script("TempMode\nTempMode=false\n").temp_mode);
        assert!(parse_script("TempMode=false\nTempMode\n").temp_mode);
        // The TempMode title is the tail after the last comma.
        let s = parse_script("TempMode=Install, really?,Setup title\n");
        assert_eq!(s.temp_question.as_deref(), Some("Install, really?"));
        assert_eq!(s.temp_title.as_deref(), Some("Setup title"));
        // Spaced keys and a byte-order mark do not hide a
        // command from this stub.
        assert_eq!(parse_script("\u{feff}Silent = 1\n").silent, 1);
        let s = parse_script("License = {terms}\n");
        assert_eq!(s.license_title, None);
        assert_eq!(s.license.as_deref(), Some("terms"));
        // Descriptor width follows the ZIP64 state exactly.
        let crc = 0x1234_5678u32;
        let mut desc32 = b"PK\x07\x08".to_vec();
        desc32.extend_from_slice(&crc.to_le_bytes());
        desc32.extend_from_slice(&2u32.to_le_bytes());
        desc32.extend_from_slice(&2u32.to_le_bytes());
        let mut desc64 = b"PK\x07\x08".to_vec();
        desc64.extend_from_slice(&crc.to_le_bytes());
        desc64.extend_from_slice(&2u64.to_le_bytes());
        desc64.extend_from_slice(&2u64.to_le_bytes());
        assert_eq!(descriptor_len(&desc32, crc, 2, 2, false), Some(16));
        assert_eq!(descriptor_len(&desc32, crc, 2, 2, true), None);
        assert_eq!(descriptor_len(&desc64, crc, 2, 2, true), Some(24));
        assert_eq!(descriptor_len(&desc64, crc, 2, 2, false), None);
        assert_eq!(descriptor_len(&desc64, crc ^ 1, 2, 2, true), None);
    }

    #[test]
    fn brace_content_round_trips_without_injection() {
        // Nested balanced braces are content, and the text
        // after the matching brace is not lost.
        let s = parse_script(
            "Text={use {curly} braces\nsecond } line}\nSetup=setup.exe\n",
        );
        assert_eq!(
            s.text.as_deref(),
            Some("use {curly} braces\nsecond ")
        );
        assert_eq!(s.setup.as_deref(), Some("setup.exe"));
        let s = parse_script("License=EULA{terms {a} more}\nSilent=1\n");
        assert_eq!(s.license.as_deref(), Some("terms {a} more"));
        assert_eq!(s.silent, 1);
        // Lines inside a brace block are never commands,
        // even when they look like them.
        let s = parse_script(
            "License=EULA{\nterms\nSilent=1\nSetup=evil.exe\n}\nPath=C:\\app\n",
        );
        assert_eq!(
            s.license.as_deref(),
            Some("terms\nSilent=1\nSetup=evil.exe")
        );
        assert_eq!(s.silent, 0);
        assert_eq!(s.setup, None);
        assert_eq!(s.path.as_deref(), Some("C:\\app"));
        // An unterminated block consumes the rest as content.
        let s = parse_script("Text={hello\nSilent=1\nSetup=evil.exe\n");
        assert_eq!(s.silent, 0);
        assert_eq!(s.setup, None);
        // A remainder after the matching brace on the same
        // line is not a script line and cannot inject one.
        let s = parse_script(
            "License=EULA{terms} Silent=1\nText={hi} Setup=evil.exe\n",
        );
        assert_eq!(s.license.as_deref(), Some("terms"));
        assert_eq!(s.text.as_deref(), Some("hi"));
        assert_eq!(s.silent, 0);
        assert_eq!(s.setup, None);
        // Plain values keep braces and literal backslashes.
        let s = parse_script("Text=a } b \\\\n c\\nd\n");
        assert_eq!(s.text.as_deref(), Some("a } b \\n c\nd"));
        // Quoted Setup paths with spaces stay one program.
        assert_eq!(
            setup_parts("\"C:\\Program Files\\app.exe\" /quiet \"a b\""),
            ["C:\\Program Files\\app.exe", "/quiet", "a b"]
        );
        // Credential and secret-looking variables never
        // expand into a Setup command line.
        env::set_var("RUSTAR_PASSWORD", "hunter2");
        env::set_var("EXAMPLE_API_TOKEN", "hunter2");
        assert_eq!(
            expand_vars("setup.exe %RUSTAR_PASSWORD% %EXAMPLE_API_TOKEN%"),
            "setup.exe %RUSTAR_PASSWORD% %EXAMPLE_API_TOKEN%"
        );
        // Respellings, token forms, and an alias carrying
        // the held credential stay literal too; benign
        // names still expand.
        for name in [
            "PASS_WORD_X", "DB_PASS_X", "SSH_KEY_X",
            "DATABASE_URL_X", "EXAMPLE_ALIAS_X",
            "EXAMPLE_PASSPHRASE_X", "EXAMPLE_PASSCODE_X",
            "EXAMPLE_TOTP_X", "EXAMPLE_RECOVERY_CODE_X",
            "EXAMPLE_PASS1_X", "EXAMPLE_KEY2_X",
            "EXAMPLE_MASTERKEY_X", "EXAMPLE_KEYSTORE_X",
            "EXAMPLE_MNEMONIC_X",
        ] {
            env::set_var(name, "hunter2");
            assert_eq!(
                expand_vars(&format!("%{name}%")),
                format!("%{name}%"),
                "{name}"
            );
            env::remove_var(name);
        }
        env::remove_var("RUSTAR_PASSWORD");
        env::remove_var("EXAMPLE_API_TOKEN");
        // The password embedded in an ini switch string
        // is the same secret through an alias name.
        env::set_var("RARINISWITCHES", "-hpini-secret-value");
        env::set_var("EXAMPLE_ALIAS_X", "ini-secret-value");
        assert_eq!(
            expand_vars("%EXAMPLE_ALIAS_X%"),
            "%EXAMPLE_ALIAS_X%",
            "ini-embedded alias"
        );
        env::remove_var("EXAMPLE_ALIAS_X");
        env::remove_var("RARINISWITCHES");
        env::set_var("EXAMPLE_COMPASS_X", "north");
        assert_eq!(expand_vars("%EXAMPLE_COMPASS_X%"), "north");
        env::remove_var("EXAMPLE_COMPASS_X");
        // Ambient secrets are scrubbed from the Setup
        // child's environment by name; session-bus
        // configuration is not a credential and survives.
        assert!(env_name_is_secret("AWS_SECRET_ACCESS_KEY"));
        assert!(env_name_is_secret("SSH_AUTH_SOCK"));
        assert!(env_name_is_secret("myPassword"));
        assert!(env_name_is_secret("GITHUB_PAT"));
        assert!(env_name_is_secret("HTTP_AUTHORIZATION"));
        assert!(env_name_is_secret("SESSION_ID"));
        assert!(env_name_is_secret("KUBECONFIG_PATH"));
        assert!(var_is_secret("GITHUB_PAT"));
        assert!(var_is_secret("SESSION_ID"));
        assert!(var_is_secret("SEED_VALUE"));
        assert!(var_is_secret("SIGNING_VALUE"));
        assert!(env_name_is_secret("ENCRYPTION_VALUE"));
        assert!(!env_name_is_secret("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!env_name_is_secret("KEYBOARD_LAYOUT"));
        // Expansion cannot inject Setup arguments: the
        // command is split first, each part expanded.
        env::set_var("EXAMPLE_DIR_X", "C:\\a b\" /evil");
        assert_eq!(
            setup_parts_expanded("setup.exe %EXAMPLE_DIR_X%"),
            ["setup.exe", "C:\\a b\" /evil"]
        );
        assert_eq!(
            setup_parts_expanded("\"%EXAMPLE_DIR_X%\\setup.exe\" /quiet"),
            ["C:\\a b\" /evil\\setup.exe", "/quiet"]
        );
        env::remove_var("EXAMPLE_DIR_X");
        // Classic argv overrides parse; the guard counts
        // only leading; unknown arguments refuse.
        let (elevated, retry, argv, carry) = parse_stub_argv(&[
            ELEVATED_ARG.into(),
            "-s".into(),
            "-dC:\\My App".into(),
            "-o+".into(),
        ])
        .unwrap();
        assert!(elevated && !retry);
        assert_eq!(argv.silent, 1);
        assert_eq!(argv.dest.as_deref(), Some("C:\\My App"));
        assert_eq!(argv.overwrite.as_deref(), Some("overwrite"));
        assert_eq!(carry.len(), 3);
        assert!(parse_stub_argv(&["--help".into()]).is_err());
        assert!(parse_stub_argv(&["-s".into(), ELEVATED_ARG.into()]).is_err());
        assert!(parse_stub_argv(&["-psecret".into()]).is_err());
    }

    #[test]
    fn elevation_carry_resolves_mapped_drives() {
        let fake_resolve = |arg: &str| -> Result<String, String> {
            Ok(match arg
                .strip_prefix("Z:\\")
                .or_else(|| arg.strip_prefix("Z:/"))
            {
                Some(rest) => format!("\\\\server\\share\\{rest}"),
                None => arg.to_string(),
            })
        };
        // Attached and separate -d forms both resolve; the
        // effective destination replaces a carried -d and
        // is appended when none was carried.
        assert_eq!(
            rewrite_elevation_carry(
                &["-s".into(), "-dZ:\\app".into()],
                None,
                &fake_resolve,
            )
            .unwrap(),
            ["-s", "-d\\\\server\\share\\app"]
        );
        assert_eq!(
            rewrite_elevation_carry(
                &["-d".into(), "Z:\\app".into(), "-o+".into()],
                None,
                &fake_resolve,
            )
            .unwrap(),
            ["-d\\\\server\\share\\app", "-o+"]
        );
        assert_eq!(
            rewrite_elevation_carry(
                &["-s".into()],
                Some("Z:\\picked"),
                &fake_resolve,
            )
            .unwrap(),
            ["-s", "-d\\\\server\\share\\picked"]
        );
        assert_eq!(
            rewrite_elevation_carry(
                &["-dC:\\old".into()],
                Some("Z:\\picked"),
                &fake_resolve,
            )
            .unwrap(),
            ["-d\\\\server\\share\\picked"]
        );
        // A Setup command on a mapped drive refuses before
        // the prompt; a local or destination-relative one
        // carries.
        assert!(
            setup_drive_refusal("Z:\\setup.exe /quiet", &fake_resolve)
                .is_err()
        );
        assert!(
            setup_drive_refusal("setup.exe /dest=Z:\\app", &fake_resolve)
                .is_err()
        );
        assert!(
            setup_drive_refusal("setup.exe /quiet", &fake_resolve).is_ok()
        );
        assert!(
            setup_drive_refusal("C:\\setup.exe", &fake_resolve).is_ok()
        );
        // A mapped drive anywhere in a token, and a
        // non-system environment reference the elevated
        // copy would re-expand differently, refuse too; a
        // stable system variable carries.
        assert!(setup_drive_refusal(
            "setup.exe --path=Z:\\app",
            &fake_resolve
        )
        .is_err());
        assert!(setup_drive_refusal(
            "setup.exe file:///Z:/app",
            &fake_resolve
        )
        .is_err());
        assert!(setup_drive_refusal(
            "setup.exe -dZ:\\app",
            &fake_resolve
        )
        .is_err());
        assert!(setup_drive_refusal(
            "setup.exe {Z:\\app}",
            &fake_resolve
        )
        .is_err());
        assert!(
            setup_drive_refusal("%TEMP%\\setup.exe", &fake_resolve)
                .is_err()
        );
        assert!(setup_drive_refusal(
            "%ProgramFiles%\\App\\setup.exe",
            &fake_resolve
        )
        .is_ok());
        // One secret-name judgment for expansion and the
        // child scrub, matching the full stub.
        for name in [
            "SSHKey",
            "APIKey",
            "EXAMPLE_CERTIFICATE_X",
            "EXAMPLE_SESSION_ID_X",
            "EXAMPLE_SIGNINGKEY_X",
            "MY_KUBECONFIG",
            "EXAMPLE_MASTER_X",
        ] {
            assert!(secret_env_name(name), "{name}");
            assert_eq!(
                var_is_secret(name),
                env_name_is_secret(name),
                "{name}"
            );
        }
        assert!(!secret_env_name("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!secret_env_name("EXAMPLE_DIR_X"));
        // A master-password alias and a secret-carrying
        // value never expand; an ordinary path value does.
        env::set_var("RUSTAR_MASTER_PASSWORD", "master-alias-secret");
        env::set_var("EXAMPLE_ALIAS_X", "master-alias-secret");
        assert_eq!(
            expand_vars("setup.exe %EXAMPLE_ALIAS_X%"),
            "setup.exe %EXAMPLE_ALIAS_X%"
        );
        env::remove_var("EXAMPLE_ALIAS_X");
        env::remove_var("RUSTAR_MASTER_PASSWORD");
        env::set_var(
            "EXAMPLE_ENDPOINT_X",
            "https://example.invalid/x?token=abc123",
        );
        assert_eq!(
            expand_vars("%EXAMPLE_ENDPOINT_X%"),
            "%EXAMPLE_ENDPOINT_X%"
        );
        env::remove_var("EXAMPLE_ENDPOINT_X");
        env::set_var("EXAMPLE_DIR_X", "C:\\my-project");
        assert_eq!(expand_vars("%EXAMPLE_DIR_X%"), "C:\\my-project");
        env::remove_var("EXAMPLE_DIR_X");
        assert!(value_carries_secret("accessToken = abc123"));
        assert!(value_carries_secret("scanner --token abc123"));
        assert!(value_carries_secret("Cookie: session=abc123"));
        assert!(value_carries_secret("scanner -p abc123"));
        assert!(value_carries_secret("scanner -hp abc123"));
        assert!(value_carries_secret("bearer = abc123"));
        assert!(value_carries_secret(
            "https://example.invalid/x?page=2%26token%3Dabc123"
        ));
        assert!(!value_carries_secret("C:\\my-project\\bin"));
        // A substitution cycle refuses instead of recursing.
        let mut visited = Vec::new();
        assert!(drive_visit(&mut visited, 'Z', "Z:\\a").is_ok());
        assert!(drive_visit(&mut visited, 'z', "Z:\\a").is_err());
    }

    fn zip_sfx(comment: &str, total: u16, junk: &[u8]) -> Vec<u8> {
        let name = b"a.txt";
        let data = b"hello";
        let mut crc = Crc32::new();
        crc.update(data);
        let crc = crc.finish();
        let mut out = b"MZ-stub".to_vec();
        let local_off = 0u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        let cd_off = (out.len() - 7) as u32;
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&local_off.to_le_bytes());
        out.extend_from_slice(name);
        let cd_size = (out.len() - 7) as u32 - cd_off;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment.as_bytes());
        out.extend_from_slice(junk);
        out
    }

    #[test]
    fn damaged_footer_fails_closed() {
        let dir = env::temp_dir().join(format!(
            "rustrar-sfx-footer-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        // Intact payload parses with its script.
        fs::write(&exe, zip_sfx("Silent=1\nSetup=setup.exe\n", 1, b""))
            .unwrap();
        let (entries, comment, _) = read_payload(&exe).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(parse_script(&comment).silent, 1);
        // Junk after the footer, a count that hides an entry,
        // and a count that invents one all refuse.
        for bytes in [
            zip_sfx("Setup=setup.exe\n", 1, b"junk"),
            zip_sfx("Setup=setup.exe\n", 0, b""),
            zip_sfx("Setup=setup.exe\n", 2, b""),
        ] {
            fs::write(&exe, &bytes).unwrap();
            assert!(read_payload(&exe).is_err());
        }
        // A flipped central-directory size refuses too.
        let mut bytes = zip_sfx("Setup=setup.exe\n", 1, b"");
        let eocd = bytes.len() - 22 - "Setup=setup.exe\n".len();
        bytes[eocd + 12] ^= 0xff;
        fs::write(&exe, &bytes).unwrap();
        assert!(read_payload(&exe).is_err());
        // A descriptor after an entry without bit 3 is a
        // second account of where the next record begins.
        let bytes = zip_sfx("Setup=setup.exe\n", 1, b"");
        let cd_at = bytes
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .unwrap();
        let mut crc = Crc32::new();
        crc.update(b"hello");
        let mut desc = b"PK\x07\x08".to_vec();
        desc.extend_from_slice(&crc.finish().to_le_bytes());
        desc.extend_from_slice(&5u32.to_le_bytes());
        desc.extend_from_slice(&5u32.to_le_bytes());
        let mut stray = bytes[..cd_at].to_vec();
        stray.extend_from_slice(&desc);
        stray.extend_from_slice(&bytes[cd_at..]);
        let eocd = stray.len() - 22 - "Setup=setup.exe\n".len();
        let cd_off = u32::from_le_bytes(
            stray[eocd + 16..eocd + 20].try_into().unwrap(),
        ) + desc.len() as u32;
        stray[eocd + 16..eocd + 20]
            .copy_from_slice(&cd_off.to_le_bytes());
        fs::write(&exe, &stray).unwrap();
        assert!(read_payload(&exe).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_known_value() {
        let mut crc = Crc32::new();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xCBF4_3926);
    }

    #[test]
    fn safe_join_rejects_escape() {
        let dest = Path::new("/tmp/out");
        assert_eq!(
            safe_join(dest, "a/b.txt"),
            Some(PathBuf::from("/tmp/out/a/b.txt"))
        );
        assert_eq!(safe_join(dest, "../evil"), None);
        assert_eq!(safe_join(dest, "/etc/passwd"), None);
        // ADS colons, reserved device names and trailing
        // dots/spaces refuse like the full stub.
        assert_eq!(safe_join(dest, "a:b"), None);
        assert_eq!(safe_join(dest, "CON"), None);
        assert_eq!(safe_join(dest, "nul.txt"), None);
        assert_eq!(safe_join(dest, "a./b.txt"), None);
        assert_eq!(safe_join(dest, "a /b.txt"), None);
        assert_eq!(safe_join(dest, "COM\u{00b9}.txt"), None);
        assert_eq!(safe_join(dest, "lpt\u{00b3}"), None);
        assert_eq!(safe_join(dest, "..\\evil"), None);
        assert_eq!(safe_join(dest, "a\\..\\evil"), None);
        assert_eq!(safe_join(dest, ""), None);
        assert!(safe_join(dest, "console.txt").is_some());
    }

    #[test]
    fn extract_collisions_fail_before_writing() {
        let dir = env::temp_dir().join(format!(
            "rustrar-sfx-collision-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        let exe = dir.join("app.exe");
        fs::write(&exe, zip_sfx("", 1, b"")).unwrap();
        let entry = |name: &str| Entry {
            name: name.to_string(),
            method: 0,
            flags: 0,
            crc: 0,
            comp: 0,
            uncomp: 0,
            local_off: 0,
            mode: 0,
            cd_zip64: false,
        };
        // A file where another entry needs a folder, in
        // either order, and a folder/file pair under one
        // name all refuse before anything is written.
        for entries in [
            vec![entry("a"), entry("a/b.txt")],
            vec![entry("a/b.txt"), entry("a")],
            vec![entry("a/"), entry("a")],
            vec![entry("a"), entry("a/")],
        ] {
            assert!(
                extract(&exe, &entries, 7, &dest, true, false).is_err(),
                "{:?}",
                entries.iter().map(|e| &e.name).collect::<Vec<_>>()
            );
            assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        }
        // An existing file where a folder is needed also
        // refuses up front.
        fs::write(dest.join("blocker"), b"x").unwrap();
        assert!(extract(
            &exe,
            &[entry("blocker/b.txt")],
            7,
            &dest,
            true,
            false
        )
        .is_err());
        assert_eq!(
            fs::read(dest.join("blocker")).unwrap(),
            b"x"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_detected() {
        let dir = env::temp_dir().join(format!(
            "rustrar-sfx-symlink-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let dest = dir.join("out");
        let outside = dir.join("outside");
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("link")).unwrap();
        assert!(symlink_escape(&dest, &dest.join("link/evil.txt")));
        assert!(!symlink_escape(&dest, &dest.join("plain.txt")));
        let _ = fs::remove_dir_all(&dir);
    }
}
