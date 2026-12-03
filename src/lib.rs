//! wglint: read a WireGuard config (wg0.conf, as used by wg-quick) and report
//! mistakes that break routing or weaken the tunnel.
//!
//! The library holds the parser and the checks so they can be unit tested;
//! main.rs only reads files and prints.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Warn,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // pad (not write_str) so `{:<5}` in main.rs lines the columns up.
        f.pad(match self {
            Severity::High => "HIGH",
            Severity::Warn => "WARN",
            Severity::Info => "INFO",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// 1-based line in the file; 0 means "the whole file".
    pub line: usize,
    pub message: String,
}

fn finding(severity: Severity, line: usize, message: impl Into<String>) -> Finding {
    Finding { severity, line, message: message.into() }
}

#[derive(Debug)]
pub struct Entry {
    /// Key in lower case: wg-quick treats keys case-insensitively.
    pub key: String,
    pub value: String,
    pub line: usize,
}

#[derive(Debug)]
pub struct Section {
    /// "interface" or "peer" (lower case).
    pub name: String,
    pub line: usize,
    pub entries: Vec<Entry>,
}

/// Split the file into sections. Lines that cannot be understood become
/// findings instead of a hard error, so one typo does not hide every other problem.
pub fn parse(text: &str) -> (Vec<Section>, Vec<Finding>) {
    let mut sections: Vec<Section> = Vec::new();
    let mut findings = Vec::new();
    // Windows editors often save a BOM; it would otherwise glue onto "[Interface]".
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        // wg-quick strips everything after '#'. Base64 keys never contain '#'.
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if name != "interface" && name != "peer" {
                findings.push(finding(Severity::High, line_no, format!("unknown section {line}")));
            }
            sections.push(Section { name, line: line_no, entries: Vec::new() });
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            findings.push(finding(Severity::High, line_no, "line is not `Key = Value`"));
            continue;
        };
        let entry = Entry {
            key: key.trim().to_ascii_lowercase(),
            value: value.trim().to_string(),
            line: line_no,
        };
        match sections.last_mut() {
            Some(s) => s.entries.push(entry),
            None => findings.push(finding(Severity::High, line_no, "setting before any [Interface] or [Peer]")),
        }
    }
    (sections, findings)
}

/// A WireGuard key is 32 bytes in base64: 44 characters ending in one '='.
/// shortcut: checks shape only, not that the last character has its unused bits
/// clear; good enough to catch truncated or pasted-wrong keys.
pub fn valid_key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s[..43].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// An address with a prefix length, e.g. 10.0.0.0/24 or fd00::/64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Cidr {
    /// A bare address (no "/n") means a single host, as wg-quick reads it.
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|_| format!("`{s}` is not an IP address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => match p.trim().parse::<u8>() {
                Ok(n) if n <= max => n,
                _ => return Err(format!("`{s}` has a bad prefix length (0 to {max})")),
            },
        };
        Ok(Cidr { addr, prefix })
    }

    /// Address as a number plus the family's bit width, so v4 and v6 share one code path.
    fn bits(&self) -> (u128, u32) {
        match self.addr {
            IpAddr::V4(a) => (u32::from(a) as u128, 32),
            IpAddr::V6(a) => (u128::from(a), 128),
        }
    }

    fn mask(prefix: u8, width: u32) -> u128 {
        if prefix == 0 {
            0
        } else {
            // All-ones in the top `prefix` bits of a `width`-bit number.
            let full = if width == 128 { u128::MAX } else { (1u128 << width) - 1 };
            full & !((1u128 << (width - prefix as u32)) - 1)
        }
    }

    /// True when bits below the prefix are set, e.g. 10.0.0.5/24.
    pub fn has_host_bits(&self) -> bool {
        let (n, w) = self.bits();
        n & !Self::mask(self.prefix, w) & Self::mask(w as u8, w) != 0
    }

    /// The network part only, as WireGuard stores it.
    pub fn network(&self) -> (u128, u32, u8) {
        let (n, w) = self.bits();
        (n & Self::mask(self.prefix, w), w, self.prefix)
    }

    /// Two ranges overlap when they match on the shorter prefix.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        let (a, wa) = self.bits();
        let (b, wb) = other.bits();
        if wa != wb {
            return false;
        }
        let m = Self::mask(self.prefix.min(other.prefix), wa);
        a & m == b & m
    }
}

/// Endpoint is host:port or [v6]:port. Returns an error message if it is not.
pub fn check_endpoint(s: &str) -> Result<(), String> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or("IPv6 endpoint must look like [addr]:port")?;
        (h, p)
    } else {
        s.rsplit_once(':').ok_or("endpoint must be host:port")?
    };
    // An unbracketed IPv6 address would split at its last ':' and look valid.
    if host.contains(':') && !s.starts_with('[') {
        return Err("IPv6 endpoint must look like [addr]:port".into());
    }
    if host.is_empty() {
        return Err("endpoint has no host".into());
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 => Ok(()),
        _ => Err(format!("endpoint port `{port}` is not 1-65535")),
    }
}

const INTERFACE_KEYS: &[&str] = &[
    "privatekey", "listenport", "fwmark", "address", "dns", "mtu", "table",
    "preup", "postup", "predown", "postdown", "saveconfig",
];
const PEER_KEYS: &[&str] = &["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"];
/// Keys that may repeat; every other key set twice is probably a mistake.
const LIST_KEYS: &[&str] = &["address", "dns", "allowedips", "preup", "postup", "predown", "postdown"];

/// Run every check over a parsed file.
pub fn check(sections: &[Section]) -> Vec<Finding> {
    let mut out = Vec::new();
    let interfaces: Vec<&Section> = sections.iter().filter(|s| s.name == "interface").collect();
    match interfaces.len() {
        0 => out.push(finding(Severity::High, 0, "no [Interface] section")),
        1 => {}
        _ => out.push(finding(Severity::High, interfaces[1].line, "more than one [Interface] section")),
    }

    // Values gathered across peers for the cross-peer checks.
    let mut public_keys: HashMap<&str, usize> = HashMap::new();
    let mut psks: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut routes: Vec<(Cidr, usize, usize)> = Vec::new(); // (prefix, peer header line, AllowedIPs line)

    for s in sections {
        let known = match s.name.as_str() {
            "interface" => INTERFACE_KEYS,
            "peer" => PEER_KEYS,
            _ => continue, // already reported by the parser
        };
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for e in &s.entries {
            if !known.contains(&e.key.as_str()) {
                out.push(finding(Severity::Warn, e.line,
                    format!("unknown key `{}` in [{}] (typo?)", e.key, s.name)));
                continue;
            }
            if let Some(first) = seen.insert(&e.key, e.line) {
                if !LIST_KEYS.contains(&e.key.as_str()) {
                    out.push(finding(Severity::Warn, e.line,
                        format!("`{}` set again (first on line {first}); only one is used", e.key)));
                }
            }
        }
        let get = |k: &str| s.entries.iter().rev().find(|e| e.key == k);

        if s.name == "interface" {
            check_interface(s, &mut out);
        } else {
            match get("publickey") {
                None => out.push(finding(Severity::High, s.line, "peer has no PublicKey")),
                // Never echo key values: a private key pasted into the wrong field would leak.
                Some(e) if !valid_key(&e.value) => out.push(finding(Severity::High, e.line,
                    "PublicKey is not a valid WireGuard key (44 base64 characters)")),
                Some(e) => {
                    if let Some(first) = public_keys.insert(&e.value, e.line) {
                        out.push(finding(Severity::High, e.line,
                            format!("same PublicKey as the peer on line {first}; WireGuard keeps only one")));
                    }
                }
            }
            match get("presharedkey") {
                None => out.push(finding(Severity::Info, s.line,
                    "peer has no PresharedKey (an extra layer against future quantum attacks)")),
                Some(e) if !valid_key(&e.value) => out.push(finding(Severity::High, e.line,
                    "PresharedKey is not a valid WireGuard key")),
                Some(e) => psks.entry(&e.value).or_default().push(e.line),
            }
            if let Some(e) = get("endpoint") {
                if let Err(msg) = check_endpoint(&e.value) {
                    out.push(finding(Severity::High, e.line, msg));
                }
            }
            if let Some(e) = get("persistentkeepalive") {
                let ok = e.value.eq_ignore_ascii_case("off") || e.value.parse::<u16>().is_ok();
                if !ok {
                    out.push(finding(Severity::High, e.line, "PersistentKeepalive must be a number of seconds or `off`"));
                }
            }
            let allowed: Vec<&Entry> = s.entries.iter().filter(|e| e.key == "allowedips").collect();
            if allowed.is_empty() {
                out.push(finding(Severity::Warn, s.line, "peer has no AllowedIPs, so no traffic goes to it"));
            }
            for e in allowed {
                for item in e.value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    match Cidr::parse(item) {
                        Err(msg) => out.push(finding(Severity::High, e.line, msg)),
                        Ok(c) => {
                            if c.has_host_bits() {
                                out.push(finding(Severity::Warn, e.line, format!(
                                    "AllowedIPs {c} has host bits set; WireGuard routes the whole /{} (meant /{}?)",
                                    c.prefix, if c.addr.is_ipv4() { 32 } else { 128 })));
                            }
                            routes.push((c, s.line, e.line));
                        }
                    }
                }
            }
        }
    }

    // Cryptokey routing: each prefix belongs to exactly one peer. Listing the
    // same prefix twice silently hands it to whichever peer is loaded last.
    for (i, (a, pa, la)) in routes.iter().enumerate() {
        for (b, pb, lb) in &routes[i + 1..] {
            if pa == pb || !a.overlaps(b) {
                continue;
            }
            if a.network() == b.network() {
                out.push(finding(Severity::High, *lb, format!(
                    "AllowedIPs {b} is also given to another peer (line {la}); only one peer will get that traffic")));
            } else {
                out.push(finding(Severity::Info, *lb, format!(
                    "AllowedIPs {b} overlaps {a} (line {la}); the longer prefix wins, check that is intended")));
            }
        }
    }

    for lines in psks.values().filter(|l| l.len() > 1) {
        let list: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        out.push(finding(Severity::Warn, lines[0], format!(
            "the same PresharedKey is used by {} peers (lines {}); give each peer its own", lines.len(), list.join(", "))));
    }

    out.sort_by_key(|f| (f.severity, f.line));
    out
}

fn check_interface(s: &Section, out: &mut Vec<Finding>) {
    let get = |k: &str| s.entries.iter().rev().find(|e| e.key == k);
    match get("privatekey") {
        None => out.push(finding(Severity::High, s.line, "[Interface] has no PrivateKey")),
        Some(e) if !valid_key(&e.value) => out.push(finding(Severity::High, e.line,
            "PrivateKey is not a valid WireGuard key (44 base64 characters)")),
        Some(_) => {}
    }
    if let Some(e) = get("listenport") {
        if !matches!(e.value.parse::<u16>(), Ok(p) if p > 0) {
            out.push(finding(Severity::High, e.line, format!("ListenPort `{}` is not 1-65535", e.value)));
        }
    }
    for e in s.entries.iter().filter(|e| e.key == "address") {
        for item in e.value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            if let Err(msg) = Cidr::parse(item) {
                out.push(finding(Severity::High, e.line, msg));
            }
        }
    }
    for e in s.entries.iter().filter(|e| e.key.starts_with("pre") || e.key.starts_with("post")) {
        out.push(finding(Severity::Info, e.line, format!(
            "{} runs as root through wg-quick; make sure only root can edit this file", e.key)));
    }
    if let Some(e) = get("saveconfig") {
        if e.value.eq_ignore_ascii_case("true") {
            out.push(finding(Severity::Info, e.line,
                "SaveConfig = true rewrites this file on shutdown and drops your comments and edits"));
        }
    }
}

/// The file holds a private key, so only its owner should read it.
/// `mode` is the Unix permission bits (e.g. 0o644).
pub fn check_mode(mode: u32) -> Option<Finding> {
    (mode & 0o077 != 0).then(|| finding(Severity::High, 0, format!(
        "file mode is {:o}; group or others can read the private key (run chmod 600)", mode & 0o777)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "c2FtcGxlLWFsaWNlLXB1YmxpYzAwMDAwMDAwMDAwMDA=";
    const KEY_B: &str = "c2FtcGxlLWJvYi1wdWJsaWMwMDAwMDAwMDAwMDAwMDA=";
    const PRIV: &str = "c2FtcGxlLXNlcnZlci1wcml2YXRlMDAwMDAwMDAwMDA=";

    fn run(text: &str) -> Vec<Finding> {
        let (sections, mut f) = parse(text);
        f.extend(check(&sections));
        f
    }

    fn has(f: &[Finding], sev: Severity, needle: &str) -> bool {
        f.iter().any(|x| x.severity == sev && x.message.contains(needle))
    }

    #[test]
    fn clean_config_has_no_high_or_warn() {
        let text = format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.8.0.1/24\nListenPort = 51820\n\n\
            [Peer]\nPublicKey = {KEY_A}\nPresharedKey = {KEY_B}\nAllowedIPs = 10.8.0.2/32\n");
        let f = run(&text);
        assert!(f.iter().all(|x| x.severity == Severity::Info), "{f:?}");
    }

    #[test]
    fn duplicate_allowed_ips_is_high() {
        let text = format!("[Interface]\nPrivateKey = {PRIV}\n[Peer]\nPublicKey = {KEY_A}\nAllowedIPs = 10.8.0.2/32\n\
            [Peer]\nPublicKey = {KEY_B}\nAllowedIPs = 10.8.0.2\n");
        assert!(has(&run(&text), Severity::High, "also given to another peer (line 5)"));
    }

    #[test]
    fn nested_prefix_is_only_info() {
        let text = format!("[Interface]\nPrivateKey = {PRIV}\n[Peer]\nPublicKey = {KEY_A}\nAllowedIPs = 0.0.0.0/0\n\
            [Peer]\nPublicKey = {KEY_B}\nAllowedIPs = 192.168.7.0/24\n");
        let f = run(&text);
        assert!(has(&f, Severity::Info, "overlaps 0.0.0.0/0"));
        assert!(!f.iter().any(|x| x.severity == Severity::High));
    }

    #[test]
    fn duplicate_public_key_and_shared_psk() {
        let text = format!("[Interface]\nPrivateKey = {PRIV}\n[Peer]\nPublicKey = {KEY_A}\nPresharedKey = {KEY_B}\nAllowedIPs = 10.8.0.2/32\n\
            [Peer]\nPublicKey = {KEY_A}\nPresharedKey = {KEY_B}\nAllowedIPs = 10.8.0.3/32\n");
        let f = run(&text);
        assert!(has(&f, Severity::High, "same PublicKey"));
        assert!(has(&f, Severity::Warn, "same PresharedKey is used by 2 peers"));
    }

    #[test]
    fn bad_input_is_reported_not_crashed() {
        let f = run("garbage line\n[Interface]\nPrivateKey = short\nListenPort = 99999\nAdress = 10.0.0.1/24\n\
            [Peer]\nAllowedIPs = 10.0.0.300/32, 10.0.0.0/40\nEndpoint = example.org\n[Wat]\n");
        assert!(has(&f, Severity::High, "not `Key = Value`"));
        assert!(has(&f, Severity::High, "PrivateKey is not a valid"));
        assert!(has(&f, Severity::High, "ListenPort `99999`"));
        assert!(has(&f, Severity::Warn, "unknown key `adress`"));
        assert!(has(&f, Severity::High, "peer has no PublicKey"));
        assert!(has(&f, Severity::High, "`10.0.0.300/32` is not an IP"));
        assert!(has(&f, Severity::High, "bad prefix length"));
        assert!(has(&f, Severity::High, "endpoint must be host:port"));
        assert!(has(&f, Severity::High, "unknown section [Wat]"));
        // The bad private key value itself must never appear in output.
        assert!(!f.iter().any(|x| x.message.contains("short")));
    }

    #[test]
    fn empty_file_has_no_interface() {
        assert!(has(&run(""), Severity::High, "no [Interface]"));
    }

    #[test]
    fn cidr_maths() {
        let c = Cidr::parse("10.0.0.5/24").unwrap();
        assert!(c.has_host_bits());
        assert!(!Cidr::parse("10.0.0.0/24").unwrap().has_host_bits());
        assert!(!Cidr::parse("0.0.0.0/0").unwrap().has_host_bits());
        assert!(c.overlaps(&Cidr::parse("10.0.0.200").unwrap()));
        assert!(!c.overlaps(&Cidr::parse("10.0.1.0/24").unwrap()));
        assert!(!c.overlaps(&Cidr::parse("::/0").unwrap()), "v4 and v6 never overlap");
        assert!(Cidr::parse("fd00::/64").unwrap().overlaps(&Cidr::parse("fd00::1").unwrap()));
        assert!(Cidr::parse("fd00::1/64").unwrap().has_host_bits());
    }

    #[test]
    fn endpoints() {
        assert!(check_endpoint("vpn.example.org:51820").is_ok());
        assert!(check_endpoint("[2001:db8::1]:51820").is_ok());
        assert!(check_endpoint("2001:db8::1").is_err());
        assert!(check_endpoint("host:0").is_err());
    }

    #[test]
    fn mode_check() {
        assert!(check_mode(0o600).is_none());
        assert!(check_mode(0o100644).is_some());
    }

    #[test]
    fn bom_and_crlf_are_handled() {
        let text = format!("\u{feff}[Interface]\r\nPrivateKey = {PRIV}\r\n");
        let f = run(&text);
        assert!(f.is_empty(), "{f:?}");
    }
}
