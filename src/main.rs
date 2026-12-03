use std::io::Read;
use std::process::ExitCode;

use wglint::{check, check_mode, parse, Finding, Severity};

/// Refuse huge inputs: a WireGuard config is a few KB, so anything bigger is the wrong file.
const MAX_BYTES: u64 = 1024 * 1024;

const USAGE: &str = "usage: wglint <wg0.conf>... (use - for stdin)\n\
exit code: 0 = nothing above INFO, 1 = a WARN or HIGH, 2 = bad argument or unreadable file";

fn read_input(path: &str) -> Result<(String, Option<Finding>), String> {
    let mut buf = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))] // only set on Unix
    let mut mode_finding = None;
    if path == "-" {
        std::io::stdin().take(MAX_BYTES + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    } else {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("not a regular file".into());
        }
        // Permission bits only mean something on Unix; Windows uses ACLs instead.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            mode_finding = check_mode(meta.permissions().mode());
        }
        #[cfg(not(unix))]
        let _ = check_mode;
        file.take(MAX_BYTES + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    }
    if buf.len() as u64 > MAX_BYTES {
        return Err("file is over 1 MB; that is not a WireGuard config".into());
    }
    let text = String::from_utf8(buf).map_err(|_| "file is not UTF-8 text".to_string())?;
    Ok((text, mode_finding))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    let mut worst: Option<Severity> = None;
    let mut bad_input = false;
    for path in &args {
        let (text, mode_finding) = match read_input(path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("wglint: {path}: {e}");
                bad_input = true;
                continue;
            }
        };
        let (sections, mut findings) = parse(&text);
        findings.extend(check(&sections));
        findings.extend(mode_finding);
        findings.sort_by_key(|f| (f.severity, f.line));

        let peers = sections.iter().filter(|s| s.name == "peer").count();
        let count = |s| findings.iter().filter(|f| f.severity == s).count();
        if args.len() > 1 {
            println!("== {path}");
        }
        for f in &findings {
            let at = if f.line == 0 { "file".to_string() } else { format!("line {}", f.line) };
            println!("{:<5} {at}: {}", f.severity, f.message);
        }
        println!("summary: peers: {peers}; {} high, {} warn, {} info",
            count(Severity::High), count(Severity::Warn), count(Severity::Info));
        if let Some(top) = findings.first() {
            worst = Some(worst.map_or(top.severity, |w| w.min(top.severity)));
        }
    }

    if bad_input {
        ExitCode::from(2)
    } else if matches!(worst, Some(Severity::High | Severity::Warn)) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
