//! Nachprüfung einzelner Funde, bevor sie gemeldet werden.
//!
//! Die Zusatz-Signaturen von Sanesecurity beschreiben Betrugsmails, gefälschte Webseiten und
//! Anhänge. Viele bestehen nur aus ein paar Wörtern oder Zeichen, die in beliebigem Abstand
//! nacheinander vorkommen müssen. In langen Textdateien (Protokolle, Gesprächsmitschriften,
//! Notizen) passiert das zufällig, oder der Text handelt selbst von Schadsoftware. Schaden
//! kann so eine Datei nicht anrichten: Sie öffnet sich im Texteditor, ohne Verknüpfungen,
//! Formulare oder Skripte.
//!
//! Ein Fund entfällt deshalb nur, wenn alles zutrifft:
//! 1. Es ist eine Muster-Signatur von Sanesecurity. Prüfsummen bekannter Schadprogramme
//!    (exakte Treffer) und alles von ClamAV selbst bleiben immer stehen.
//! 2. Die Dateiendung gehört zu einem reinen Textformat. Mails, Postfächer ohne Endung,
//!    Webseiten, Office-Dateien, CSV und Skripte gehören nicht dazu.
//! 3. Der Inhalt ist wirklich Text (keine Nullbytes).
//!
//! Lässt sich das nicht nachweisen, etwa weil die Datei nicht lesbar ist, bleibt der Fund.

use crate::clamd;
use crate::fsutil;
use crate::types::Config;
use std::io::{ErrorKind, Read};
use std::path::Path;

const PATTERN_PREFIX: &str = "Sanesecurity.";
/// Prüfsummen ganzer Dateien: kein Zufall möglich
const HASH_PREFIXES: &[&str] = &["Sanesecurity.MalwareHash", "Sanesecurity.Rogue"];

/// Endungen, die überall als reiner Text geöffnet werden.
const TEXT_EXTENSIONS: &[&str] = &["txt", "text", "log", "md", "markdown", "json", "jsonl", "ndjson"];

/// Zufälliger Mustertreffer in einer reinen Textdatei?
pub fn is_harmless_text_hit(path: &Path, signature: &str) -> bool {
    is_pattern(signature) && has_text_extension(path) && is_plain_text(path)
}

/// Muss ein Fund nicht gemeldet werden? Gilt für harmlose Textdateien und für Dateien, die der
/// Benutzer freigegeben hat (sha256 in der allowlist). Für Prüfungen, die nur Pfad und
/// Signatur liefern (Echtzeitschutz, USB-Wächter, Download-Wächter).
pub fn is_ignored(cfg: &Config, path: &Path, signature: &str) -> bool {
    is_harmless_text_hit(path, signature) || is_allowed(cfg, path)
}

fn is_allowed(cfg: &Config, path: &Path) -> bool {
    if cfg.allowlist.is_empty() {
        return false;
    }
    let sha = clamd::open_for_scan(path).ok().and_then(|mut f| fsutil::sha256_reader(&mut f).ok());
    sha.is_some_and(|s| cfg.allowlist.iter().any(|a| a.sha256 == s))
}

fn is_pattern(signature: &str) -> bool {
    signature.starts_with(PATTERN_PREFIX) && !HASH_PREFIXES.iter().any(|p| signature.starts_with(p))
}

fn has_text_extension(path: &Path) -> bool {
    // Abgelegte Protokolle tragen eine Nummer am Ende (server.log.1)
    let numbered = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.bytes().all(|b| b.is_ascii_digit()));
    let path = if numbered { path.with_extension("") } else { path.to_path_buf() };
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| TEXT_EXTENSIONS.iter().any(|t| t.eq_ignore_ascii_case(e)))
}

fn is_plain_text(path: &Path) -> bool {
    let Ok(mut f) = clamd::open_for_scan(path) else { return false };
    if !f.metadata().is_ok_and(|m| m.is_file() && m.len() <= clamd::MAX_SCAN_SIZE) {
        return false;
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) if buf[..n].contains(&0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AllowEntry;
    use std::fs;
    use std::path::PathBuf;

    const PHISH: &str = "Sanesecurity.Phishing.Fake.32721.BadQr.w8.UNOFFICIAL";

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("vigil-hitfilter-{name}-{}", std::process::id()));
            fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        fn file(&self, name: &str, data: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            fs::write(&p, data).unwrap();
            p
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn muster_in_textdatei_entfaellt() {
        let d = Dir::new("text");
        for name in ["chat.txt", "CHAT.TXT", "notiz.md", "lauf.log", "lauf.log.1", "chat.jsonl", "spur.ndjson.12"] {
            assert!(is_harmless_text_hit(&d.file(name, "W-8BEN für guidance, QR code".as_bytes()), PHISH), "{name}");
        }
        assert!(is_harmless_text_hit(&d.file("chat.jsonl", b"text"), "Sanesecurity.Malware.1.7zHeur.UNOFFICIAL"));
    }

    #[test]
    fn mails_und_webseiten_bleiben() {
        let d = Dir::new("mail");
        for name in ["INBOX", "mail.eml", "seite.html", "seite.htm", "bild.svg", "a.js", "a.csv", "a.txt.html", "a.pdf", "a.exe.1", "1"] {
            assert!(!is_harmless_text_hit(&d.file(name, b"W-8BEN guidance QR code"), PHISH), "{name}");
        }
    }

    #[test]
    fn andere_signaturen_bleiben() {
        let d = Dir::new("sig");
        let p = d.file("a.txt", b"text");
        for sig in ["Eicar-Test-Signature", "Sanesecurity.MalwareHash.Test.UNOFFICIAL", "Sanesecurity.Rogue.0hr.1.UNOFFICIAL", "Win.Trojan.Agent-1", "Heuristics.Phishing.Email.SpoofedDomain"] {
            assert!(!is_harmless_text_hit(&p, sig), "{sig}");
        }
    }

    #[test]
    fn kein_text_oder_nicht_lesbar_bleibt() {
        let d = Dir::new("bin");
        assert!(!is_harmless_text_hit(&d.file("a.txt", b"MZ\0\0W-8BEN"), PHISH));
        assert!(!is_harmless_text_hit(&d.0.join("fehlt.txt"), PHISH));
    }

    #[test]
    fn freigegebene_datei_wird_nicht_gemeldet() {
        let d = Dir::new("allow");
        let p = d.file("Setup.exe", b"abc");
        let mut cfg = Config::default();
        assert!(!is_ignored(&cfg, &p, "Win.Trojan.Agent-1"));
        cfg.allowlist.push(AllowEntry {
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            path: p.display().to_string(),
            signature: "Win.Trojan.Agent-1".into(),
            added_at: String::new(),
        });
        assert!(is_ignored(&cfg, &p, "Win.Trojan.Agent-1"));
        assert!(!is_ignored(&cfg, &d.file("neu.exe", b"abcd"), "Win.Trojan.Agent-1"));
    }
}
