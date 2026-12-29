//! Nachprüfung der rkhunter-Warnungen (nur Linux).
//!
//! rkhunter meldet vieles, was auf einem Arbeitsplatzrechner normal ist. Vigil lässt eine
//! Warnung nur weg, wenn sich die harmlose Ursache am System nachweisen lässt. Alles, was
//! sich nicht nachweisen lässt oder ein unbekanntes Format hat, bleibt stehen.

use crate::i18n::Text;
use crate::tr;
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Eine Warnung: Kopfzeile und Folgezeilen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub head: String,
    pub lines: Vec<String>,
}

impl Warning {
    pub fn text(&self) -> String {
        std::iter::once(&self.head).chain(&self.lines).map(String::as_str).collect::<Vec<_>>().join(" ")
    }

    /// Kurze Erklärung in der eigenen Sprache, dahinter der Originaltext
    pub fn explain(&self) -> Text {
        let what = if self.head == HEAD_CHANGED {
            tr!("Geänderte Systemdatei, die nicht zum installierten Paket passt", "Changed system file that does not match the installed package")
        } else if replaced_by_script(&self.head).is_some() {
            tr!("Programm wurde durch ein Skript ersetzt", "Program was replaced by a script")
        } else if self.head.starts_with("Hidden ") {
            tr!("Versteckte Datei oder versteckter Ordner", "Hidden file or folder")
        } else if self.head == HEAD_DEV {
            tr!("Ungewöhnliche Datei im Arbeitsspeicher (/dev)", "Unusual file in memory (/dev)")
        } else if self.head == HEAD_SHM {
            tr!("Ungewöhnlich großer gemeinsamer Speicherbereich", "Unusually large shared memory segment")
        } else {
            tr!("Meldung von rkhunter", "Message from rkhunter")
        };
        tr!("{}: {}", "{}: {}", what, self.text())
    }

    /// Geänderte Dateieigenschaften: Nur dagegen hilft ein neuer Ausgangsstand.
    pub fn is_file_change(&self) -> bool {
        self.head.starts_with(HEAD_CHANGED)
    }
}

const HEAD_CHANGED: &str = "The file properties have changed:";
const HEAD_SHM: &str = "The following suspicious (large) shared memory segments have been found:";
const HEAD_DEV: &str = "Suspicious file types found in /dev:";
const HEAD_HIDDEN: &str = "Hidden file found: ";

/// Zerlegt die Ausgabe von `rkhunter --rwo` (Folgezeilen sind eingerückt).
pub fn parse(out: &str) -> Vec<Warning> {
    let mut v: Vec<Warning> = Vec::new();
    for line in out.lines() {
        if let Some(w) = line.strip_prefix("Warning:") {
            v.push(Warning { head: w.trim().to_string(), lines: Vec::new() });
        } else if line.starts_with(char::is_whitespace) && !line.trim().is_empty() {
            if let Some(last) = v.last_mut() {
                last.lines.push(line.trim().to_string());
            }
        }
    }
    v
}

/// Entfernt nachweislich harmlose Meldungen. Liefert die übrigen Warnungen und die Zahl der
/// vollständig entkräfteten.
pub fn filter(warnings: Vec<Warning>, sys: &System) -> (Vec<Warning>, usize) {
    let total = warnings.len();
    let rest: Vec<Warning> = warnings.into_iter().filter_map(|w| check(w, sys)).collect();
    let harmless = total - rest.len();
    (rest, harmless)
}

fn check(mut w: Warning, sys: &System) -> Option<Warning> {
    let harmless = if w.head == HEAD_CHANGED {
        changed_file(&w.lines).is_some_and(|p| sys.is_original(Path::new(p)))
    } else if let Some(p) = replaced_by_script(&w.head) {
        w.lines.is_empty() && sys.is_original(Path::new(p))
    } else if let Some(p) = w.head.strip_prefix(HEAD_HIDDEN).and_then(|r| r.split_once(": ")).map(|x| x.0) {
        w.lines.is_empty() && sys.hidden_file_ok(Path::new(p))
    } else if w.head == HEAD_SHM || w.head == HEAD_DEV {
        // Sammelmeldung: nur die ungeklärten Einträge bleiben
        let shm = w.head == HEAD_SHM;
        let had = !w.lines.is_empty();
        w.lines.retain(|l| !if shm { sys.segment_ok(l) } else { dev_entry_ok(l) });
        had && w.lines.is_empty()
    } else {
        false
    };
    (!harmless).then_some(w)
}

/// Pfad der geänderten Datei, wenn sich nur Inhalt, Größe, Inode oder Zeit geändert haben.
/// Geänderte Rechte, Besitzer oder Verknüpfungsziele erklärt ein Update nicht.
fn changed_file(lines: &[String]) -> Option<&str> {
    const KNOWN: [&str; 6] = [
        "Current hash: ",
        "Stored hash : ",
        "Current inode: ",
        "Current size: ",
        "Current file modification time: ",
        "Stored file modification time : ",
    ];
    let (first, rest) = lines.split_first()?;
    let path = first.strip_prefix("File: ")?.trim();
    rest.iter().all(|l| KNOWN.iter().any(|k| l.starts_with(k)) && !l.contains("Unavailable")).then_some(path)
}

fn replaced_by_script(head: &str) -> Option<&str> {
    head.strip_prefix("The command '")?.split_once("' has been replaced by a script: ").map(|x| x.0)
}

/// Eintrag `<Pfad>: <Dateityp>` unter `/dev`: Symbolbilder der Oberfläche (XApp) und die
/// Sperrdateien von Podman.
fn dev_entry_ok(line: &str) -> bool {
    let Some((path, kind)) = line.split_once(": ") else { return false };
    let Some(name) = path.strip_prefix("/dev/shm/") else { return false };
    let meta = fs::symlink_metadata(path).ok();
    if meta.as_ref().is_some_and(|m| !m.is_file() || m.mode() & 0o7111 != 0) {
        return false;
    }
    if is_xapp_icon(name) {
        // Die Bilder werden laufend ersetzt; ist es schon weg, zählt der von rkhunter erkannte Typ
        return kind.starts_with("PNG image data,") && (meta.is_none() || starts_with(path, b"\x89PNG\r\n\x1a\n"));
    }
    let owner = match name {
        "libpod_lock" => Some(0),
        _ => name.strip_prefix("libpod_rootless_lock_").and_then(|u| u.parse::<u32>().ok()),
    };
    // Kennung am Anfang der Sperrdatei: LIBPOD_SHM_MAGIC = 0x87D1
    owner.is_some() && kind == "data" && meta.is_some_and(|m| Some(m.uid()) == owner && m.len() < 1 << 20) && starts_with(path, &[0xd1, 0x87, 0, 0])
}

/// `xapp-tmp-0x58e4ab504d30-0.png`
fn is_xapp_icon(name: &str) -> bool {
    name.strip_prefix("xapp-tmp-0x")
        .and_then(|r| r.strip_suffix(".png"))
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(a, n)| {
            !a.is_empty() && a.bytes().all(|b| b.is_ascii_hexdigit()) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        })
}

fn starts_with(path: impl AsRef<Path>, magic: &[u8]) -> bool {
    let mut b = vec![0u8; magic.len()];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut b)).is_ok() && b == magic
}

/// Zeitstempel von `systemd-update-done`: nur Kommentare und `TIMESTAMP_NSEC=<Zahl>`
fn is_update_stamp(text: &str) -> bool {
    let mut stamps = 0;
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).all(|l| {
        stamps += 1;
        l.strip_prefix("TIMESTAMP_NSEC=").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }) && stamps == 1
}

/// Sicherung der Namensauflösung: nur Kommentare und die Angaben aus `resolv.conf(5)`
fn is_resolv_conf(text: &str) -> bool {
    let mut servers = 0;
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])).all(|l| {
        let mut f = l.split_whitespace();
        match f.next() {
            Some("nameserver") => {
                servers += 1;
                f.next().is_some_and(|a| a.split('%').next().is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok()))
            }
            Some("search" | "domain" | "options" | "sortlist") => true,
            _ => false,
        }
    }) && servers > 0
}

/// Ein gemeinsamer Speicherbereich, der auch im Grafikserver eingeblendet ist (Bildpuffer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Buffer {
    id: u64,
    creator: u32,
    size: u64,
    server: PathBuf,
}

/// Zustand des Systems, gegen den die Warnungen geprüft werden.
#[derive(Default)]
pub struct System {
    /// Pfad ohne führenden Schrägstrich -> MD5 laut Paketdatenbank
    sums: HashMap<String, HashSet<String>>,
    buffers: HashSet<Buffer>,
}

impl System {
    pub fn load(buffers: BufferWatch) -> System {
        System { sums: load_sums(Path::new("/var/lib/dpkg/info")), buffers: buffers.finish() }
    }

    /// Gehört die Datei zu einem installierten Paket und stimmt ihr Inhalt damit überein?
    fn is_original(&self, path: &Path) -> bool {
        let Ok(real) = fs::canonicalize(path) else { return false };
        let Ok(m) = fs::metadata(&real) else { return false };
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return false;
        }
        let Some(want) = real.to_str().and_then(|p| self.sums.get(&norm(p))) else { return false };
        md5_file(&real).is_some_and(|h| want.contains(&h))
    }

    fn hidden_file_ok(&self, path: &Path) -> bool {
        let Ok(m) = fs::symlink_metadata(path) else { return false };
        if m.file_type().is_symlink() {
            // Verknüpfung auf eine unveränderte Paketdatei
            return m.uid() == 0 && self.is_original(path);
        }
        if m.file_type().is_socket() || !m.is_file() || m.uid() != 0 || m.mode() & 0o7133 != 0 {
            return false;
        }
        if self.is_original(path) {
            return true;
        }
        if m.len() > 16 * 1024 {
            return false;
        }
        let Ok(text) = fs::read_to_string(path) else { return false };
        match path.to_str() {
            Some("/etc/.updated" | "/var/.updated") => is_update_stamp(&text),
            Some(p) if p.starts_with("/etc/.resolv.conf") => is_resolv_conf(&text),
            _ => false,
        }
    }

    /// Fenster tauschen ihre Bilder über gemeinsamen Speicher mit dem Grafikserver aus. Nur
    /// wenn genau dieser Bereich auch dort eingeblendet war, ist die Meldung geklärt.
    fn segment_ok(&self, line: &str) -> bool {
        let Some(size) = field(line, "Size: ").and_then(parse_size) else { return false };
        let pid = line.starts_with("Process: ").then(|| field(line, "PID: ")).flatten().and_then(|p| p.parse::<u32>().ok());
        let id = field(line, "Segment ID: ").and_then(|p| p.parse::<u64>().ok());
        if pid.is_none() && id.is_none() {
            return false;
        }
        self.buffers.iter().any(|b| {
            pid.is_none_or(|p| p == b.creator)
                && id.is_none_or(|i| i == b.id)
                // rkhunter rundet auf eine Nachkommastelle
                && b.size.abs_diff(size) <= b.size / 15
                && self.is_original(&b.server)
        })
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_once(key)?.1.split_whitespace().next()
}

/// `4.0MB` -> Byte
fn parse_size(s: &str) -> Option<u64> {
    let (n, f) = [("KB", 1u64 << 10), ("MB", 1 << 20), ("GB", 1 << 30)].iter().find_map(|(u, f)| s.strip_suffix(u).map(|n| (n, *f)))?;
    n.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0).map(|v| (v * f as f64) as u64)
}

/// `/bin`, `/sbin` und `/lib*` liegen heute unter `/usr`; ältere Pakete nennen noch den kurzen Pfad.
fn norm(p: &str) -> String {
    let p = p.trim_start_matches('/');
    let top = p.split('/').next().unwrap_or("");
    if matches!(top, "bin" | "sbin" | "lib" | "lib32" | "lib64" | "libx32") {
        format!("usr/{p}")
    } else {
        p.to_string()
    }
}

fn load_sums(dir: &Path) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().extension().is_none_or(|x| x != "md5sums") {
            continue;
        }
        for (sum, path) in fs::read_to_string(e.path()).unwrap_or_default().lines().filter_map(|l| l.split_once("  ")) {
            map.entry(norm(path)).or_default().insert(sum.to_string());
        }
    }
    map
}

fn md5_file(path: &Path) -> Option<String> {
    let mut f = fs::File::open(path).ok()?;
    let mut h = Md5::new();
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf).ok()? {
            0 => break,
            n => h.update(&buf[..n]),
        }
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Beobachtet während der Prüfung, welche Speicherbereiche im Grafikserver eingeblendet sind.
/// Viele davon bestehen nur kurz, eine Abfrage danach käme zu spät.
pub struct BufferWatch {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<HashSet<Buffer>>>,
    thread: Option<JoinHandle<()>>,
}

impl BufferWatch {
    pub fn start() -> BufferWatch {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(HashSet::new()));
        let (s, b) = (stop.clone(), seen.clone());
        let thread = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let now = shared_buffers(&graphics_servers());
                if let Ok(mut g) = b.lock() {
                    g.extend(now);
                }
                thread::park_timeout(Duration::from_secs(1));
            }
        });
        BufferWatch { stop, seen, thread: Some(thread) }
    }

    fn finish(mut self) -> HashSet<Buffer> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
        self.seen.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

/// Laufende Grafikserver im selben IPC-Bereich (nicht die in Containern)
fn graphics_servers() -> Vec<(u32, PathBuf)> {
    let own = fs::read_link("/proc/self/ns/ipc").ok();
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| Some((pid, fs::read_link(format!("/proc/{pid}/exe")).ok()?)))
        .filter(|(_, exe)| matches!(exe.file_name().and_then(|n| n.to_str()), Some("Xorg" | "Xwayland")))
        .filter(|(pid, _)| own.is_some() && fs::read_link(format!("/proc/{pid}/ns/ipc")).ok() == own)
        .collect()
}

fn shared_buffers(servers: &[(u32, PathBuf)]) -> Vec<Buffer> {
    let table = fs::read_to_string("/proc/sysvipc/shm").unwrap_or_default();
    let mut out = Vec::new();
    for (pid, exe) in servers {
        let mapped = mapped_segments(&fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default());
        out.extend(
            segments(&table)
                .filter(|(id, _, _)| mapped.contains(id))
                .map(|(id, creator, size)| Buffer { id, creator, size, server: exe.clone() }),
        );
    }
    out
}

/// `/proc/sysvipc/shm`: Kennung, Erzeuger und Größe
fn segments(table: &str) -> impl Iterator<Item = (u64, u32, u64)> + '_ {
    table.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        Some((f.get(1)?.parse().ok()?, f.get(4)?.parse().ok()?, f.get(3)?.parse().ok()?))
    })
}

/// In `/proc/<pid>/maps` steht bei `/SYSV…` die Kennung des Bereichs an der Stelle der Inode
fn mapped_segments(maps: &str) -> HashSet<u64> {
    maps.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace().skip(4);
            let id = f.next()?.parse().ok()?;
            f.next()?.starts_with("/SYSV").then_some(id)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const CHANGED: &str = "Warning: The file properties have changed:\n         File: /usr/bin/ldd\n         Current hash: 843d\n         Stored hash : 494c\n         Current inode: 53751733    Stored inode: 53741131\n         Current file modification time: 1797868307 (21-Dec-2026 16:51:47)\n         Stored file modification time : 1796236486 (02-Dec-2026 19:34:46)\n";

    #[test]
    fn parses_blocks() {
        let w = parse(&format!("{CHANGED}Warning: Hidden file found: /etc/.updated: ASCII text\n"));
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].lines.len(), 6);
        assert!(w[0].is_file_change() && !w[1].is_file_change());
        assert!(w[0].text().starts_with("The file properties have changed: File: /usr/bin/ldd Current hash"));
    }

    #[test]
    fn only_update_like_changes_are_considered() {
        let mut w = parse(CHANGED).remove(0);
        assert_eq!(changed_file(&w.lines), Some("/usr/bin/ldd"));
        for bad in [
            "Current permissions: 4755    Stored permissions: 0755",
            "Current uid: 1000    Stored uid: 0",
            "Current symbolic link target: '/bin/login' -> '/bin/bash'",
            "Current hash: Unavailable",
        ] {
            w.lines.push(bad.into());
            assert_eq!(changed_file(&w.lines), None, "{bad}");
            w.lines.pop();
        }
    }

    #[test]
    fn unknown_and_unproven_warnings_stay() {
        let out = format!(
            "{CHANGED}Warning: The command '/usr/bin/lwp-request' has been replaced by a script: /usr/bin/lwp-request: Perl script\n\
             Warning: Checking for possible rootkit files and directories [ Warning ]\n\
             Warning: Hidden directory found: /etc/.evil\n\
             Warning: Hidden file found: /etc/.evil: ELF 64-bit\n\
             Warning: Suspicious file types found in /dev:\n         /dev/shm/.x: ELF 64-bit LSB executable\n         /dev/shm/xapp-tmp-0x1-0.png: ELF 64-bit LSB executable\n\
             Warning: The following suspicious (large) shared memory segments have been found:\n         Process: /usr/sbin/sshd    PID: 1    Owner: root    Size: 4.0MB (configured size allowed: 1.0MB)\n"
        );
        let (rest, harmless) = filter(parse(&out), &System::default());
        assert_eq!((rest.len(), harmless), (7, 0));
        assert_eq!(rest[5].lines.len(), 2);
    }

    #[test]
    fn mixed_list_keeps_only_open_entries() {
        let out = "Warning: Suspicious file types found in /dev:\n         /dev/shm/xapp-tmp-0xfffffffffff1-0.png: PNG image data, 64 x 64\n         /dev/shm/.x: data\n";
        let (rest, _) = filter(parse(out), &System::default());
        assert_eq!(rest[0].lines, vec!["/dev/shm/.x: data"]);
        assert!(!is_xapp_icon("xapp-tmp-0x-0.png") && !is_xapp_icon("xapp-tmp-0x1/../a-0.png"));
        assert!(!dev_entry_ok("/dev/shm/libpod_lock_x: data") && !dev_entry_ok("/dev/shm/libpod_rootless_lock_4294967000: data"));
    }

    #[test]
    fn shared_memory_needs_the_graphics_server() {
        // Eine echte Paketdatei steht hier für den Grafikserver
        let server = fs::canonicalize("/usr/bin/env").unwrap();
        let mut sys = System::default();
        sys.sums.insert(norm(server.to_str().unwrap()), HashSet::from([md5_file(&server).unwrap()]));
        sys.buffers.insert(Buffer { id: 50, creator: 5281, size: 67108864, server });
        let l = |pid: u32, size: &str| format!("Process: /usr/bin/a b    PID: {pid}    Owner: nutzer    Size: {size} (configured size allowed: 1.0MB)");
        assert!(sys.segment_ok(&l(5281, "64MB")));
        assert!(!sys.segment_ok(&l(5282, "64MB")), "anderes Programm");
        assert!(!sys.segment_ok(&l(5281, "4.0MB")), "anderer Bereich desselben Programms");
        assert!(sys.segment_ok("Attached segment with no pathname: Owner: x    Segment ID: 50    Attached processes: 2    Size: 64MB (configured"));
        assert!(!sys.segment_ok("Attached segment with no pathname: Owner: x    Segment ID: 51    Attached processes: 2    Size: 64MB (configured"));
        sys.sums.clear();
        assert!(!sys.segment_ok(&l(5281, "64MB")), "veränderter Grafikserver");
    }

    #[test]
    fn reads_segment_tables() {
        let t = "       key      shmid perms                  size  cpid  lpid nattch\n         0         50  1600              67108864  5281  3646      2\n";
        assert_eq!(segments(t).collect::<Vec<_>>(), vec![(50, 5281, 67108864)]);
        let m = "753a2a924000-753a2ad24000 rw-s 00000000 00:01 50                      /SYSV00000000 (deleted)\n7000-8000 r-xp 00000000 08:01 51 /usr/bin/x\n";
        assert_eq!(mapped_segments(m), HashSet::from([50]));
    }

    #[test]
    fn config_contents() {
        assert!(is_update_stamp("# This file\nTIMESTAMP_NSEC=1797415886898251730\n"));
        assert!(!is_update_stamp("# nur Kommentar\n") && !is_update_stamp("TIMESTAMP_NSEC=1\ncurl evil\n") && !is_update_stamp("TIMESTAMP_NSEC=$(x)\n"));
        assert!(is_resolv_conf("# a\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\nsearch .\n"));
        assert!(!is_resolv_conf("nameserver 1.1.1.1\n/bin/sh -i\n") && !is_resolv_conf("nameserver evil\n") && !is_resolv_conf(""));
    }

    #[test]
    fn tampered_or_writable_file_is_not_original() {
        let dir = std::env::temp_dir().join(format!("vigil-rk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a");
        fs::write(&f, "x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        let real = fs::canonicalize("/usr/bin/env").unwrap();
        let mut sys = System::default();
        sys.sums.insert(norm(real.to_str().unwrap()), HashSet::from(["0".repeat(32)]));
        assert!(!sys.is_original(&real), "falsche Prüfsumme");
        sys.sums.insert(norm(f.to_str().unwrap()), HashSet::from([md5_file(&f).unwrap()]));
        if unsafe { libc::geteuid() } != 0 {
            assert!(!sys.is_original(&f), "gehört nicht root");
        }
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(norm("/bin/ls"), "usr/bin/ls");
        assert_eq!(norm("usr/bin/ls"), "usr/bin/ls");
    }

    /// Handprobe am laufenden System: `VIGIL_RK=<Ausgabe> cargo test -p vigil-core rk_live -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn rk_live() {
        let out = fs::read_to_string(std::env::var("VIGIL_RK").unwrap()).unwrap();
        let w = BufferWatch::start();
        thread::sleep(Duration::from_secs(2));
        let (rest, harmless) = filter(parse(&out), &System::load(w));
        println!("harmlos: {harmless}, übrig: {}", rest.len());
        rest.iter().for_each(|r| println!("- {}", r.text()));
    }
}
