//! Lynis-Bericht in verständlicher Form (nur Linux).
//!
//! Lynis schreibt für Fachleute, auf Englisch und mit Blick auf Server. Vigil erklärt die
//! Punkte in einfachen Worten, fasst Wiederholungen zusammen und lässt weg, was auf einem
//! Arbeitsplatzrechner keinen Nutzen hat.

use crate::i18n::Text;
use crate::tr;
use std::collections::HashSet;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    pub id: String,
    /// Originaltext von Lynis
    pub text: String,
}

/// Ergebnis aus lynis-report.dat.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub hardening_index: Option<u32>,
    pub warnings: Vec<Entry>,
    pub suggestions: Vec<Entry>,
}

/// Wertet `/var/log/lynis-report.dat` aus (`hardening_index`, `warning[]`, `suggestion[]`).
pub fn parse(text: &str) -> Report {
    let mut r = Report::default();
    let entry = |v: &str| {
        // Format: TEST-ID|Text|Details|Lösung|
        let f: Vec<&str> = v.split('|').map(str::trim).collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("");
        let mut text = get(1).to_string();
        if !get(2).is_empty() && get(2) != "-" {
            text.push_str(&format!(" ({})", get(2)));
        }
        // Manche Kennungen tragen einen Zusatz: `MAIL-8820:disable_vrfy_command`
        Entry { id: get(0).split(':').next().unwrap_or("").to_string(), text }
    };
    // Ausstehende Sicherheitsupdates zeigt Vigil schon selbst unter „Updates“, samt Knopf
    let shown_elsewhere = |e: &Entry| e.id == "PKGS-7392";
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("hardening_index=") {
            r.hardening_index = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("warning[]=") {
            r.warnings.push(entry(v));
        } else if let Some(v) = line.strip_prefix("suggestion[]=") {
            r.suggestions.push(entry(v));
        }
    }
    r.warnings.retain(|e| !shown_elsewhere(e));
    r.suggestions.retain(|e| !shown_elsewhere(e));
    r
}

/// Warnungen ohne echtes Risiko: Vigil zeigt sie als Hinweis statt als Warnung.
pub fn is_minor(e: &Entry) -> bool {
    matches!(e.id.as_str(), "MAIL-8818" | "NAME-4018" | "NAME-4210" | "NETW-2705" | "LOGG-2138" | "LOGG-2142" | "LOGG-2152" | "KRNL-5830")
}

/// Erklärte Warnungen, jede Aussage nur einmal.
pub fn explain_warnings(v: &[Entry]) -> Vec<Text> {
    unique(v.iter().map(|e| warning_text(e).unwrap_or_else(|| original(e))))
}

/// Erklärte Vorschläge und die Zahl der weggelassenen. Was schon als Warnung dasteht, wird
/// nicht wiederholt.
pub fn explain_suggestions(v: &[Entry], warnings: &[Entry]) -> (Vec<Text>, usize) {
    let warned: HashSet<&str> = warnings.iter().map(|e| e.id.as_str()).collect();
    let open: Vec<&Entry> = v.iter().filter(|e| !warned.contains(e.id.as_str())).collect();
    let useful: Vec<&&Entry> = open.iter().filter(|e| !not_for_desktops(&e.id)).collect();
    let skipped: HashSet<&str> = open.iter().filter(|e| not_for_desktops(&e.id)).map(|e| e.id.as_str()).collect();
    (unique(useful.iter().map(|e| suggestion_text(e).unwrap_or_else(|| original(e)))), skipped.len())
}

fn unique(v: impl Iterator<Item = Text>) -> Vec<Text> {
    let mut seen = HashSet::new();
    v.filter(|t| seen.insert(t.de.clone())).collect()
}

/// Für unbekannte Punkte: Thema in der eigenen Sprache, dahinter der Originaltext
fn original(e: &Entry) -> Text {
    let area = match e.id.split('-').next().unwrap_or("") {
        "AUTH" => tr!("Anmeldung und Benutzer", "Login and users"),
        "BOOT" => tr!("Systemstart", "System start"),
        "CONT" => tr!("Container (z. B. Docker)", "Containers (e.g. Docker)"),
        "CRYP" => tr!("Verschlüsselung", "Encryption"),
        "DBS" => tr!("Datenbank", "Database"),
        "FILE" | "HOME" => tr!("Dateien und Ordner", "Files and folders"),
        "FIRE" => tr!("Firewall", "Firewall"),
        "HTTP" | "PHP" | "SQD" => tr!("Webserver", "Web server"),
        "INSE" => tr!("Veraltete Netzwerkdienste", "Outdated network services"),
        "KRNL" => tr!("Systemkern", "System kernel"),
        "MAIL" => tr!("Mailserver", "Mail server"),
        "NAME" | "NETW" | "DNS" | "SNMP" => tr!("Netzwerk", "Network"),
        "PKGS" | "DEB" => tr!("Programme und Updates", "Programs and updates"),
        "SSH" => tr!("Fernzugriff (SSH)", "Remote access (SSH)"),
        "TIME" => tr!("Uhrzeit", "System time"),
        _ => tr!("System", "System"),
    };
    let text = if e.id.is_empty() { e.text.clone() } else { format!("{} [{}]", e.text, e.id) };
    tr!("{}: Lynis meldet auf Englisch „{}“", "{}: Lynis reports \"{}\"", area, text)
}

fn warning_text(e: &Entry) -> Option<Text> {
    Some(match e.id.as_str() {
        "AUTH-9204" => tr!(
            "Mehrere Benutzerkonten haben volle Administratorrechte (Kennung 0). Normal ist nur „root“. Bitte prüfen lassen, wer das zweite Konto angelegt hat.",
            "Several user accounts have full administrator rights (UID 0). Only \"root\" is normal. Please have someone check who created the other account."
        ),
        "AUTH-9208" => tr!("Zwei Benutzerkonten teilen sich dieselbe Kennung und damit dieselben Rechte.", "Two user accounts share the same ID and therefore the same rights."),
        "AUTH-9218" | "AUTH-9254" | "AUTH-9283" => tr!(
            "Mindestens ein Benutzerkonto hat kein Passwort. Bitte ein Passwort setzen oder das Konto sperren.",
            "At least one user account has no password. Please set a password or lock the account."
        ),
        "AUTH-9212" | "AUTH-9216" => tr!("Die Liste der Benutzergruppen enthält Fehler (Datei /etc/group).", "The list of user groups contains errors (file /etc/group)."),
        "BOOT-5184" | "BOOT-5263" => tr!(
            "Ein Programm, das beim Systemstart läuft, darf von jedem Benutzer verändert werden. Das sollte nur der Administrator dürfen.",
            "A program that runs at system start can be changed by any user. Only the administrator should be able to do that."
        ),
        "DBS-1816" => tr!("Die Datenbank MySQL hat kein Administrator-Passwort.", "The MySQL database has no administrator password."),
        "FIRE-4512" => tr!("Die Firewall ist geladen, hat aber keine Regeln und filtert deshalb nichts.", "The firewall is loaded but has no rules, so it filters nothing."),
        "KRNL-5830" => tr!("Nach einem Update ist ein Neustart nötig, damit es vollständig wirkt.", "A restart is needed for an update to take full effect."),
        "MAIL-8818" => tr!(
            "Auf diesem PC läuft ein Mailserver (Postfix). Er verrät beim Verbinden seinen Namen und das Betriebssystem. Das ist kein Virus und kein akutes Risiko. Wer keinen eigenen Mailserver braucht, kann Postfix entfernen.",
            "A mail server (Postfix) is running on this PC. When something connects, it reveals its name and the operating system. This is not a virus and not an acute risk. If you do not need your own mail server, you can remove Postfix."
        ),
        "NAME-4018" => tr!("Die Netzwerkeinstellungen enthalten doppelte Suchangaben (Datei /etc/resolv.conf).", "The network settings contain duplicate search entries (file /etc/resolv.conf)."),
        "NETW-2704" => tr!("Ein eingetragener Namensserver antwortet nicht. Internetseiten können dadurch langsamer laden.", "A configured name server does not respond. Websites may load more slowly."),
        "NETW-2705" => tr!("Es antwortet nur ein Namensserver. Fällt er aus, sind Internetseiten nicht erreichbar.", "Only one name server responds. If it fails, websites cannot be reached."),
        "NETW-3014" | "NETW-3015" => tr!(
            "Ein Netzwerkanschluss liest den gesamten Datenverkehr mit. Das ist bei virtuellen Maschinen und Containern normal, sonst nicht.",
            "A network interface reads all traffic. This is normal with virtual machines and containers, otherwise it is not."
        ),
        "PKGS-7384" | "PKGS-7390" => tr!("Die Paketverwaltung meldet Fehler. Programme und Updates lassen sich dadurch vielleicht nicht installieren.", "The package manager reports errors. Programs and updates may fail to install."),
        "PKGS-7388" => tr!("Es ist keine Quelle für Sicherheitsupdates eingerichtet.", "No source for security updates is configured."),
        "SCHD-7704" => tr!("Zeitgesteuerte Aufgaben haben falsche Dateirechte. Andere Benutzer könnten sie verändern.", "Scheduled tasks have wrong file permissions. Other users could change them."),
        "TIME-3185" => tr!("Die Uhrzeit wurde länger nicht mit dem Internet abgeglichen.", "The clock has not been synchronized with the internet for a while."),
        "TOOL-5104" => tr!("Fail2ban ist installiert, aber es ist kein Schutz darin eingeschaltet.", "Fail2ban is installed, but none of its protections are turned on."),
        _ => return None,
    })
}

/// Vorschläge, die auf einem Arbeitsplatzrechner nichts bringen (Server, Mehrbenutzerbetrieb,
/// reine Protokollierung) oder die Vigil selbst schon abdeckt.
fn not_for_desktops(id: &str) -> bool {
    matches!(
        id,
        // Zusatzpakete für Verwalter von Servern
        "DEB-0280" | "DEB-0285" | "DEB-0510" | "DEB-0520" | "DEB-0810" | "DEB-0811" | "DEB-0831" | "DEB-0870" | "DEB-0875"
        | "PKGS-7370" | "PKGS-7394" | "PKGS-7398" | "TOOL-5002" | "FINT-4350" | "HRDN-7230"
        // Startpasswort, getrennte Laufwerke, Passwortablauf, strengere Rechte für neue Dateien
        | "BOOT-5122" | "BOOT-5180" | "BOOT-5264" | "FILE-6310" | "AUTH-9230" | "AUTH-9282" | "AUTH-9284" | "AUTH-9286" | "AUTH-9328"
        // Protokollierung und Hinweistexte für Firmen
        | "LOGG-2154" | "LOGG-2190" | "BANN-7126" | "BANN-7130" | "ACCT-9622" | "ACCT-9626" | "ACCT-9628" | "ACCT-9630"
        // Würde normale Funktionen abschalten oder betrifft nur Entwickler
        | "USB-1000" | "STRG-1846" | "HRDN-7222" | "NAME-4028" | "NAME-4404" | "PHP-2376" | "KRNL-5820" | "FILE-6354" | "FILE-6430"
    )
}

fn suggestion_text(e: &Entry) -> Option<Text> {
    Some(match e.id.as_str() {
        "AUTH-9222" | "AUTH-9226" | "AUTH-9228" => tr!("Benutzerliste: Die Dateien mit Benutzern und Gruppen enthalten kleine Unstimmigkeiten.", "User list: The files with users and groups contain small inconsistencies."),
        "AUTH-9262" => tr!("Passwörter: Linux kann schwache Passwörter beim Ändern ablehnen. Dafür fehlt ein Zusatzpaket (libpam-pwquality).", "Passwords: Linux can reject weak passwords when they are changed. An add-on package (libpam-pwquality) is missing."),
        "DEB-0880" => tr!("Fernzugriff: Fail2ban sperrt Angreifer nach mehreren falschen Anmeldungen. Das lohnt sich nur, wenn der PC aus dem Internet erreichbar ist.", "Remote access: Fail2ban blocks attackers after several failed logins. This is only useful if the PC can be reached from the internet."),
        "FILE-6362" | "FILE-6363" => tr!("Ordner für Zwischendateien: Andere Benutzer können dort fremde Dateien löschen.", "Folder for temporary files: Other users can delete files there that are not theirs."),
        "FILE-7524" => tr!("Dateirechte: Einige Systemdateien sind für alle Benutzer lesbar, obwohl das nicht nötig ist. Wichtig nur, wenn mehrere Personen den PC nutzen.", "File permissions: Some system files can be read by all users although this is not necessary. Only matters if several people use the PC."),
        "FIRE-4590" => tr!("Firewall: Es ist keine aktiv. Einschalten lässt sie sich oben unter „Netzwerk“.", "Firewall: None is active. You can turn it on above under \"Network\"."),
        "HOME-9304" | "HOME-9306" => tr!("Persönliche Ordner: Andere Benutzer dieses PCs können in mindestens einen hineinsehen.", "Personal folders: Other users of this PC can look into at least one of them."),
        "KRNL-6000" => tr!("Systemkern: Einige Schutzeinstellungen des Systemkerns lassen sich strenger stellen.", "System kernel: Some protection settings of the system kernel can be made stricter."),
        "MAIL-8820" => tr!("Mailserver: Postfix verrät auf Anfrage, welche Benutzer es gibt. Wer Postfix nicht braucht, kann es entfernen.", "Mail server: Postfix reveals on request which users exist. If you do not need Postfix, you can remove it."),
        "NETW-3200" => tr!("Netzwerk: Vier selten benutzte Übertragungsarten (DCCP, SCTP, RDS, TIPC) sind möglich. Zu Hause braucht sie fast niemand, sie lassen sich abschalten.", "Network: Four rarely used protocols (DCCP, SCTP, RDS, TIPC) are available. Hardly anyone needs them at home, they can be turned off."),
        "PKGS-7346" => tr!("Aufräumen: Von entfernten Programmen sind noch alte Einstellungen übrig. Sie können gelöscht werden.", "Clean-up: Old settings of removed programs are still there. They can be deleted."),
        "PKGS-7420" => tr!("Updates: Linux kann Sicherheitsupdates von selbst installieren. Das ist zurzeit nicht eingerichtet.", "Updates: Linux can install security updates by itself. This is currently not set up."),
        "PRNT-2307" => tr!("Drucker: Die Druckereinstellungen sind für alle Benutzer dieses PCs lesbar.", "Printer: The printer settings can be read by all users of this PC."),
        "SSH-7408" => tr!("Fernzugriff (SSH): Einige Einstellungen lassen sich strenger stellen. Wer keinen Fernzugriff braucht, kann ihn abschalten.", "Remote access (SSH): Some settings can be made stricter. If you do not need remote access, you can turn it off."),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "hardening_index=62\n\
        warning[]=MAIL-8818|Found some information disclosure in SMTP banner (OS or software name)|-|-|\n\
        suggestion[]=MAIL-8818|You are advised to hide the mail_name|-|-|\n\
        suggestion[]=DEB-0520|As root run 'ecryptfs-migrate-home --user a'|-|-|\n\
        suggestion[]=DEB-0520|As root run 'ecryptfs-migrate-home --user b'|-|-|\n\
        suggestion[]=NETW-3200|Determine if protocol 'dccp' is really needed on this system|-|-|\n\
        suggestion[]=NETW-3200|Determine if protocol 'sctp' is really needed on this system|-|-|\n\
        suggestion[]=MAIL-8820:disable_vrfy_command|Disable the 'VRFY' command|disable_vrfy_command=no|text:x|\n\
        suggestion[]=XYZ-1|Something new|detail|-|\n";

    #[test]
    fn parses_report() {
        let r = parse(R);
        assert_eq!(r.hardening_index, Some(62));
        assert_eq!((r.warnings.len(), r.suggestions.len()), (1, 7));
        assert_eq!(r.suggestions[5].id, "MAIL-8820");
        assert_eq!(r.suggestions[6].text, "Something new (detail)");
    }

    #[test]
    fn explains_groups_and_skips() {
        let r = parse(R);
        assert!(is_minor(&r.warnings[0]));
        assert!(explain_warnings(&r.warnings)[0].de.contains("Mailserver"));
        let (s, skipped) = explain_suggestions(&r.suggestions, &r.warnings);
        assert_eq!((s.len(), skipped), (3, 1));
        // Unbekanntes geht nie verloren
        assert!(s[2].de.contains("Something new (detail) [XYZ-1]"));
        assert!(!is_minor(&Entry { id: "AUTH-9204".into(), text: String::new() }));
    }
}
