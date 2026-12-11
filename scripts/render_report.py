#!/usr/bin/env python3
"""Render the final deliverables of a security-audit run.

Usage:  python3 render_report.py <run_dir> [--pdf] [--previous <findings.json>]

Reads   <run_dir>/inventory.json, recon.json, candidates.json, consolidation.json
        <target>/.security-audit/config.json   (optional project config: accepted risks, extra checklists)
        previous run's findings.json            (auto-detected sibling run dir, or --previous)
Writes  <run_dir>/findings.json            canonical final data (input for the next audit's diff)
        <run_dir>/report.html              professional, self-contained, print-ready report
        <run_dir>/report.md                same report as Markdown
        <run_dir>/remediation-tasks.md     agent-oriented task list
        <run_dir>/report.pdf               only with --pdf and a Chromium-based browser available
Stdlib only, Python >= 3.8.
"""
import argparse
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import (CONFIDENCES, DEPTHS, LEVELS3, OWASP_BUSINESS, OWASP_LIKELIHOOD,  # noqa: E402
                       OWASP_TECHNICAL, SEV_RANK, SEVERITIES, SKILL_VERSION, as_list, compute_severity,
                       cwe_url, dump_json, esc, load_catalog, load_json, mask_deep, md_escape_cell, md_to_html,
                       norm_depth, norm_path, primary_location, similarity, tier_num, _RISK_MATRIX)

# ---------------------------------------------------------------------------
# i18n
# ---------------------------------------------------------------------------
L = {
    "en": {
        "report_title": "Security Assessment Report",
        "report_subtitle": "Static source-code security review",
        "classification": "Confidential",
        "doc_info": "Document information", "contents": "Contents",
        "project": "Project", "target": "Target path", "commit": "Commit", "branch": "Branch",
        "audit_date": "Audit date", "report_version": "Report version", "method": "Method",
        "method_value": "White-box source-code review (static), multi-agent, checklist-driven",
        "prepared_by": "Prepared by", "prepared_by_value": "security-audit skill v%s (Claude Code, multi-agent)",
        "exec_summary": "Executive summary", "overall_risk": "Overall risk rating",
        "key_findings": "Key findings", "key_recs": "Key recommendations",
        "trend": "Trend since previous audit", "no_previous": "No previous audit found - this is the baseline.",
        "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
        "new": "New", "persisting": "Persisting", "resolved": "Resolved", "accepted": "Risk accepted",
        "carried": "Carried over (code unchanged, not re-checked)", "from_audit": "from audit",
        "regressed": "Re-opened",
        "scope_method": "Scope and methodology", "scope": "Scope", "in_scope": "In scope", "out_scope": "Out of scope",
        "tech_stack": "Technology stack", "approach": "Approach", "standards": "Standards and references",
        "limitations": "Limitations", "rating": "Risk rating methodology",
        "system": "System overview and threat model", "architecture": "Architecture",
        "entry_points": "Entry points / attack surface", "assets": "Assets", "trust_boundaries": "Trust boundaries",
        "threats": "Threats (STRIDE)", "dfd": "Data-flow diagram (Mermaid source)", "dfd_figure": "Data-flow diagram with trust boundaries",
        "findings_overview": "Findings overview", "detailed": "Detailed findings",
        "description": "Description", "evidence": "Evidence", "data_flow": "Data flow (source to sink)",
        "attack": "Attack scenario", "impact": "Impact", "recommendation": "Recommendation",
        "fix_sketch": "Fix sketch", "references": "References", "verification": "Independent verification",
        "locations": "Affected location(s)", "confidence": "Confidence", "likelihood": "Likelihood",
        "impact_rating": "Impact", "risk": "Risk (likelihood x impact)", "status": "Status", "check": "Checklist item",
        "effort": "Effort", "cvss": "CVSS v3.1", "cwe": "CWE", "owasp": "OWASP", "stride": "STRIDE",
        "severity": "Severity", "title": "Title", "id": "ID", "location": "Location", "module": "Domain",
        "positives": "Positive observations", "roadmap": "Remediation roadmap", "appendix": "Appendix",
        "coverage": "Checklist coverage", "comparison": "Comparison with previous audit",
        "rejected": "Rejected candidate findings (false positives)", "inventory": "Project inventory",
        "open_questions": "Open questions for the project team",
        "pass": "Pass", "fail": "Finding", "partial": "Partial", "na": "N/A", "not_verified": "Not verified",
        "not_assessed": "Not assessed", "out_of_depth": "Out of scope (depth)",
        "short_details": "%d findings rated low or info are listed in the overview above; their full details are in %s.",
        "short_appendix": "Checklist coverage per check and the rejected candidates are in the full report %s.",
        "audit_mode": "Audit mode", "mode_full": "Full audit of all files in scope",
        "mode_incremental": "Incremental: %(to_audit)d of %(in_paths)d files audited (changed since %(base)s, plus direct neighbours); %(unchanged)d unchanged files taken from the earlier audit",
        "mode_paths": "Limited to paths",
        "limit_incremental": "Incremental audit: unchanged files were not re-read. Interactions with changed code were followed one step (direct callers/callees); deeper effects of a change on unchanged code can be missed. Findings in unchanged files are carried over unverified.",
        "depth": "Audit depth", "depth_basis": "Basic - P1 checks (frequently exploited, quick to find)",
        "depth_standard": "Standard - P1 and P2 checks (professional review)",
        "depth_gruendlich": "Thorough - P1 to P3 checks incl. defense in depth, plus attack chains",
        "confirmed": "Confirmed", "likely": "Likely", "possible": "Possible", "unverified": "Unverified",
        "low_l": "Low", "medium_l": "Medium", "high_l": "High",
        "phase": "Phase", "items": "Findings", "reason": "Reason", "previous_id": "Previous ID",
        "language": "Language", "files": "Files", "loc": "Lines of code", "share": "Share",
        "frameworks": "Frameworks", "count": "Count", "none": "None.",
        "prereq": "Shared prerequisites", "no_findings": "No findings in this category.",
        "verdict": "Verdict", "page": "Page",
        "matrix_caption": "Rows: likelihood of a successful attack - columns: impact (NIST 800-30, course matrix).",
        "not_confirmed": "not confirmed (no verified finding)", "risk_level": "Risk level", "principles": "Security principles violated", "found_by_verifier": "found during verification",
        "kingdom": "Kingdom (7+1 Kingdoms)", "defect_type": "Defect type",
        "bug": "Security bug (implementation)", "flaw": "Security design flaw",
        "sec_req": "Security requirement", "treatment": "Risk treatment",
        "reduce": "Reduce", "avoid": "Avoid", "accept": "Accept", "transfer": "Transfer",
        "defense_in_depth": "Defense in depth / infrastructure", "owasp_rr": "OWASP Risk Rating",
        "basis": {"risk-matrix": "risk matrix", "cvss": "CVSS band", "override": "manual override", "auditor": "auditor estimate"},
        "required_action": "Required action", "benefit": "Benefit for attacker", "existing_controls": "Existing controls",
        "element": "Element", "vulnerability": "Vulnerability", "threat_agent": "Threat agent",
        "not_vuln": "no (controls sufficient)", "nist_tables": "NIST 800-30 definitions (as taught)",
        "cvss_note": "CVSS v3.1 (supplementary technical score)",
        "risk_action": {
            "critical": "Absolute need for corrective measures; an existing system should no longer be operated until corrective actions are implemented.",
            "high": "Strong need for corrective measures; an existing system may continue to operate if really needed, but corrective actions should be implemented as soon as possible (days to at most a few weeks).",
            "medium": "Corrective actions are needed and should be implemented within a reasonable time (e.g. next major release).",
            "low": "The system's decision authorities must determine whether corrective actions are needed or decide to accept the risk.",
            "info": "The risk can be accepted.",
        },
        "lk_def": {
            "high": "The threat agent is highly motivated and sufficiently capable, and controls to prevent the risk from occurring are ineffective.",
            "medium": "The threat agent is motivated and capable, but controls are in place that may impede successful materialization of the risk.",
            "low": "The threat agent lacks motivation or capability, or controls are in place to prevent or at least significantly impede the risk from occurring.",
        },
        "im_def": {
            "high": "May result in the highly costly loss of major tangible assets or resources; may significantly violate, harm, or impede the organization's mission, reputation, or interest; or may result in human death or serious injury.",
            "medium": "May result in the costly loss of tangible assets or resources; may violate, harm, or impede the organization's mission, reputation, or interest; or may result in human injury.",
            "low": "May result in the loss of some tangible assets or resources, or may noticeably affect the organization's mission, reputation, or interest.",
        },
        "phase_names": {
            "critical": "Immediately - do not operate until fixed (critical)",
            "high": "As soon as possible - days to a few weeks (high)",
            "medium": "Within reasonable time - next major release (medium)",
            "low": "Decide: fix or formally accept (low)",
            "info": "Optional hardening (info)",
        },
        "sev_def": {
            "critical": "Directly exploitable, typically remotely and without authentication; full compromise of data or system. Fix immediately.",
            "high": "Exploitable with low effort; significant confidentiality/integrity/availability impact. Fix before next release.",
            "medium": "Exploitable under specific conditions or with limited impact. Fix in a planned release.",
            "low": "Minor impact or hard to exploit; defense-in-depth weakness. Fix when convenient.",
            "info": "No direct security impact; hardening or best-practice deviation.",
        },
        "approach_steps": [
            "**Inventory and reconnaissance** - deterministic inventory of languages, frameworks, manifests, configuration and CI files; a reconnaissance agent derived architecture, entry points, assets, trust boundaries, project conventions and a STRIDE threat model.",
            "**Checklist-driven domain audits** - one independent auditor agent per security domain worked through every checklist item (source-to-sink tracing, configuration review, design review) and recorded a pass/fail/N/A verdict per item.",
            "**Adversarial verification** - every candidate finding was re-examined by a separate verifier agent that tried to refute it (reachability, attacker control, existing mitigations); refuted candidates are listed in the appendix.",
            "**Consolidation and rating** - duplicates were merged; every finding was rated by likelihood and impact (NIST 800-30, OWASP Risk Rating where needed) and placed in the five-level risk matrix; a CVSS v3.1 base score was added for reference; results were compared with the previous audit.",
        ],
        "limitations_default": [
            "Static analysis only: the application was not executed, no dynamic/penetration testing was performed.",
            "Automated LLM-based review: false negatives are possible; findings marked 'possible' need manual confirmation.",
            "Third-party dependencies were assessed only by manifest/version inspection, not by full source review.",
            "Infrastructure, network and operational security outside the repository were out of scope.",
        ],
        "standards_list": [
            "OWASP Top 10 (2021) and OWASP API Security Top 10 (2023)", "OWASP ASVS 4.0 (verification requirements)",
            "CWE (Common Weakness Enumeration) / CWE Top 25", "Seven Pernicious Kingdoms taxonomy (software security errors)",
            "STRIDE threat modeling (Microsoft SDL)", "NIST SP 800-30 and OWASP Risk Rating Methodology (risk rating)", "CVSS v3.1 (FIRST), supplementary technical score",
            "Fundamental security principles (Saltzer & Schroeder et al.)",
        ],
    },
    "de": {
        "report_title": "Bericht zur Sicherheitsüberprüfung",
        "report_subtitle": "Statische Quellcode-Sicherheitsanalyse",
        "classification": "Vertraulich",
        "doc_info": "Dokumentinformationen", "contents": "Inhalt",
        "project": "Projekt", "target": "Zielpfad", "commit": "Commit", "branch": "Branch",
        "audit_date": "Prüfdatum", "report_version": "Berichtsversion", "method": "Methode",
        "method_value": "White-Box-Quellcodeanalyse (statisch), Multi-Agent, checklistenbasiert",
        "prepared_by": "Erstellt durch", "prepared_by_value": "security-audit Skill v%s (Claude Code, Multi-Agent)",
        "exec_summary": "Management Summary", "overall_risk": "Gesamtrisiko",
        "key_findings": "Wichtigste Befunde", "key_recs": "Wichtigste Empfehlungen",
        "trend": "Entwicklung seit dem letzten Audit", "no_previous": "Kein vorheriges Audit gefunden - dies ist die Baseline.",
        "critical": "Kritisch", "high": "Hoch", "medium": "Mittel", "low": "Niedrig", "info": "Info",
        "new": "Neu", "persisting": "Weiterhin offen", "resolved": "Behoben", "accepted": "Risiko akzeptiert",
        "carried": "Übernommen (Code unverändert, nicht erneut geprüft)", "from_audit": "aus Audit vom",
        "regressed": "Wieder aufgetreten",
        "scope_method": "Umfang und Methodik", "scope": "Umfang", "in_scope": "Im Umfang", "out_scope": "Nicht im Umfang",
        "tech_stack": "Technologie-Stack", "approach": "Vorgehen", "standards": "Standards und Referenzen",
        "limitations": "Einschränkungen", "rating": "Methodik der Risikobewertung",
        "system": "Systemübersicht und Bedrohungsmodell", "architecture": "Architektur",
        "entry_points": "Einstiegspunkte / Angriffsfläche", "assets": "Schutzobjekte (Assets)", "trust_boundaries": "Vertrauensgrenzen",
        "threats": "Bedrohungen (STRIDE)", "dfd": "Datenflussdiagramm (Mermaid-Quelltext)", "dfd_figure": "Datenflussdiagramm mit Vertrauensgrenzen",
        "findings_overview": "Befundübersicht", "detailed": "Detaillierte Befunde",
        "description": "Beschreibung", "evidence": "Nachweis", "data_flow": "Datenfluss (Quelle bis Senke)",
        "attack": "Angriffsszenario", "impact": "Auswirkung", "recommendation": "Empfehlung",
        "fix_sketch": "Lösungsskizze", "references": "Referenzen", "verification": "Unabhängige Verifikation",
        "locations": "Betroffene Stelle(n)", "confidence": "Konfidenz", "likelihood": "Eintrittswahrscheinlichkeit",
        "impact_rating": "Schadensausmass", "risk": "Risiko (Wahrscheinlichkeit x Ausmass)", "status": "Status",
        "check": "Checklistenpunkt", "effort": "Aufwand", "cvss": "CVSS v3.1", "cwe": "CWE", "owasp": "OWASP",
        "stride": "STRIDE", "severity": "Schweregrad", "title": "Titel", "id": "ID", "location": "Ort", "module": "Bereich",
        "positives": "Positive Feststellungen", "roadmap": "Massnahmenplan", "appendix": "Anhang",
        "coverage": "Checklisten-Abdeckung", "comparison": "Vergleich mit dem vorherigen Audit",
        "rejected": "Verworfene Kandidaten (False Positives)", "inventory": "Projektinventar",
        "open_questions": "Offene Fragen an das Projektteam",
        "pass": "Erfüllt", "fail": "Befund", "partial": "Teilweise", "na": "N/A", "not_verified": "Nicht verifiziert",
        "not_assessed": "Nicht geprüft", "out_of_depth": "Nicht im Umfang (Prüftiefe)",
        "short_details": "%d Befunde mit Risiko tief oder info stehen in der Übersicht oben; ihre Details enthält %s.",
        "short_appendix": "Die Abdeckung pro Check und die verworfenen Kandidaten stehen im vollständigen Bericht %s.",
        "audit_mode": "Prüfmodus", "mode_full": "Vollständiges Audit aller Dateien im Umfang",
        "mode_incremental": "Inkrementell: %(to_audit)d von %(in_paths)d Dateien geprüft (geändert seit %(base)s, dazu direkte Nachbarn); %(unchanged)d unveränderte Dateien aus dem früheren Audit übernommen",
        "mode_paths": "Beschränkt auf Pfade",
        "limit_incremental": "Inkrementelles Audit: Unveränderte Dateien wurden nicht erneut gelesen. Wechselwirkungen mit geändertem Code wurden einen Schritt weit verfolgt (direkte Aufrufer und Aufgerufene); weiterreichende Folgen einer Änderung auf unveränderten Code können übersehen werden. Befunde in unveränderten Dateien sind ungeprüft übernommen.",
        "depth": "Prüftiefe", "depth_basis": "Basis - P1-Checks (häufig ausgenutzt, schnell zu finden)",
        "depth_standard": "Standard - P1- und P2-Checks (professionelles Review)",
        "depth_gruendlich": "Gründlich - P1- bis P3-Checks inkl. Defense in Depth, dazu Angriffsketten",
        "confirmed": "Bestätigt", "likely": "Wahrscheinlich", "possible": "Möglich", "unverified": "Nicht verifiziert",
        "low_l": "Niedrig", "medium_l": "Mittel", "high_l": "Hoch",
        "phase": "Phase", "items": "Befunde", "reason": "Begründung", "previous_id": "Frühere ID",
        "language": "Sprache", "files": "Dateien", "loc": "Codezeilen", "share": "Anteil",
        "frameworks": "Frameworks", "count": "Anzahl", "none": "Keine.",
        "prereq": "Gemeinsame Voraussetzungen", "no_findings": "Keine Befunde in dieser Kategorie.",
        "verdict": "Urteil", "page": "Seite",
        "matrix_caption": "Zeilen: Eintrittswahrscheinlichkeit eines erfolgreichen Angriffs - Spalten: Schadensausmass (NIST 800-30, Kursmatrix).",
        "not_confirmed": "nicht bestätigt (kein verifizierter Befund)", "risk_level": "Risikostufe", "principles": "Verletzte Sicherheitsprinzipien", "found_by_verifier": "bei der Verifikation gefunden",
        "kingdom": "Kingdom (7+1 Kingdoms)", "defect_type": "Defekttyp",
        "bug": "Security Bug (Implementierung)", "flaw": "Security Design Flaw (Entwurf)",
        "sec_req": "Sicherheitsanforderung", "treatment": "Risikobehandlung",
        "reduce": "Reduzieren", "avoid": "Vermeiden", "accept": "Akzeptieren", "transfer": "Transferieren",
        "defense_in_depth": "Defense in Depth / Infrastruktur", "owasp_rr": "OWASP Risk Rating",
        "basis": {"risk-matrix": "Risikomatrix", "cvss": "CVSS-Band", "override": "manuell übersteuert", "auditor": "Schätzung Auditor"},
        "required_action": "Erforderliche Massnahme", "benefit": "Nutzen für Angreifer", "existing_controls": "Bestehende Kontrollen",
        "element": "Element", "vulnerability": "Schwachstelle", "threat_agent": "Bedrohungsakteur",
        "not_vuln": "nein (Kontrollen ausreichend)", "nist_tables": "Definitionen nach NIST 800-30 (wie im Kurs)",
        "cvss_note": "CVSS v3.1 (ergänzender technischer Wert)",
        "risk_action": {
            "critical": "Korrekturmassnahmen zwingend nötig; ein bestehendes System sollte nicht mehr betrieben werden, bis die Massnahmen umgesetzt sind.",
            "high": "Korrekturmassnahmen dringend nötig; ein bestehendes System darf nur wenn wirklich nötig weiterlaufen, Massnahmen so schnell wie möglich umsetzen (Tage bis wenige Wochen).",
            "medium": "Korrekturmassnahmen nötig, innert vernünftiger Frist umzusetzen (z. B. nächstes Major-Release).",
            "low": "Die Entscheidungsträger müssen bestimmen, ob Massnahmen nötig sind oder das Risiko akzeptiert wird.",
            "info": "Das Risiko kann akzeptiert werden.",
        },
        "lk_def": {
            "high": "Der Bedrohungsakteur ist hoch motiviert und ausreichend fähig, und Kontrollen zur Verhinderung sind unwirksam.",
            "medium": "Der Bedrohungsakteur ist motiviert und fähig, aber es existieren Kontrollen, die einen erfolgreichen Angriff behindern können.",
            "low": "Dem Bedrohungsakteur fehlt Motivation oder Fähigkeit, oder Kontrollen verhindern den Angriff bzw. erschweren ihn erheblich.",
        },
        "im_def": {
            "high": "Kann zu sehr kostspieligem Verlust wichtiger Werte führen, Auftrag/Reputation/Interessen der Organisation erheblich verletzen oder Tod bzw. schwere Verletzungen verursachen.",
            "medium": "Kann zu kostspieligem Verlust von Werten führen, Auftrag/Reputation/Interessen der Organisation verletzen oder Verletzungen verursachen.",
            "low": "Kann zum Verlust einiger Werte führen oder Auftrag/Reputation/Interessen der Organisation spürbar beeinträchtigen.",
        },
        "phase_names": {
            "critical": "Sofort - System bis zur Behebung nicht betreiben (kritisch)",
            "high": "So schnell wie möglich - Tage bis wenige Wochen (hoch)",
            "medium": "Innert vernünftiger Frist - nächstes Major-Release (mittel)",
            "low": "Entscheiden: beheben oder formell akzeptieren (niedrig)",
            "info": "Optionale Härtung (info)",
        },
        "sev_def": {
            "critical": "Direkt ausnutzbar, typischerweise remote und ohne Authentisierung; vollständige Kompromittierung von Daten oder System. Sofort beheben.",
            "high": "Mit geringem Aufwand ausnutzbar; erhebliche Auswirkung auf Vertraulichkeit/Integrität/Verfügbarkeit. Vor dem nächsten Release beheben.",
            "medium": "Nur unter bestimmten Bedingungen ausnutzbar oder begrenzte Auswirkung. In geplantem Release beheben.",
            "low": "Geringe Auswirkung oder schwer ausnutzbar; Schwäche im Sinne von Defense in Depth. Bei Gelegenheit beheben.",
            "info": "Keine direkte Sicherheitsauswirkung; Härtung oder Abweichung von Best Practices.",
        },
        "approach_steps": [
            "**Inventar und Aufklärung** - deterministisches Inventar von Sprachen, Frameworks, Manifesten, Konfigurations- und CI-Dateien; ein Recon-Agent leitete Architektur, Einstiegspunkte, Assets, Vertrauensgrenzen, Projektkonventionen und ein STRIDE-Bedrohungsmodell ab.",
            "**Checklistenbasierte Bereichsprüfungen** - pro Sicherheitsbereich arbeitete ein unabhängiger Auditor-Agent jeden Checklistenpunkt ab (Quelle-zu-Senke-Analyse, Konfigurations- und Designprüfung) und vergab pro Punkt ein Urteil (erfüllt/Befund/N/A).",
            "**Adversariale Verifikation** - jeder Kandidat wurde von einem separaten Verifier-Agenten erneut geprüft, der ihn zu widerlegen versuchte (Erreichbarkeit, Kontrolle durch Angreifer, bestehende Gegenmassnahmen); widerlegte Kandidaten stehen im Anhang.",
            "**Konsolidierung und Bewertung** - Duplikate wurden zusammengeführt; jeder Befund wurde nach Eintrittswahrscheinlichkeit und Schadensausmass bewertet (NIST 800-30, bei Bedarf OWASP Risk Rating) und in die fünfstufige Risikomatrix eingeordnet; ein CVSS-v3.1-Basiswert ergänzt die Bewertung; Ergebnisse wurden mit dem vorherigen Audit verglichen.",
        ],
        "limitations_default": [
            "Nur statische Analyse: Die Anwendung wurde nicht ausgeführt, es fanden keine dynamischen Tests/Penetrationstests statt.",
            "Automatisierte, LLM-basierte Prüfung: False Negatives sind möglich; als 'möglich' markierte Befunde erfordern manuelle Bestätigung.",
            "Drittabhängigkeiten wurden nur anhand von Manifesten/Versionen bewertet, nicht durch vollständige Quellcodeprüfung.",
            "Infrastruktur-, Netzwerk- und Betriebssicherheit ausserhalb des Repositorys waren nicht im Umfang.",
        ],
        "standards_list": [
            "OWASP Top 10 (2021) und OWASP API Security Top 10 (2023)", "OWASP ASVS 4.0 (Prüfanforderungen)",
            "CWE (Common Weakness Enumeration) / CWE Top 25", "Seven Pernicious Kingdoms (Taxonomie von Software-Sicherheitsfehlern)",
            "STRIDE-Bedrohungsmodellierung (Microsoft SDL)", "NIST SP 800-30 und OWASP Risk Rating Methodology (Risikobewertung)", "CVSS v3.1 (FIRST), ergänzender technischer Wert",
            "Grundlegende Sicherheitsprinzipien (Saltzer & Schroeder u. a.)",
        ],
    },
}
LBL = L["en"]


def t(key):
    return LBL.get(key, L["en"].get(key, key))


def lvl(v):
    return t((v or "") + "_l") if v in LEVELS3 else (v or "-")


# ---------------------------------------------------------------------------
# Data preparation
# ---------------------------------------------------------------------------

def find_previous(run, explicit):
    if explicit:
        return load_json(explicit, None)
    parent = run.parent
    if not parent.is_dir():
        return None
    candidates = sorted(d for d in parent.iterdir()
                        if d.is_dir() and d.name < run.name and (d / "findings.json").exists())
    return load_json(candidates[-1] / "findings.json", None) if candidates else None


def apply_consolidation(cands, cons, warnings):
    findings = [dict(f) for f in as_list(cands.get("findings"))]
    by_id = {f["id"]: f for f in findings}
    dropped = []
    for d in as_list(cons.get("drop")):
        f = by_id.pop(d.get("id"), None)
        if f:
            f["verification"] = dict(f.get("verification") or {}, verdict="false_positive",
                                     reasoning=d.get("reason", "dropped during consolidation"))
            dropped.append(f)
    holder = {}  # absorbed id -> id that holds it now; a later merge may name an already absorbed id

    def current(fid):
        while fid in holder:
            fid = holder[fid]
        return fid

    for m in as_list(cons.get("merge")):
        keep = by_id.get(current(m.get("keep")))
        if not keep:
            warnings.append("merge: unknown keep id %s" % m.get("keep"))
            continue
        for oid in as_list(m.get("absorb")):
            oid = current(oid)
            other = by_id.pop(oid, None) if oid != keep["id"] else None
            if not other:
                continue
            holder[oid] = keep["id"]
            keep.setdefault("absorbed", []).append(oid)
            # B may already hold A (A -> B -> C): without this A's id is lost and stays unmapped
            keep["absorbed"].extend(a for a in as_list(other.get("absorbed")) if a not in keep["absorbed"])
            keep["modules"] = sorted(set(keep.get("modules", [])) | set(other.get("modules", [])))
            seen = {(l.get("file"), l.get("start_line")) for l in keep.get("locations", [])}
            for loc in other.get("locations", []):
                if (loc.get("file"), loc.get("start_line")) not in seen:
                    keep["locations"].append(loc)
            keep["cwe"] = sorted(set(keep.get("cwe", [])) | set(other.get("cwe", [])))
        if m.get("note"):
            keep.setdefault("notes", []).append(m["note"])
    for o in as_list(cons.get("overrides")):
        f = by_id.get(o.get("id"))
        if not f:
            warnings.append("override: unknown id %s" % o.get("id"))
            continue
        for k in ("title", "likelihood", "impact_rating", "confidence", "cvss_vector", "owasp_rr",
                  "kingdom", "defect_type", "treatment", "security_requirement"):
            if o.get(k):
                f[k] = o[k]
        if (o.get("severity") or "").lower() in SEVERITIES:
            f["severity_override"] = o["severity"].lower()
        for k, val in (o.get("corrections") or {}).items():
            if k == "remediation" and isinstance(val, dict):
                f["remediation"] = dict(f.get("remediation") or {}, **val)
            elif k == "verification" and isinstance(val, dict):
                # the verifier's reasoning is printed in the report; the lead must be able to fix it
                # without patching raw/verify-*.json by hand
                f["verification"] = dict(f.get("verification") or {}, **val)
            elif k in TEXT_FIELDS:
                f[k] = val
            else:
                warnings.append("override %s: correction of unsupported field %s ignored" % (o.get("id"), k))
        if o.get("reason"):
            f["severity_rationale"] = o["reason"]
    findings = [f for f in findings if f["id"] in by_id]
    for f in findings:
        compute_severity(f, warnings)
    return findings, dropped


TEXT_FIELDS = {"title", "description", "attack_scenario", "impact", "recommendation", "data_flow", "evidence",
               "locations", "security_requirement", "references", "threat_agent", "rating_rationale"}


def fill_placeholders(text, counts, total, orisk):
    if not isinstance(text, str):
        return text
    vals = dict(counts, total=total, overall_risk=t(orisk))
    return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: str(vals.get(m.group(1), m.group(0))), text)


def redact(text, terms, home):
    if home and home != "/":
        text = text.replace(home, "~")
    for term in terms:
        if term:
            text = re.sub(re.escape(term), "[redacted]", text, flags=re.I)
    return text


_ROTATE_RE = re.compile(r"(?i)\b(rotat\w*|revok\w*|regenerat\w*|re-?key\w*|new (?:secret|key|pepper|token)|neu (?:generier|setz)\w*)")


def human_steps(f):
    rem = f.get("remediation") or {}
    return [s if isinstance(s, dict) else {"step": str(s), "when": "after"} for s in as_list(rem.get("human_steps"))]


def validate_human_steps(findings, warnings):
    """Operator steps around code tasks: rotating a secret before the code that accepts the new
    and the old value is deployed locks everyone out (clubcorner: pepper rotation before the
    fallback code would have broken every login)."""
    for f in findings:
        rem = f.get("remediation") or {}
        for st in human_steps(f):
            text = "%s %s" % (st.get("step", ""), st.get("kind", ""))
            if _ROTATE_RE.search(text) and st.get("when", "after") == "before" and not rem.get("human_action"):
                warnings.append("%s: human step '%s' rotates/revokes before the code task is deployed - rotate only after "
                                "code that accepts old and new values is live (when: after)" % (f["id"], st.get("step", "")[:60]))
        if not rem.get("human_action"):
            # an agent cannot rotate production secrets; such a step hidden in the agent's list gets
            # skipped or, worse, done in the wrong order
            agent_rot = [x for x in as_list(rem.get("steps")) if _ROTATE_RE.search(str(x))
                         and not re.search(r"(?i)migration|\.sql\b", str(x)) and re.search(
                r"(?i)\b(production|prod|secret store|vault|dashboard|provider|deploy|server|environment)\b", str(x))]
            if agent_rot:
                warnings.append("%s: agent step '%s' looks like an operator action - move it to remediation.human_steps "
                                "(when: after)" % (f["id"], str(agent_rot[0])[:60]))


def validate_tasks(findings, plan, warnings):
    """Structural checks of the remediation plan: dependency cycles, files/migrations created twice."""
    validate_human_steps(findings, warnings)
    deps = {}
    for f in findings:
        if f.get("status") == "accepted":
            continue
        d = set(as_list((plan.get("dependencies") or {}).get(f["id"]))) | set(as_list((f.get("remediation") or {}).get("depends_on")))
        deps[f["id"]] = {x for x in d if x != f["id"]}
    state = {}

    def visit(n, path):
        if state.get(n) == 1:
            cyc = path[path.index(n):] + [n]
            warnings.append("remediation plan: dependency cycle " + " -> ".join(cyc))
            return
        if state.get(n) == 2:
            return
        state[n] = 1
        for m in deps.get(n, ()):
            visit(m, path + [n])
        state[n] = 2
    for n in deps:
        visit(n, [])
    created, migr = {}, {}
    for f in findings:
        rem = f.get("remediation") or {}
        for c in as_list(rem.get("creates")):
            created.setdefault(norm_path(str(c)), []).append(f["id"])
        blob = " ".join(map(str, as_list(rem.get("steps")) + as_list(rem.get("creates"))))
        for m in re.finditer(r"(?:migrations?/)?(\d{3,14})[_-][\w.-]+\.(?:sql|py|ts|js|rb|php)", blob):
            migr.setdefault(m.group(1), set()).add(f["id"])
    for path, ids in created.items():
        if len(set(ids)) > 1:
            warnings.append("remediation plan: %s is created by several tasks: %s" % (path, ", ".join(sorted(set(ids)))))
    for num, ids in migr.items():
        if len(ids) > 1:
            warnings.append("remediation plan: migration number %s used by several tasks: %s" % (num, ", ".join(sorted(ids))))


def assign_ids(findings):
    findings.sort(key=lambda f: (SEV_RANK.get(f.get("severity"), 9), -(f.get("cvss_score") or 0),
                                 CONFIDENCES.index(f.get("confidence", "possible")), f["id"]))
    id_map = {}
    for n, f in enumerate(findings, 1):
        new = "F-%03d" % n
        id_map[f["id"]] = new
        for a in as_list(f.get("absorbed")):
            id_map[a] = new
        f["candidate_id"] = f["id"]
        f["id"] = new
    return id_map


def compare_previous(findings, prev):
    if not prev:
        for f in findings:
            f["status"] = "new"
        return None
    prev_list = [p for p in as_list(prev.get("findings")) if p.get("status") != "resolved"]
    used = set()
    for f in findings:
        if f.get("carried"):
            # incremental run: its code was not re-audited; it is neither re-found nor resolved
            f["status"] = "carried"
            f["previous_id"] = (f.get("carried_from") or {}).get("id")
            used.add(f["previous_id"])
            continue
        match = None
        for p in prev_list:
            if p.get("id") not in used and p.get("fingerprint") == f.get("fingerprint"):
                match = p
                break
        if not match:
            lf = primary_location(f).get("file")
            for p in prev_list:
                if p.get("id") in used:
                    continue
                if primary_location(p).get("file") == lf and set(p.get("cwe", [])) & set(f.get("cwe", [])) \
                        and similarity(p.get("title"), f.get("title")) >= 0.3:
                    match = p
                    break
        if match:
            used.add(match.get("id"))
            f["status"] = "persisting"
            f["previous_id"] = match.get("id")
        else:
            f["status"] = "new"
    resolved = [p for p in prev_list if p.get("id") not in used]
    return {
        "previous_date": (prev.get("meta") or {}).get("audit_date"),
        "previous_commit": (prev.get("meta") or {}).get("commit"),
        "previous_counts": {s: sum(1 for p in prev_list if p.get("severity") == s) for s in SEVERITIES},
        "new": [f["id"] for f in findings if f["status"] == "new"],
        "persisting": [f["id"] for f in findings if f["status"] == "persisting"],
        "carried": [f["id"] for f in findings if f["status"] == "carried"],
        "resolved": [{"id": p.get("id"), "title": p.get("title"), "severity": p.get("severity"),
                      "location": primary_location(p)} for p in resolved],
    }


def apply_accepted(findings, config):
    for acc in as_list((config or {}).get("accepted_risks")):
        until = acc.get("until")
        if until and until < dt.date.today().isoformat():
            continue
        for f in findings:
            hit = acc.get("fingerprint") and acc["fingerprint"] == f.get("fingerprint")
            if not hit and acc.get("check_id") and acc.get("file"):
                hit = acc["check_id"] == f.get("check_id") and norm_path(acc["file"]) == primary_location(f).get("file")
            if hit:
                f["status"] = "accepted"
                f["accepted"] = {k: acc.get(k) for k in ("reason", "approved_by", "until") if acc.get(k)}


def build_coverage(catalog, coverage, recon, findings, depth="gruendlich"):
    limit = DEPTHS[norm_depth(depth)]
    applicable = {}
    for m in as_list((recon or {}).get("applicable_modules")):
        if m.get("id"):
            applicable[str(m["id"]).upper()] = m
    by_check = {}
    for f in findings:
        if f.get("check_id"):
            by_check.setdefault(f["check_id"], []).append(f["id"])
    modules = []
    for mod in catalog:
        app = applicable.get(mod["id"].upper(), {})
        rows = []
        for c in mod["checks"]:
            cov = coverage.get(c["id"], {})
            status = cov.get("status")
            if c["id"] in by_check:
                status = "fail"
            elif not status and tier_num(c.get("tier")) > limit:
                status = "out_of_depth"  # not run on purpose - must not read like a gap
            elif not status:
                status = "na" if app.get("applicable") is False else "not_assessed"
            elif status == "fail":
                status = "partial"  # failure that did not survive verification/consolidation
            rows.append({"id": c["id"], "title": c["title"], "status": status, "note": cov.get("note", ""),
                         "findings": by_check.get(c["id"], [])})
        modules.append({"id": mod["id"], "title": mod["title"], "applicable": app.get("applicable", True),
                        "reason": app.get("reason", ""), "rows": rows})
    return modules


def overall_risk(findings, cons):
    if cons.get("overall_risk") in SEVERITIES:
        return cons["overall_risk"]
    active = [f for f in findings if f.get("status") != "accepted"]
    for s in SEVERITIES:
        if any(f["severity"] == s for f in active):
            return s
    return "info"


def remap_plan(plan, id_map):
    def m(x):
        return id_map.get(x, x)
    plan = dict(plan or {})
    plan["phases"] = [dict(p, items=[m(i) for i in as_list(p.get("items"))]) for p in as_list(plan.get("phases"))]
    plan["shared_prerequisites"] = [dict(p, blocks=[m(i) for i in as_list(p.get("blocks"))])
                                    for p in as_list(plan.get("shared_prerequisites"))]
    deps = {}
    for k, v in (plan.get("dependencies") or {}).items():
        deps[m(k)] = [m(x) for x in as_list(v)]
    plan["dependencies"] = deps
    groups = {}
    for g, items in (plan.get("parallel_groups") or {}).items():
        groups[g] = [m(x) for x in as_list(items)]
    plan["parallel_groups"] = groups
    return plan


def default_phases(findings):
    """Course rule: prioritize by risk, not by ease of fixing (lecture 11)."""
    active = [f for f in findings if f.get("status") != "accepted"]
    phases = []
    for sev in SEVERITIES:
        items = [f["id"] for f in active if f["severity"] == sev]
        if items:
            phases.append({"name": t("phase_names")[sev], "items": items})
    return phases


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

def loc_text(loc):
    if not loc:
        return "-"
    s = loc.get("file") or "?"
    if loc.get("start_line"):
        s += ":%s" % loc["start_line"]
        if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
            s += "-%s" % loc["end_line"]
    if loc.get("symbol"):
        s += " (%s)" % loc["symbol"]
    return s


def badge(sev):
    return '<span class="badge sev-%s">%s</span>' % (esc(sev), esc(t(sev)))


def chip(text, cls=""):
    return '<span class="chip %s">%s</span>' % (esc(cls), esc(text))


def cwe_links(cwes):
    out = []
    for c in as_list(cwes):
        u = cwe_url(c)
        out.append('<a href="%s">%s</a>' % (esc(u), esc(c)) if u else esc(c))
    return ", ".join(out) or "-"


def text_block(value):
    if not value:
        return ""
    return md_to_html(value)


def code_lang(e):
    if e.get("language"):
        return e["language"]
    ext = os.path.splitext(e.get("file") or "")[1].lstrip(".")
    return ext


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

CSS = r"""
:root{--ink:#1b2230;--muted:#5d6779;--line:#dbe1ea;--soft:#f4f6fa;--brand:#14284b;--brand2:#2c4f8c;
--critical:#7f1d2d;--high:#d1352b;--medium:#e8890c;--low:#2b6cb0;--info:#6b7280;--ok:#2f855a;}
*{box-sizing:border-box}
html{background:#e9edf3}
body{margin:0;color:var(--ink);font:10.5pt/1.55 "Inter","Segoe UI",-apple-system,BlinkMacSystemFont,"Helvetica Neue",Arial,sans-serif;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.page{max-width:900px;margin:24px auto;background:#fff;padding:56px 64px;box-shadow:0 2px 18px rgba(20,40,75,.12)}
h1,h2,h3,h4{color:var(--brand);line-height:1.25;margin:1.4em 0 .5em}
h2{font-size:17pt;border-bottom:2px solid var(--brand);padding-bottom:6px}
h2.num{counter-increment:sec;counter-reset:sub}
h2.num::before{content:counter(sec) "\2002";color:var(--brand2)}
.nowrap{white-space:nowrap}
td code{word-break:break-all}
td{overflow-wrap:anywhere}
/* long URLs, paths and titles outside tables would push the page sideways on phones */
.page{overflow-wrap:break-word}
th{overflow-wrap:normal;word-break:keep-all}
.tw{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
.tw>table{margin-top:0}
.cover .risk-line{display:flex;align-items:center;gap:14px;margin:6px 0 4px;font-size:11pt}
.cover .label-sm{font-size:8.5pt;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
h3{font-size:12.5pt}
h3.num{counter-increment:sub}
h3.num::before{content:counter(sec) "." counter(sub) "\2002";color:var(--brand2)}
h4{font-size:10.5pt;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:1.1em 0 .3em}
body{counter-reset:sec}
p{margin:.45em 0}
a{color:var(--brand2);text-decoration:none}
code{font:9pt/1.45 "JetBrains Mono",SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);padding:1px 4px;border-radius:3px}
pre{background:#f6f8fb;border:1px solid var(--line);border-left:3px solid var(--brand2);border-radius:4px;padding:10px 12px;overflow:auto;white-space:pre-wrap;word-break:break-word}
pre code{background:none;padding:0}
figure.code{margin:.6em 0}
figure.dfd{margin:.8em 0;text-align:center;break-inside:avoid}
figure.dfd svg{max-width:100%;height:auto}
figure.dfd figcaption{font-size:8.5pt;color:var(--muted);margin-top:4px}
figure.code figcaption{font:8.5pt/1.3 "JetBrains Mono",Menlo,monospace;color:var(--muted);margin-bottom:3px}
table{border-collapse:collapse;width:100%;margin:.6em 0 1em;font-size:9.5pt}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--soft);color:var(--brand);font-weight:600;font-size:8.5pt;text-transform:uppercase;letter-spacing:.03em}
tr:nth-child(even) td{background:#fbfcfe}
table.kv th{width:30%;text-transform:none;font-size:9.5pt;letter-spacing:0}
.badge{display:inline-block;min-width:64px;text-align:center;padding:2px 8px;border-radius:10px;font-size:8.5pt;font-weight:700;color:#fff;text-transform:uppercase;letter-spacing:.04em}
.sev-critical{background:var(--critical)}.sev-high{background:var(--high)}.sev-medium{background:var(--medium);color:#1b1300}
.sev-low{background:var(--low)}.sev-info{background:var(--info)}
.chip{display:inline-block;padding:1px 7px;border-radius:9px;font-size:8.5pt;border:1px solid var(--line);background:#fff;color:var(--muted)}
.chip.new{border-color:#c53030;color:#c53030}.chip.persisting{border-color:#b7791f;color:#975a16}
.chip.accepted{border-color:#4a5568;color:#4a5568}.chip.resolved{border-color:var(--ok);color:var(--ok)}
.st-pass{color:var(--ok);font-weight:600}.st-fail{color:var(--high);font-weight:700}.st-partial{color:var(--medium);font-weight:600}
.st-na,.st-not_assessed,.st-not_verified{color:var(--muted)}
/* cover */
.cover{min-height:1000px;display:flex;flex-direction:column;padding:0;overflow:hidden}
.cover .band{background:linear-gradient(135deg,var(--brand) 0%,var(--brand2) 100%);color:#fff;padding:64px 64px 48px}
.cover .kicker{letter-spacing:.25em;text-transform:uppercase;font-size:9pt;opacity:.85}
.cover h1{color:#fff;font-size:30pt;margin:.35em 0 .15em}
.cover .sub{font-size:13pt;opacity:.9}
.cover .body{padding:48px 64px;flex:1;display:flex;flex-direction:column;justify-content:space-between}
.cover .project{font-size:22pt;font-weight:700;color:var(--brand)}
.cover table.kv{max-width:560px}
.classif{display:inline-block;border:2px solid var(--high);color:var(--high);font-weight:800;letter-spacing:.2em;text-transform:uppercase;padding:6px 14px;font-size:10pt}
/* summary */
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:12px 0}
.tile{border:1px solid var(--line);border-top:5px solid var(--info);border-radius:6px;padding:10px 12px;text-align:center}
.tile .n{font-size:22pt;font-weight:800;line-height:1.1}
.tile .l{font-size:8.5pt;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.tile.critical{border-top-color:var(--critical)}.tile.high{border-top-color:var(--high)}.tile.medium{border-top-color:var(--medium)}.tile.low{border-top-color:var(--low)}
.overall{display:flex;align-items:center;gap:18px;padding:14px 18px;border:1px solid var(--line);border-left:6px solid var(--info);border-radius:6px;background:var(--soft);margin:10px 0 14px}
.overall.critical{border-left-color:var(--critical)}.overall.high{border-left-color:var(--high)}.overall.medium{border-left-color:var(--medium)}.overall.low{border-left-color:var(--low)}
.overall .label{font-size:8.5pt;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.overall .value{font-size:18pt;font-weight:800}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--soft);margin:6px 0 2px}
.bar span{display:block;height:100%}
.matrix{display:grid;grid-template-columns:110px repeat(3,1fr);gap:4px;max-width:520px;font-size:9pt;margin:8px 0 14px}
/* after the base .tiles/.matrix rules, otherwise those win and the phone layout overflows */
@media (max-width:700px){.page{padding:24px 16px;margin:0}.cover .band,.cover .body{padding:28px 18px}
 .tiles{grid-template-columns:repeat(3,minmax(0,1fr))}.tile{padding:8px 4px}.matrix{grid-template-columns:70px repeat(3,minmax(0,1fr))}}
.matrix div{padding:8px;border-radius:4px;text-align:center}
.matrix .hdr{background:none;color:var(--muted);font-weight:600}
.matrix .r-info{background:#eceef1}.matrix .r-low{background:#dbe9f8}.matrix .r-medium{background:#fde7bf}
.matrix .r-high{background:#f6c3bd}.matrix .r-critical{background:#e5a3ad}
.matrix .cnt{font-weight:800;font-size:12pt}
/* findings */
.finding{border:1px solid var(--line);border-top:5px solid var(--info);border-radius:6px;padding:4px 20px 14px;margin:22px 0}
.finding.sev-critical,.finding.sev-high,.finding.sev-medium,.finding.sev-low,.finding.sev-info{background:#fff;color:var(--ink)}
.finding.sev-critical{border-top-color:var(--critical)}.finding.sev-high{border-top-color:var(--high)}
.finding.sev-medium{border-top-color:var(--medium)}.finding.sev-low{border-top-color:var(--low)}
.finding .fhead{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
.finding .fhead h3{flex:1;margin:.8em 0 .4em}
.finding .fid{font:700 10pt "JetBrains Mono",Menlo,monospace;color:var(--muted)}
.finding table.kv{font-size:9pt}
.verif{font-size:9pt;color:var(--muted);border-top:1px dashed var(--line);margin-top:12px;padding-top:6px}
.muted{color:var(--muted)}
.small{font-size:9pt}
.toc ol{padding-left:1.2em}.toc li{margin:2px 0}
details summary{cursor:pointer;color:var(--brand2);font-weight:600}
footer.doc{margin-top:40px;font-size:8.5pt;color:var(--muted);border-top:1px solid var(--line);padding-top:8px}
@page{size:A4;margin:18mm 15mm 20mm 15mm;
 @bottom-left{content:"CLASSIFICATION_PLACEHOLDER";font:8pt Arial,sans-serif;color:#888}
 @bottom-right{content:counter(page) " / " counter(pages);font:8pt Arial,sans-serif;color:#888}}
@page :first{margin:0;@bottom-left{content:none}@bottom-right{content:none}}
@media print{
 html{background:#fff}
 .tw{overflow:visible}
 .page{box-shadow:none;margin:0;max-width:none;padding:0}
 .cover{min-height:297mm;page-break-after:always}
 .cover .band{padding:30mm 20mm 18mm}.cover .body{padding:16mm 20mm 20mm}
 h2{break-before:page}
 h2,h3,h4,.fhead{break-after:avoid}
 pre,figure.code,table.kv,.tile,.matrix{break-inside:avoid}
 a{color:inherit}
}
"""


def threat_assessment(th):
    a = (th.get("assessment") or "").strip()
    if not a or a.lower().startswith("not a vuln"):
        return t("not_vuln")
    if a.lower().startswith("vulnerability?") or a.lower().startswith("vulnerability"):
        return t("not_confirmed")   # recon suspicion that no verified finding materialized
    return a


def threat_findings(ctx):
    """threat id -> final finding ids (findings reference threats via 'threat_ids')."""
    out = {}
    for f in ctx["findings"]:
        for tid in as_list(f.get("threat_ids")):
            out.setdefault(tid, []).append(f["id"])
    return out


def matrix_html(rated):
    """Course orientation: rows = likelihood (High..Low), columns = impact (Low..High).
    With `rated` (list of findings) cells show counts, otherwise the risk level."""
    o = ['<div class="matrix"><div class="hdr"></div>']
    for im in LEVELS3:
        o.append('<div class="hdr">%s</div>' % esc(lvl(im)))
    for lk in reversed(LEVELS3):
        o.append('<div class="hdr" style="text-align:right">%s</div>' % esc(lvl(lk)))
        for im in LEVELS3:
            r = _RISK_MATRIX[(lk, im)]
            if rated is None:
                o.append('<div class="r-%s"><b>%s</b></div>' % (r, esc(t(r))))
            else:
                n = sum(1 for f in rated if f["likelihood"] == lk and f["impact_rating"] == im)
                o.append('<div class="r-%s" title="%s"><span class="cnt">%s</span></div>' % (r, esc(t(r)), n if n else "&middot;"))
    o.append('</div><p class="small muted">%s</p>' % esc(t("matrix_caption")))
    return "".join(o)


_CAND_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,7}-(?:[A-Z]-?)?\d{3})\b")


_SELFREF_RE = re.compile(r"\b(F-\d{3})((?:\s*(?:/|,|und|and)\s*\1\b)+)")


def remap_ids(value, id_map):
    """Replace candidate ids (INJ-001) in free text by final report ids (F-003)."""
    if isinstance(value, str):
        out = _CAND_RE.sub(lambda m: id_map.get(m.group(1), m.group(1)), value)
        return _SELFREF_RE.sub(r"\1", out)
    if isinstance(value, list):
        return [remap_ids(v, id_map) for v in value]
    if isinstance(value, dict):
        return {k: (v if k in ("id", "candidate_id", "absorbed", "check_id", "fingerprint") else remap_ids(v, id_map))
                for k, v in value.items()}
    return value


# "F-122 is a duplicate of F-122": after the mapping, an absorbed candidate id becomes the id of the
# finding that holds it, so remarks about the merge point back at the finding itself.
_SELF_PHRASE = r"(?:\(?\s*(?:(?:als |as (?:a )?)?(?:Duplikat|duplicate)(?: von| of)?|siehe|vgl\.|see|cf\.|wie|like|same as|=|->|→)\s*%s\s*\)?)"


def drop_self_refs(f):
    fid = f.get("id")
    if not fid:
        return f
    rx = re.compile(r"\s*" + _SELF_PHRASE % re.escape(fid) + r"(?=[\s.,;:)]|$)", re.I)

    def clean(v):
        if isinstance(v, str):
            return rx.sub("", v)
        if isinstance(v, list):
            return [clean(x) for x in v]
        if isinstance(v, dict):
            return {k: (x if k in ("id", "candidate_id", "absorbed", "check_id", "fingerprint") else clean(x)) for k, x in v.items()}
        return v
    return clean(f)


def label_old_ids(value, date=None):
    """CARRY-012 left after the mapping points at a previous-audit finding that is not in this report."""
    if isinstance(value, dict):
        date = date or (value.get("carried_from") or {}).get("date")
        return {k: (v if k in ("id", "candidate_id", "absorbed", "check_id", "fingerprint", "carried_from")
                    else label_old_ids(v, date)) for k, v in value.items()}
    if isinstance(value, list):
        return [label_old_ids(v, date) for v in value]
    if isinstance(value, str) and "CARRY-" in value:
        return re.sub(r"\bCARRY-(\d{3})\b", lambda m: "F-%s (%s %s)" % (m.group(1), t("from_audit"), date or "?"), value)
    return value


_COMPARED_RE = re.compile(r"; (?:results were compared with the previous audit|Ergebnisse wurden mit dem vorherigen Audit verglichen)\.$")


def approach_steps(comp):
    """The method text claims a comparison with the previous audit - only true if there was one."""
    return [s if comp else _COMPARED_RE.sub(".", s) for s in t("approach_steps")]


def defense_in_depth(f):
    """Report-language list; remediation.defense_in_depth is English (for the coding agent)."""
    own = as_list(f.get("defense_in_depth"))
    if own or LANG == "en":
        return own or as_list((f.get("remediation") or {}).get("defense_in_depth"))
    return []


def short_loc(loc):
    if not loc:
        return "-"
    s = (loc.get("file") or "?").rsplit("/", 1)[-1]
    if loc.get("start_line"):
        s += ":%s" % loc["start_line"]
    return s


def owasp_rr_html(f):
    rr = f.get("owasp_rr_result")
    factors = f.get("owasp_rr") or {}
    if not rr:
        return ""
    keys = OWASP_LIKELIHOOD + (OWASP_BUSINESS if rr["impact_basis"] == "business" else OWASP_TECHNICAL)
    cells = " &middot; ".join("%s %s" % (esc(k.replace("_", " ")), esc(factors.get(k, "-") if factors.get(k) not in (None, "") else "-")) for k in keys)
    return '<span class="small">L %.2f (%s) / I %.2f (%s, %s)<br><span class="muted">%s</span></span>' % (
        rr["likelihood_score"], esc(lvl(rr["likelihood"])), rr["impact_score"], esc(lvl(rr["impact"])), esc(rr["impact_basis"]), cells)


def h_section(title, num=True, anchor=None):
    a = ' id="%s"' % esc(anchor) if anchor else ""
    return '<h2 class="%s"%s>%s</h2>' % ("num" if num else "", a, esc(title))


SPLIT_AT = 30  # findings; above this report.* is a short version and report-full.* has everything


def split_details(ctx):
    """Short report: details for critical/high/medium; low/info stay in the overview table.

    222 findings made report.md 26,000 lines that no reader and no QA agent could take in."""
    if not ctx.get("short"):
        return ctx["findings"], []
    shown = [f for f in ctx["findings"] if f["severity"] in ("critical", "high", "medium")]
    return shown, [f for f in ctx["findings"] if f not in shown]


def render_html(ctx):
    inv, recon, findings = ctx["inventory"], ctx["recon"], ctx["findings"]
    cons, comp, meta = ctx["consolidation"], ctx["comparison"], ctx["meta"]
    active = [f for f in findings if f.get("status") != "accepted"]
    counts = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITIES}
    total = max(1, sum(counts.values()))
    o = []
    w = o.append
    w('<!doctype html><html lang="%s"><head><meta charset="utf-8">' % LANG)
    w('<meta name="viewport" content="width=device-width,initial-scale=1">')
    w("<title>%s - %s</title>" % (esc(t("report_title")), esc(meta["project"])))
    w("<style>%s</style></head><body>" % CSS.replace("CLASSIFICATION_PLACEHOLDER", meta["classification"].replace('"', "")))

    # ---- cover
    w('<section class="page cover"><div class="band"><div class="kicker">%s</div>' % esc(t("report_subtitle")))
    w("<h1>%s</h1><div class=\"sub\">%s</div></div>" % (esc(t("report_title")), esc(meta["project"])))
    orisk = ctx["overall_risk"]
    summary_txt = recon.get("summary", "") or ""
    if len(summary_txt) > 420:
        summary_txt = summary_txt[:420].rsplit(" ", 1)[0] + " ..."
    w('<div class="body"><div><div class="label-sm">%s</div><div class="risk-line">%s<span class="muted">%s</span></div>'
      '<p class="muted" style="max-width:600px">%s</p></div>' % (
          esc(t("overall_risk")), badge(orisk),
          esc(" · ".join("%d %s" % (counts[s], t(s)) for s in SEVERITIES)), esc(summary_txt)))
    w('<table class="kv">')
    for k, v in [("audit_date", meta["date"]), ("commit", meta.get("commit_short") or "-"),
                 ("branch", meta.get("branch") or "-"), ("report_version", meta["version"]),
                 ("prepared_by", t("prepared_by_value") % SKILL_VERSION)]:
        w("<tr><th>%s</th><td>%s</td></tr>" % (esc(t(k)), esc(v)))
    w("</table>")
    w('<div><span class="classif">%s</span></div></div></section>' % esc(meta["classification"]))

    w('<main class="page">')
    # ---- doc info + toc
    w('<h2 id="docinfo">%s</h2><table class="kv">' % esc(t("doc_info")))
    for k, v in [("project", meta["project"]), ("target", meta["target"]), ("commit", meta.get("commit") or "-"),
                 ("branch", meta.get("branch") or "-"), ("audit_date", meta["date"]),
                 ("report_version", meta["version"]), ("depth", meta["depth_text"]), ("method", t("method_value")),
                 ("prepared_by", t("prepared_by_value") % SKILL_VERSION)]:
        w("<tr><th>%s</th><td>%s</td></tr>" % (esc(t(k)), esc(v)))
    w("</table>")
    toc = [("exec", t("exec_summary")), ("scope", t("scope_method")), ("rating", t("rating")),
           ("system", t("system")), ("overview", t("findings_overview")), ("details", t("detailed")),
           ("positives", t("positives")), ("roadmap", t("roadmap")), ("appendix", t("appendix"))]
    w('<nav class="toc"><h3>%s</h3><ol>' % esc(t("contents")))
    for a, title in toc:
        w('<li><a href="#%s">%s</a></li>' % (a, esc(title)))
    w("</ol></nav>")

    # ---- 1 executive summary
    w(h_section(t("exec_summary"), anchor="exec"))
    w('<div class="overall %s"><div><div class="label">%s</div><div class="value">%s</div></div><div class="small">%s</div></div>'
      % (esc(orisk), esc(t("overall_risk")), badge(orisk), text_block(cons.get("overall_risk_rationale", ""))))
    w(text_block(cons.get("executive_summary") or ""))
    w('<div class="tiles">')
    for s in SEVERITIES:
        w('<div class="tile %s"><div class="n">%d</div><div class="l">%s</div></div>' % (s, counts[s], esc(t(s))))
    w("</div><div class=\"bar\">")
    for s in SEVERITIES:
        if counts[s]:
            w('<span class="sev-%s" style="width:%.2f%%" title="%s: %d"></span>' % (s, 100.0 * counts[s] / total, esc(t(s)), counts[s]))
    w("</div>")
    rated = [f for f in active if f.get("likelihood") in LEVELS3 and f.get("impact_rating") in LEVELS3]
    if rated:
        w("<h4>%s</h4>%s" % (esc(t("risk")), matrix_html(rated)))
    top = [f for f in active if f["severity"] in ("critical", "high")][:8] or active[:5]
    if top:
        w("<h4>%s</h4><table><tr><th>%s</th><th>%s</th><th>%s</th></tr>" % (esc(t("key_findings")), t("id"), t("title"), t("severity")))
        for f in top:
            w('<tr><td><a href="#%s">%s</a></td><td>%s</td><td>%s</td></tr>' % (f["id"], f["id"], esc(f["title"]), badge(f["severity"])))
        w("</table>")
    if cons.get("key_recommendations"):
        w("<h4>%s</h4>%s" % (esc(t("key_recs")), md_to_html(as_list(cons["key_recommendations"]))))
    w("<h4>%s</h4>" % esc(t("trend")))
    if comp:
        w("<p>%s: %s &middot; %s: <b>%d</b> &middot; %s: <b>%d</b> &middot; %s: <b>%d</b></p>" % (
            esc(t("audit_date")), esc(comp.get("previous_date") or "?"), esc(t("new")), len(comp["new"]),
            esc(t("persisting")), len(comp["persisting"]), esc(t("resolved")), len(comp["resolved"])))
        if comp.get("carried"):
            w("<p>%s: <b>%d</b></p>" % (esc(t("carried")), len(comp["carried"])))
    else:
        w("<p class=\"muted\">%s</p>" % esc(t("no_previous")))

    # ---- 2 scope & methodology
    w(h_section(t("scope_method"), anchor="scope"))
    scope = cons.get("scope") or {}
    w('<h3 class="num">%s</h3><table class="kv"><tr><th>%s</th><td>%s</td></tr><tr><th>%s</th><td>%s</td></tr>'
      '<tr><th>%s</th><td>%s</td></tr></table>' % (
        esc(t("scope")), esc(t("in_scope")), md_to_html(as_list(scope.get("in")) or [meta["target"]]),
        esc(t("out_scope")), md_to_html(as_list(scope.get("out")) or ["-"]), esc(t("depth")), esc(meta["depth_text"])))
    w('<table class="kv"><tr><th>%s</th><td>%s</td></tr>%s</table>' % (
        esc(t("audit_mode")), esc(meta["mode_text"]),
        ('<tr><th>%s</th><td>%s</td></tr>' % (esc(t("mode_paths")), esc(meta["paths_text"]))) if meta.get("paths_text") else ""))
    w('<h3 class="num">%s</h3>' % esc(t("tech_stack")))
    w("<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>" % (t("language"), t("files"), t("loc"), t("share")))
    for l in as_list(inv.get("languages"))[:12]:
        w("<tr><td>%s</td><td>%d</td><td>%d</td><td>%.1f%%</td></tr>" % (esc(l["language"]), l["files"], l["loc"], l["share"]))
    w("</table>")
    fws = as_list(recon.get("frameworks")) or as_list(inv.get("frameworks_detected"))
    if fws:
        w("<p><b>%s:</b> %s</p>" % (esc(t("frameworks")), esc(", ".join(map(str, fws)))))
    w('<h3 class="num">%s</h3>%s' % (esc(t("approach")), md_to_html("\n".join("%d. %s" % (i + 1, s) for i, s in enumerate(approach_steps(comp))))))
    w("<p class=\"small muted\">%s</p>" % esc(", ".join("%s (%d)" % (m["id"], len(m["rows"])) for m in ctx["coverage_modules"] if m["applicable"])))
    w('<h3 class="num">%s</h3>%s' % (esc(t("standards")), md_to_html(t("standards_list"))))
    w('<h3 class="num">%s</h3>%s' % (esc(t("limitations")), md_to_html(t("limitations_default") + as_list(cons.get("limitations")))))

    # ---- 3 rating (course: NIST 800-30 + OWASP Risk Rating; CVSS supplementary)
    w(h_section(t("rating"), anchor="rating"))
    w(md_to_html(ctx["rating_note"]))
    w('<h3 class="num">%s</h3>' % esc(t("nist_tables")))
    w("<table><tr><th>%s</th><th>%s</th></tr>" % (t("likelihood"), t("description")))
    for lk in reversed(LEVELS3):
        w("<tr><td><b>%s</b></td><td>%s</td></tr>" % (esc(lvl(lk)), esc(t("lk_def")[lk])))
    w("</table><table><tr><th>%s</th><th>%s</th></tr>" % (t("impact_rating"), t("description")))
    for im in reversed(LEVELS3):
        w("<tr><td><b>%s</b></td><td>%s</td></tr>" % (esc(lvl(im)), esc(t("im_def")[im])))
    w("</table>")
    w('<h3 class="num">%s</h3>%s' % (esc(t("risk")), matrix_html(None)))
    w("<table><tr><th style=\"width:18%%\">%s</th><th>%s</th></tr>" % (t("risk_level"), t("required_action")))
    for s in SEVERITIES:
        w("<tr><td>%s</td><td>%s</td></tr>" % (badge(s), esc(t("risk_action")[s])))
    w("</table>")
    w('<h3 class="num">%s</h3>' % esc(t("owasp_rr")))
    w(md_to_html(ctx["owasp_note"]))
    w('<h3 class="num">%s</h3>' % esc(t("cvss_note")))
    w("<table><tr><th>CVSS</th><th>%s</th></tr>" % t("severity"))
    for s, band in zip(SEVERITIES, ["9.0 - 10.0", "7.0 - 8.9", "4.0 - 6.9", "0.1 - 3.9", "0.0"]):
        w("<tr><td>%s</td><td>%s</td></tr>" % (band, badge(s)))
    w("</table>")

    # ---- 4 system overview & threat model
    w(h_section(t("system"), anchor="system"))
    if recon.get("architecture"):
        w('<h3 class="num">%s</h3>%s' % (esc(t("architecture")), text_block(recon["architecture"])))
    eps = as_list(recon.get("entry_points"))
    if eps:
        w('<h3 class="num">%s</h3><table><tr><th>Type</th><th>%s</th><th>%s</th><th>Auth</th></tr>' % (esc(t("entry_points")), t("description"), t("location")))
        for e in eps[:80]:
            w("<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>" % (
                esc(e.get("kind")), esc(e.get("detail")), esc(e.get("location")), esc(e.get("auth", ""))))
        w("</table>")
    assets = as_list(recon.get("assets"))
    if assets:
        w('<h3 class="num">%s</h3><table><tr><th>Asset</th><th>%s</th><th>%s</th></tr>' % (esc(t("assets")), "Sensitivity", t("location")))
        for a in assets:
            w("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (esc(a.get("name")), esc(a.get("sensitivity")), esc(a.get("location", ""))))
        w("</table>")
    if recon.get("trust_boundaries"):
        w('<h3 class="num">%s</h3>%s' % (esc(t("trust_boundaries")), md_to_html(as_list(recon["trust_boundaries"]))))
    threats = as_list(recon.get("threats"))
    if threats:
        # course threat-list columns: No. | Element | Cat | Description | Benefit for Attacker | (controls) | vulnerability | risk
        thmap = threat_findings(ctx)
        w('<h3 class="num">%s</h3><table class="small"><tr><th>No.</th><th>%s</th><th>STRIDE</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>' % (
            esc(t("threats")), t("element"), t("description"), t("benefit"), t("existing_controls"), t("vulnerability")))
        for th in threats:
            fids = thmap.get(th.get("id"), [])
            vuln = " ".join('<a href="#%s">%s</a>' % (x, x) for x in fids) if fids else esc(threat_assessment(th))
            w('<tr><td class="nowrap">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                esc(th.get("id", "")), esc(th.get("element", "")), esc(th.get("stride", "")),
                esc(th.get("description") or th.get("threat", "")), esc(th.get("benefit_for_attacker", "")),
                esc(th.get("existing_controls") or th.get("mitigation_observed", "")), vuln))
        w("</table>")
    if recon.get("dfd_mermaid"):
        svg = ctx.get("dfd_svg")
        if svg:
            w('<figure class="dfd">%s<figcaption>%s</figcaption></figure>' % (svg, esc(t("dfd_figure"))))
        w("<details><summary>%s</summary><pre><code>%s</code></pre></details>" % (esc(t("dfd")), esc(recon["dfd_mermaid"])))

    # ---- 5 overview
    w(h_section(t("findings_overview"), anchor="overview"))
    if not findings:
        w("<p>%s</p>" % esc(t("none")))
    else:
        w("<table><tr><th>%s</th><th>%s</th><th>%s</th><th>CVSS</th><th>CWE</th><th>%s</th><th>%s</th></tr>" % (
            t("id"), t("title"), t("severity"), t("location"), t("status")))
        for f in findings:
            w('<tr><td class="nowrap"><a href="#%s">%s</a></td><td>%s</td><td class="nowrap">%s</td><td>%s</td><td class="nowrap">%s</td><td title="%s"><code>%s</code></td><td>%s</td></tr>' % (
                f["id"], f["id"], esc(f["title"]), badge(f["severity"]),
                "%.1f" % f["cvss_score"] if f.get("cvss_score") is not None else "-",
                cwe_links(f.get("cwe")).replace(", ", "<br>"), esc(loc_text(primary_location(f))),
                esc(short_loc(primary_location(f))), chip(t(f.get("status", "new")), f.get("status", "new"))))
        w("</table>")

    # ---- 6 detailed
    w(h_section(t("detailed"), anchor="details"))
    shown, hidden = split_details(ctx)
    for f in shown:
        w('<section class="finding sev-%s" id="%s"><div class="fhead"><span class="fid">%s</span><h3>%s</h3>%s</div>' % (
            esc(f["severity"]), f["id"], f["id"], esc(f["title"]), badge(f["severity"])))
        basis = t("basis").get(f.get("severity_basis"), f.get("severity_basis") or "")
        rows = [(t("severity"), badge(f["severity"]) + ' &nbsp;<span class="small muted">%s%s</span>' % (
            esc(basis), (" - " + esc(f["severity_rationale"])) if f.get("severity_rationale") else ""))]
        if f.get("risk"):
            rows.append((t("risk"), "%s &times; %s = <b>%s</b>%s" % (
                esc(lvl(f.get("likelihood"))), esc(lvl(f.get("impact_rating"))), esc(t(f["risk"])),
                ('<br><span class="small muted">%s</span>' % esc(f["rating_rationale"])) if f.get("rating_rationale") else "")))
        if f.get("owasp_rr_result"):
            rows.append((t("owasp_rr"), owasp_rr_html(f)))
        rows.append((t("cvss"), ("<b>%.1f</b> &nbsp;<code>%s</code>" % (f["cvss_score"], esc(f["cvss_vector"]))) if f.get("cvss_score") is not None else "-"))
        rows.append((t("confidence"), esc(t(f.get("confidence", "possible")))))
        if f.get("defect_type") in ("bug", "flaw"):
            rows.append((t("defect_type"), esc(t(f["defect_type"]))))
        if f.get("kingdom"):
            rows.append((t("kingdom"), esc(f["kingdom"])))
        if f.get("threat_agent"):
            rows.append((t("threat_agent"), esc(f["threat_agent"])))
        if f.get("principles_violated"):
            rows.append((t("principles"), esc(", ".join(map(str, as_list(f["principles_violated"]))))))
        rows += [(t("cwe"), cwe_links(f.get("cwe"))),
                 (t("owasp"), esc(", ".join(map(str, as_list(f.get("owasp"))))) or "-"),
                 (t("stride"), esc(", ".join(map(str, as_list(f.get("stride"))))) or "-"),
                 (t("check"), esc("%s (%s)" % (f.get("check_id", "-"), ", ".join(f.get("modules", []))))),
                 (t("status"), chip(t(f.get("status", "new")), f.get("status", "new")) + (" %s %s" % (esc(t("previous_id")), esc(f["previous_id"])) if f.get("previous_id") else "")),
                 (t("locations"), "<br>".join("<code>%s</code>" % esc(loc_text(l)) for l in f.get("locations", [])) or "-")]
        if (f.get("remediation") or {}).get("effort"):
            rows.append((t("effort"), esc(f["remediation"]["effort"])))
        if f.get("treatment"):
            rows.append((t("treatment"), esc(t(f["treatment"]) if f["treatment"] in L["en"] else f["treatment"])))
        if f.get("accepted"):
            rows.append((t("accepted"), esc("; ".join("%s: %s" % kv for kv in f["accepted"].items()))))
        w('<table class="kv">%s</table>' % "".join("<tr><th>%s</th><td>%s</td></tr>" % (esc(k), v) for k, v in rows))
        if f.get("description"):
            w("<h4>%s</h4>%s" % (esc(t("description")), text_block(f["description"])))
        if f.get("evidence"):
            w("<h4>%s</h4>" % esc(t("evidence")))
            for e in f["evidence"]:
                cap = loc_text({"file": e.get("file"), "start_line": e.get("start_line"), "end_line": e.get("end_line")}) if e.get("file") else ""
                w('<figure class="code">%s<pre><code class="lang-%s">%s</code></pre></figure>' % (
                    "<figcaption>%s</figcaption>" % esc(cap) if cap else "", esc(code_lang(e)), esc(e.get("code", ""))))
        if f.get("data_flow"):
            w("<h4>%s</h4><ol>%s</ol>" % (esc(t("data_flow")), "".join("<li>%s</li>" % md_to_html(s)[3:-4] if md_to_html(s).startswith("<p>") else "<li>%s</li>" % esc(s) for s in as_list(f["data_flow"]))))
        if f.get("attack_scenario"):
            w("<h4>%s</h4>%s" % (esc(t("attack")), text_block(f["attack_scenario"])))
        if f.get("impact"):
            w("<h4>%s</h4>%s" % (esc(t("impact")), text_block(f["impact"])))
        rec = f.get("recommendation") or (f.get("remediation") or {}).get("summary")
        if rec:
            w("<h4>%s</h4>%s" % (esc(t("recommendation")), text_block(rec)))
        sketch = (f.get("remediation") or {}).get("code_example")
        if sketch:
            w("<h4>%s</h4>%s" % (esc(t("fix_sketch")), md_to_html(sketch if "```" in sketch else "```\n%s\n```" % sketch)))
        did = defense_in_depth(f)
        if did:
            w("<h4>%s</h4>%s" % (esc(t("defense_in_depth")), md_to_html(did)))
        if f.get("security_requirement"):
            w("<h4>%s</h4>%s" % (esc(t("sec_req")), text_block(f["security_requirement"])))
        if f.get("references"):
            w("<h4>%s</h4>%s" % (esc(t("references")), md_to_html(as_list(f["references"]))))
        v = f.get("verification") or {}
        if v.get("verdict"):
            w('<div class="verif"><b>%s:</b> %s%s</div>' % (esc(t("verification")), esc(t(v["verdict"]) if v["verdict"] in L["en"] else v["verdict"]),
                                                       " - " + esc(v.get("reasoning")) if v.get("reasoning") else ""))
        w("</section>")

    # ---- 7 positives
    w(h_section(t("positives"), anchor="positives"))
    pos = as_list(ctx["positives"])
    if pos:
        w("<ul>")
        for p in pos:
            locs = ", ".join("<code>%s</code>" % esc(x if isinstance(x, str) else loc_text(x)) for x in as_list(p.get("locations"))[:3])
            w("<li><b>%s</b> - %s %s</li>" % (esc(p.get("title")), esc(p.get("detail", "")), ("<span class=\"small muted\">(%s)</span>" % locs) if locs else ""))
        w("</ul>")
    else:
        w("<p class=\"muted\">%s</p>" % esc(t("none")))

    # ---- 8 roadmap
    w(h_section(t("roadmap"), anchor="roadmap"))
    plan = ctx["plan"]
    fmap = {f["id"]: f for f in findings}
    if plan.get("shared_prerequisites"):
        w("<h4>%s</h4><ul>" % esc(t("prereq")))
        for p in plan["shared_prerequisites"]:
            blocks = ", ".join(p.get("blocks", []))
            w("<li><b>%s</b> %s%s</li>" % (esc(p.get("title")), esc(p.get("detail", "")),
                                         (' <span class="small muted">&rarr; %s</span>' % esc(blocks)) if blocks else ""))
        w("</ul>")
    for ph in plan.get("phases", []):
        w("<h4>%s</h4><table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>" % (esc(ph.get("name")), t("id"), t("title"), t("severity"), t("effort")))
        for i in ph.get("items", []):
            f = fmap.get(i)
            if f:
                w('<tr><td><a href="#%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>' % (i, i, esc(f["title"]), badge(f["severity"]), esc((f.get("remediation") or {}).get("effort", "-"))))
        w("</table>")

    if hidden:
        w('<p class="muted">%s</p>' % esc(t("short_details") % (len(hidden), "report-full.html")))
    # ---- appendix
    w(h_section(t("appendix"), anchor="appendix"))
    w('<h3 class="num">%s</h3>' % esc(t("coverage")))
    if ctx.get("short"):
        w('<p class="muted">%s</p>' % esc(t("short_appendix") % "report-full.html"))
    for m in ([] if ctx.get("short") else ctx["coverage_modules"]):
        w("<h4>%s - %s%s</h4>" % (esc(m["id"]), esc(m["title"]), (" <span class=\"chip\">%s</span>" % esc(t("na"))) if not m["applicable"] else ""))
        if not m["applicable"] and m.get("reason"):
            w("<p class=\"small muted\">%s</p>" % esc(m["reason"]))
        w("<table><tr><th style=\"width:12%%\">%s</th><th>%s</th><th style=\"width:14%%\">%s</th><th>%s</th></tr>" % (t("id"), t("check"), t("status"), "Note"))
        for r in m["rows"]:
            links = " ".join('<a href="#%s">%s</a>' % (x, x) for x in r["findings"])
            w('<tr><td><code>%s</code></td><td>%s</td><td class="st-%s">%s</td><td class="small">%s %s</td></tr>' % (
                esc(r["id"]), esc(r["title"]), esc(r["status"]), esc(t(r["status"])), links, esc(r["note"])))
        w("</table>")
    w('<h3 class="num">%s</h3>' % esc(t("comparison")))
    if comp:
        w("<p>%s %s (%s)</p>" % (esc(t("audit_date")), esc(comp.get("previous_date") or "?"), esc((comp.get("previous_commit") or "")[:10])))
        if comp["resolved"]:
            w("<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>" % (t("previous_id"), t("title"), t("severity"), t("location")))
            for r in comp["resolved"]:
                w("<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (esc(r["id"]), esc(r["title"]), badge(r.get("severity") or "info"), esc(loc_text(r["location"]))))
            w("</table>")
    else:
        w("<p class=\"muted\">%s</p>" % esc(t("no_previous")))
    w('<h3 class="num">%s</h3>' % esc(t("rejected")))
    rej = ctx["rejected"]
    if ctx.get("short"):
        w('<p class="muted">%s: %d &middot; %s</p>' % (esc(t("rejected")), len(rej or []), esc(t("short_appendix") % "report-full.html")))
    elif rej:
        w("<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>" % (t("id"), t("title"), t("location"), t("reason")))
        for r in rej:
            w("<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td><td class=\"small\">%s</td></tr>" % (
                esc(r.get("id")), esc(r.get("title")), esc(loc_text(primary_location(r))), esc((r.get("verification") or {}).get("reasoning", ""))))
        w("</table>")
    else:
        w("<p class=\"muted\">%s</p>" % esc(t("none")))
    if ctx["open_questions"]:
        w('<h3 class="num">%s</h3><ul>%s</ul>' % (esc(t("open_questions")), "".join(
            ("<li><b>%s</b>: %s</li>" % (esc(q.get("module")), esc(q.get("question"))) if q.get("module")
             else "<li>%s</li>" % esc(q.get("question"))) for q in ctx["open_questions"])))
    w('<footer class="doc">%s &middot; %s &middot; %s</footer>' % (esc(meta["classification"]), esc(t("prepared_by_value") % SKILL_VERSION), esc(meta["date"])))
    w("</main></body></html>")
    doc = "\n".join(o)
    # wide tables scroll horizontally on screen instead of overflowing the page (tables are never nested)
    return re.sub(r"<table(?![^>]*class=\"kv\")[^>]*>.*?</table>", lambda m: '<div class="tw">%s</div>' % m.group(0), doc, flags=re.S)


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def md_sev(s):
    return "**%s**" % t(s).upper()


def render_md(ctx):
    inv, recon, findings = ctx["inventory"], ctx["recon"], ctx["findings"]
    cons, comp, meta = ctx["consolidation"], ctx["comparison"], ctx["meta"]
    active = [f for f in findings if f.get("status") != "accepted"]
    counts = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITIES}
    o = []
    w = o.append
    w("# %s - %s\n" % (t("report_title"), meta["project"]))
    w("> **%s** · %s\n" % (meta["classification"].upper(), t("report_subtitle")))
    w("| | |\n|---|---|")
    for k, v in [("project", meta["project"]), ("target", meta["target"]), ("commit", meta.get("commit") or "-"),
                 ("branch", meta.get("branch") or "-"), ("audit_date", meta["date"]), ("report_version", meta["version"]),
                 ("depth", meta["depth_text"]), ("method", t("method_value")), ("prepared_by", t("prepared_by_value") % SKILL_VERSION)]:
        w("| %s | %s |" % (t(k), md_escape_cell(v)))
    w("\n## %s\n" % ("Inhalt" if LANG == "de" else "Contents"))
    for i, k in enumerate(["exec_summary", "scope_method", "rating", "system", "findings_overview", "detailed", "positives", "roadmap", "appendix"], 1):
        w("%d. %s" % (i, t(k)))
    w("\n## 1. %s\n" % t("exec_summary"))
    w("**%s: %s**\n" % (t("overall_risk"), t(ctx["overall_risk"]).upper()))
    if cons.get("overall_risk_rationale"):
        w(cons["overall_risk_rationale"] + "\n")
    if cons.get("executive_summary"):
        w(cons["executive_summary"] + "\n")
    w("| " + " | ".join(t(s) for s in SEVERITIES) + " |")
    w("|" + "---:|" * len(SEVERITIES))
    w("| " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |\n")
    top = [f for f in active if f["severity"] in ("critical", "high")][:8] or active[:5]
    if top:
        w("### %s\n" % t("key_findings"))
        for f in top:
            w("- [%s](#%s) %s - %s" % (f["id"], f["id"].lower(), md_sev(f["severity"]), f["title"]))
        w("")
    if cons.get("key_recommendations"):
        w("### %s\n" % t("key_recs"))
        for r in as_list(cons["key_recommendations"]):
            w("- %s" % r)
        w("")
    w("### %s\n" % t("trend"))
    if comp:
        w("%s: %s · %s: **%d** · %s: **%d** · %s: **%d**\n" % (t("audit_date"), comp.get("previous_date") or "?", t("new"), len(comp["new"]),
                                                               t("persisting"), len(comp["persisting"]), t("resolved"), len(comp["resolved"])))
        if comp.get("carried"):
            w("%s: **%d**\n" % (t("carried"), len(comp["carried"])))
    else:
        w(t("no_previous") + "\n")

    w("## 2. %s\n" % t("scope_method"))
    scope = cons.get("scope") or {}
    w("**%s:** %s  \n**%s:** %s  \n**%s:** %s\n" % (t("in_scope"), "; ".join(as_list(scope.get("in")) or [meta["target"]]),
                                      t("out_scope"), "; ".join(as_list(scope.get("out")) or ["-"]), t("depth"), meta["depth_text"]))
    w("**%s:** %s%s\n" % (t("audit_mode"), meta["mode_text"], ("  \n**%s:** %s" % (t("mode_paths"), meta["paths_text"])) if meta.get("paths_text") else ""))
    w("### %s\n" % t("tech_stack"))
    w("| %s | %s | %s | %s |\n|---|---:|---:|---:|" % (t("language"), t("files"), t("loc"), t("share")))
    for l in as_list(inv.get("languages"))[:12]:
        w("| %s | %d | %d | %.1f%% |" % (l["language"], l["files"], l["loc"], l["share"]))
    fws = as_list(recon.get("frameworks")) or as_list(inv.get("frameworks_detected"))
    if fws:
        w("\n**%s:** %s" % (t("frameworks"), ", ".join(map(str, fws))))
    w("\n### %s\n" % t("approach"))
    for i, s in enumerate(approach_steps(comp), 1):
        w("%d. %s" % (i, s))
    w("\n### %s\n" % t("standards"))
    for s in t("standards_list"):
        w("- %s" % s)
    w("\n### %s\n" % t("limitations"))
    for s in t("limitations_default") + as_list(cons.get("limitations")):
        w("- %s" % s)

    w("\n## 3. %s\n" % t("rating"))
    w(ctx["rating_note"] + "\n")
    w("### %s\n" % t("nist_tables"))
    w("| %s | %s |\n|---|---|" % (t("likelihood"), t("description")))
    for lk in reversed(LEVELS3):
        w("| **%s** | %s |" % (lvl(lk), t("lk_def")[lk]))
    w("\n| %s | %s |\n|---|---|" % (t("impact_rating"), t("description")))
    for im in reversed(LEVELS3):
        w("| **%s** | %s |" % (lvl(im), t("im_def")[im]))
    w("\n### %s\n" % t("risk"))
    w("| %s \\ %s | %s |\n|---|---|---|---|" % (t("likelihood"), t("impact_rating"), " | ".join(lvl(x) for x in LEVELS3)))
    for lk in reversed(LEVELS3):
        w("| **%s** | %s |" % (lvl(lk), " | ".join(t(_RISK_MATRIX[(lk, im)]) for im in LEVELS3)))
    w("\n| %s | %s |\n|---|---|" % (t("risk"), t("required_action")))
    for s in SEVERITIES:
        w("| %s | %s |" % (md_sev(s), t("risk_action")[s]))
    w("\n### %s\n\n%s\n" % (t("owasp_rr"), ctx["owasp_note"]))
    w("### %s\n" % t("cvss_note"))
    w("| CVSS | %s |\n|---|---|" % t("severity"))
    for s, band in zip(SEVERITIES, ["9.0-10.0", "7.0-8.9", "4.0-6.9", "0.1-3.9", "0.0"]):
        w("| %s | %s |" % (band, md_sev(s)))
    w("")

    w("## 4. %s\n" % t("system"))
    if recon.get("architecture"):
        w("### %s\n\n%s\n" % (t("architecture"), recon["architecture"]))
    if recon.get("dfd_mermaid"):
        w("```mermaid\n%s\n```\n" % recon["dfd_mermaid"])
    eps = as_list(recon.get("entry_points"))
    if eps:
        w("### %s\n\n| Type | %s | %s | Auth |\n|---|---|---|---|" % (t("entry_points"), t("description"), t("location")))
        for e in eps[:80]:
            w("| %s | %s | `%s` | %s |" % tuple(md_escape_cell(e.get(k, "")) for k in ("kind", "detail", "location", "auth")))
        w("")
    if recon.get("trust_boundaries"):
        w("### %s\n" % t("trust_boundaries"))
        for b in as_list(recon["trust_boundaries"]):
            w("- %s" % b)
        w("")
    threats = as_list(recon.get("threats"))
    if threats:
        thmap = threat_findings(ctx)
        w("### %s\n\n| No. | %s | STRIDE | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|" % (
            t("threats"), t("element"), t("description"), t("benefit"), t("existing_controls"), t("vulnerability")))
        for th in threats:
            fids = thmap.get(th.get("id"), [])
            w("| %s | %s | %s | %s | %s | %s | %s |" % (
                md_escape_cell(th.get("id")), md_escape_cell(th.get("element")), md_escape_cell(th.get("stride")),
                md_escape_cell(th.get("description") or th.get("threat")), md_escape_cell(th.get("benefit_for_attacker")),
                md_escape_cell(th.get("existing_controls") or th.get("mitigation_observed")),
                ", ".join(fids) if fids else md_escape_cell(threat_assessment(th))))
        w("")

    w("## 5. %s\n" % t("findings_overview"))
    if findings:
        w("| %s | %s | %s | CVSS | CWE | %s | %s |\n|---|---|---|---:|---|---|---|" % (t("id"), t("title"), t("severity"), t("location"), t("status")))
        for f in findings:
            w("| [%s](#%s) | %s | %s | %s | %s | `%s` | %s |" % (
                f["id"], f["id"].lower(), md_escape_cell(f["title"]), md_sev(f["severity"]),
                "%.1f" % f["cvss_score"] if f.get("cvss_score") is not None else "-", ", ".join(f.get("cwe", [])) or "-",
                md_escape_cell(loc_text(primary_location(f))), t(f.get("status", "new"))))
    else:
        w(t("none"))

    w("\n## 6. %s\n" % t("detailed"))
    shown, hidden = split_details(ctx)
    for f in shown:
        w('<a id="%s"></a>\n\n### %s - %s\n' % (f["id"].lower(), f["id"], f["title"]))
        w("| | |\n|---|---|")
        basis = t("basis").get(f.get("severity_basis"), f.get("severity_basis") or "")
        w("| %s | %s (%s)%s |" % (t("severity"), md_sev(f["severity"]), basis, (" - " + md_escape_cell(f["severity_rationale"])) if f.get("severity_rationale") else ""))
        if f.get("risk"):
            w("| %s | %s x %s = **%s**%s |" % (t("risk"), lvl(f.get("likelihood")), lvl(f.get("impact_rating")), t(f["risk"]),
                                             ("<br>" + md_escape_cell(f["rating_rationale"])) if f.get("rating_rationale") else ""))
        rr = f.get("owasp_rr_result")
        if rr:
            w("| %s | L %.2f (%s) / I %.2f (%s, %s) |" % (t("owasp_rr"), rr["likelihood_score"], lvl(rr["likelihood"]),
                                                           rr["impact_score"], lvl(rr["impact"]), rr["impact_basis"]))
        if f.get("cvss_score") is not None:
            w("| %s | **%.1f** `%s` |" % (t("cvss"), f["cvss_score"], f["cvss_vector"]))
        w("| %s | %s |" % (t("confidence"), t(f.get("confidence", "possible"))))
        if f.get("defect_type") in ("bug", "flaw"):
            w("| %s | %s |" % (t("defect_type"), t(f["defect_type"])))
        if f.get("kingdom"):
            w("| %s | %s |" % (t("kingdom"), md_escape_cell(f["kingdom"])))
        if f.get("principles_violated"):
            w("| %s | %s |" % (t("principles"), md_escape_cell(", ".join(map(str, as_list(f["principles_violated"]))))))
        if f.get("treatment"):
            w("| %s | %s |" % (t("treatment"), t(f["treatment"]) if f["treatment"] in L["en"] else f["treatment"]))
        w("| %s | %s |" % (t("cwe"), ", ".join("[%s](%s)" % (c, cwe_url(c)) if cwe_url(c) else c for c in f.get("cwe", [])) or "-"))
        w("| %s | %s |" % (t("owasp"), md_escape_cell(", ".join(map(str, as_list(f.get("owasp"))))) or "-"))
        w("| %s | %s |" % (t("stride"), md_escape_cell(", ".join(map(str, as_list(f.get("stride"))))) or "-"))
        w("| %s | %s (%s) |" % (t("check"), f.get("check_id", "-"), ", ".join(f.get("modules", []))))
        w("| %s | %s%s |" % (t("status"), t(f.get("status", "new")), (" (%s %s)" % (t("previous_id"), f["previous_id"])) if f.get("previous_id") else ""))
        w("| %s | %s |" % (t("locations"), "<br>".join("`%s`" % md_escape_cell(loc_text(l)) for l in f.get("locations", [])) or "-"))
        if (f.get("remediation") or {}).get("effort"):
            w("| %s | %s |" % (t("effort"), f["remediation"]["effort"]))
        w("")
        for key, label in (("description", "description"),):
            if f.get(key):
                w("**%s**\n\n%s\n" % (t(label), f[key]))
        if f.get("evidence"):
            w("**%s**\n" % t("evidence"))
            for e in f["evidence"]:
                if e.get("file"):
                    w("`%s`\n" % loc_text({"file": e.get("file"), "start_line": e.get("start_line"), "end_line": e.get("end_line")}))
                w("```%s\n%s\n```\n" % (code_lang(e), e.get("code", "").rstrip("\n")))
        if f.get("data_flow"):
            w("**%s**\n" % t("data_flow"))
            for i, s in enumerate(as_list(f["data_flow"]), 1):
                w("%d. %s" % (i, s))
            w("")
        for key, label in (("attack_scenario", "attack"), ("impact", "impact")):
            if f.get(key):
                w("**%s**\n\n%s\n" % (t(label), f[key]))
        rec = f.get("recommendation") or (f.get("remediation") or {}).get("summary")
        if rec:
            w("**%s**\n\n%s\n" % (t("recommendation"), rec))
        sketch = (f.get("remediation") or {}).get("code_example")
        if sketch:
            w("**%s**\n\n%s\n" % (t("fix_sketch"), sketch if "```" in sketch else "```\n%s\n```" % sketch))
        did = defense_in_depth(f)
        if did:
            w("**%s**\n" % t("defense_in_depth"))
            for s in did:
                w("- %s" % s)
            w("")
        if f.get("security_requirement"):
            w("**%s**\n\n%s\n" % (t("sec_req"), f["security_requirement"]))
        if f.get("references"):
            w("**%s**\n" % t("references"))
            for r in as_list(f["references"]):
                w("- %s" % r)
            w("")
        v = f.get("verification") or {}
        if v.get("verdict"):
            w("> *%s:* %s%s\n" % (t("verification"), t(v["verdict"]) if v["verdict"] in L["en"] else v["verdict"],
                                  (" - " + v["reasoning"]) if v.get("reasoning") else ""))
        w("---\n")

    w("## 7. %s\n" % t("positives"))
    for p in as_list(ctx["positives"]) or [{"title": t("none")}]:
        w("- **%s** %s" % (p.get("title"), ("- " + p["detail"]) if p.get("detail") else ""))
    w("\n## 8. %s\n" % t("roadmap"))
    plan = ctx["plan"]
    fmap = {f["id"]: f for f in findings}
    if plan.get("shared_prerequisites"):
        w("**%s**\n" % t("prereq"))
        for p in plan["shared_prerequisites"]:
            blocks = ", ".join(p.get("blocks", []))
            w("- **%s** %s%s" % (p.get("title"), p.get("detail", ""), (" (-> %s)" % blocks) if blocks else ""))
        w("")
    for ph in plan.get("phases", []):
        w("**%s**\n" % ph.get("name"))
        for i in ph.get("items", []):
            if i in fmap:
                w("- [ ] %s %s - %s" % (i, md_sev(fmap[i]["severity"]), fmap[i]["title"]))
        w("")

    if hidden:
        w("\n_%s_\n" % (t("short_details") % (len(hidden), "report-full.md")))
    w("## 9. %s\n" % t("appendix"))
    w("### A. %s\n" % t("coverage"))
    if ctx.get("short"):
        w("_%s_\n" % (t("short_appendix") % "report-full.md"))
    for m in ([] if ctx.get("short") else ctx["coverage_modules"]):
        w("<details><summary><b>%s - %s</b>%s</summary>\n" % (m["id"], m["title"], (" (%s)" % t("na")) if not m["applicable"] else ""))
        w("| %s | %s | %s | Note |\n|---|---|---|---|" % (t("id"), t("check"), t("status")))
        for r in m["rows"]:
            w("| `%s` | %s | %s | %s %s |" % (r["id"], md_escape_cell(r["title"]), t(r["status"]), " ".join(r["findings"]), md_escape_cell(r["note"])))
        w("\n</details>\n")
    w("### B. %s\n" % t("comparison"))
    if comp:
        w("%s: %s\n" % (t("audit_date"), comp.get("previous_date") or "?"))
        for r in comp["resolved"]:
            w("- %s %s - %s (`%s`)" % (t("resolved"), r["id"], r["title"], loc_text(r["location"])))
    else:
        w(t("no_previous"))
    w("\n### C. %s\n" % t("rejected"))
    for r in ([] if ctx.get("short") else ctx["rejected"] or []):
        w("- `%s` %s (`%s`) - %s" % (r.get("id"), r.get("title"), loc_text(primary_location(r)), (r.get("verification") or {}).get("reasoning", "")))
    if ctx.get("short") and ctx["rejected"]:
        w("%d - %s" % (len(ctx["rejected"]), t("short_appendix") % "report-full.md"))
    elif not ctx["rejected"]:
        w(t("none"))
    if ctx["open_questions"]:
        w("\n### D. %s\n" % t("open_questions"))
        for q in ctx["open_questions"]:
            w(("- **%s**: %s" % (q.get("module"), q.get("question"))) if q.get("module") else "- %s" % q.get("question"))
    w("")
    return "\n".join(o)


# ---------------------------------------------------------------------------
# Remediation tasks (agent-oriented, always English)
# ---------------------------------------------------------------------------

TASKS_SPLIT_AT = 40


def split_tasks(text, ctx):
    """More than TASKS_SPLIT_AT tasks: section 4 moves into remediation/phase-NN.md files.

    A 1.4 MB task list does not fit an agent's context; the overview (rules, context, plan,
    runbook, completion log) stays in remediation-tasks.md and each phase file is self-contained
    work for one session."""
    head, sep, rest = text.partition("\n## 4. Tasks\n")
    if not sep:
        return text, []
    m = re.search(r"\n## (?!4\.)", rest)
    body, tail = (rest[:m.start()], rest[m.start():]) if m else (rest, "")
    chunks = re.split(r"(?m)^(?=### (?:TASK-|Optional hardening))", body)
    tasks = [c for c in chunks if c.startswith("### TASK-")]
    if len(tasks) <= TASKS_SPLIT_AT:
        return text, []
    phase_of = {}
    for n, ph in enumerate(ctx["plan"].get("phases", []), 1):
        for fid in ph.get("items", []):
            phase_of.setdefault("TASK-%s" % fid[2:], (n, ph.get("name") or ph.get("title") or "Phase %d" % n))
    files, order = {}, []
    for c in tasks:
        tid = re.match(r"### (TASK-[\w-]+)", c).group(1)
        n, name = phase_of.get(tid, (99, "Other"))
        key = "phase-%02d.md" % n
        if key not in files:
            files[key] = (name, [])
            order.append(key)
        files[key][1].append(c)
    parts, index = [], []
    for key in order:
        name, cs = files[key]
        ids = [re.match(r"### (TASK-[\w-]+)", c).group(1) for c in cs]
        parts.append((key, "# Remediation tasks - %s\n\nRead `../remediation-tasks.md` sections 0-3 first (ground rules, "
                           "project context, prerequisites, plan). Then work through these %d tasks in order.\n\n%s"
                      % (name, len(cs), "".join(cs))))
        index.append("- `remediation/%s` - %s: %d tasks (%s ... %s)" % (key, name, len(cs), ids[0], ids[-1]))
    note = ("\n## 4. Tasks\n\nThe %d tasks are split by phase so that one file fits one working session:\n\n%s\n"
            % (len(tasks), "\n".join(index)))
    return head + note + tail, parts


def render_tasks(ctx):
    recon, findings, meta, plan = ctx["recon"], ctx["findings"], ctx["meta"], ctx["plan"]
    conv = recon.get("conventions") or {}
    open_f = [f for f in findings if f.get("status") != "accepted"]
    human = [f for f in open_f if (f.get("remediation") or {}).get("human_action")]
    deferred = [f for f in open_f if f not in human and (f.get("remediation") or {}).get("defer_until")]
    open_f = [f for f in open_f if f not in human and f not in deferred]
    main = [f for f in open_f if f["severity"] != "info"]
    info = [f for f in open_f if f["severity"] == "info"]
    task_id = {f["id"]: "TASK-%s" % f["id"][2:] for f in open_f}
    deps = plan.get("dependencies") or {}
    groups = {}
    for g, items in (plan.get("parallel_groups") or {}).items():
        for i in items:
            groups[i] = g
    prereq_for = {}
    for p in plan.get("shared_prerequisites", []):
        for b in p.get("blocks", []):
            prereq_for.setdefault(b, []).append(p.get("id") or p.get("title"))
    order = []
    for ph in plan.get("phases", []):
        for i in ph.get("items", []):
            if i in task_id and i not in order:
                order.append(i)
    for f in main + info:
        if f["id"] not in order:
            order.append(f["id"])
    fmap = {f["id"]: f for f in findings}
    warns = ctx.setdefault("warnings", [])
    # dependencies must come first: stable topological reorder (cycles are reported elsewhere)
    alldeps = {i: [d for d in set(as_list(deps.get(i))) | set(as_list((fmap[i].get("remediation") or {}).get("depends_on")))
                   if d in task_id and d != i] for i in order}
    placed, out, guard = set(), [], 0
    pending = list(order)
    while pending and guard < 10000:
        guard += 1
        for i in pending:
            if all(d in placed for d in alldeps[i]) or guard > 5000:
                out.append(i)
                placed.add(i)
                pending.remove(i)
                break
        else:
            out.extend(pending)
            break
    if out != order:
        warns.append("remediation plan: task order adjusted so that dependencies come first")
    order = out
    # parallel groups must be file-disjoint
    by_group = {}
    for i in order:
        if groups.get(i):
            files = {l.get("file") for l in fmap[i].get("locations", []) if l.get("file")} | {norm_path(str(c)) for c in as_list((fmap[i].get("remediation") or {}).get("creates"))}
            by_group.setdefault(groups[i], []).append((i, files))
    for g, members in by_group.items():
        for a in range(len(members)):
            for b in range(a + 1, len(members)):
                common = members[a][1] & members[b][1]
                if common:
                    warns.append("remediation plan: parallel group %s not file-disjoint: %s and %s both touch %s" % (
                        g, members[a][0], members[b][0], ", ".join(sorted(common))[:120]))

    o = []
    w = o.append
    w("# Security Remediation Tasks - %s\n" % meta["project"])
    w("<!-- generated by security-audit skill v%s on %s from findings.json; agent-oriented companion of report.md -->\n" % (SKILL_VERSION, meta["date"]))
    w("| Field | Value |\n|---|---|")
    w("| Audit date | %s |" % meta["date"])
    w("| Commit audited | `%s` (%s) |" % (meta.get("commit") or "-", meta.get("branch") or "-"))
    w("| Human report | `report.md` / `report.html` (same directory) |")
    w("| Open tasks | %d (%s) + %d optional hardening |" % (len(main), ", ".join("%s %d" % (s, sum(1 for f in main if f["severity"] == s)) for s in SEVERITIES[:4] if any(f["severity"] == s for f in main)) or "none", len(info)))
    w("| Human actions / deferred | %d / %d (not for the agent, see end of file) |" % (len(human), len(deferred)))
    w("")
    w("## How to use this file\n")
    w("You are a coding agent. Your job is to **close the security vulnerabilities listed below without changing the intended functionality** of the software. Read sections 0-3 completely before touching code. Then work through section 4 in the order given by the execution plan (section 3). Tasks in the same `parallel_group` touch disjoint files and may be handled by parallel agents; everything else is sequential.\n")
    w("Per task:")
    w("1. Re-locate the code. Line numbers may have drifted since the audit - search for the evidence snippet and the symbol name.")
    w("2. Confirm the vulnerability still exists. If it no longer exists, set `status: obsolete` with a one-line note and move on.")
    w("3. Write the regression test first (it must fail or demonstrate the issue before the fix, where feasible).")
    w("4. Apply the minimal fix described under *Required change*, honoring *Preserve* and *Do not*.")
    w("5. Run the verification commands and the project's test suite. All previously passing tests must still pass.")
    w("6. Tick the acceptance criteria, set `status: done`, and add a row to the completion log (section 5).")
    w("7. Commit one task per commit: `fix(security): <short title> [TASK-xxx]` (only if you were asked to commit), unless a shared prerequisite says tasks must land together.\n")
    runbook = [(f, st) for f in findings if f.get("status") != "accepted" for st in human_steps(f)]
    if runbook:
        w("## Operator runbook (people, not the agent)\n")
        w("Some fixes need a person around the code change (rotate a secret, change infrastructure). Order matters: "
          "**before** steps happen before the task's code is merged; **after** steps only once the task's code is deployed "
          "(e.g. rotate a key only when code that accepts the old and the new key is live, then remove the old one in a follow-up). "
          "The agent does not perform these steps; it mentions them in the completion log.\n")
        for when in ("before", "after"):
            rows = [(f, st) for f, st in runbook if st.get("when", "after") == when]
            if rows:
                w("**%s the code task:**\n" % ("Before" if when == "before" else "After deploying"))
                for f, st in rows:
                    rb = (" Rollback: %s" % st["rollback"]) if st.get("rollback") else ""
                    w("- [%s] %s%s" % (task_id.get(f["id"], f["id"]), st.get("step", ""), rb))
                w("")
    w("## 0. Ground rules (MUST)\n")
    rules = [
        "**Preserve intended functionality.** Legitimate inputs, outputs, routes, API contracts, response formats, UI behavior and persisted data formats must stay the same unless the task explicitly says otherwise.",
        "**Minimal, focused diffs.** Change only what the task requires. No drive-by refactoring, renaming, reformatting or dependency upgrades outside the task.",
        "**Follow the project's conventions** (section 1): language idioms, framework mechanisms, code style, error-handling and logging patterns, test framework and test layout.",
        "**Prefer framework-provided security mechanisms** over hand-written ones (parameterized queries/ORM binding, template auto-escaping, built-in CSRF protection, the framework's authz annotations/middleware, vetted crypto APIs and password hashers).",
        "**Allowlists over denylists.** Never fix injection or XSS by blacklisting characters or keywords; validate against what is allowed and encode/parameterize at the sink.",
        "**Enforce security on the server / at the trust boundary.** Client-side checks are never a fix.",
        "**Fail securely.** On errors, deny access and reveal no internals (no stack traces, SQL, paths, secrets) to clients.",
        "**No new dependencies** unless the task allows it; prefer libraries already listed in section 1. If a new dependency is unavoidable, pin a current, maintained version and say why in the completion log.",
        "**Never weaken or delete existing tests** to make a build pass. Never disable security features to make something work.",
        "**No test suite?** Add the regression test with the stack's standard test framework only if that needs no new build infrastructure beyond a test dependency already common for the stack; otherwise write the manual verification steps (exact request/input and expected result) into the completion log.",
        "**Secrets:** never print, log or commit secrets. Removing a hard-coded secret from code does not un-leak it - mark rotation as `needs-human`.",
        "**Stop instead of guessing.** If a fix would change behavior that legitimate users rely on, or needs a product/ops decision (e.g. password policy, session timeout values, key rotation), set `status: needs-decision`, write the question in the task, and continue with the next task.",
        "Run the full build + test suite at the end and report the result in section 5.",
    ]
    for r in rules:
        w("- %s" % r)
    w("\n## 1. Project context\n")
    langs = ", ".join("%s (%s%%)" % (l["language"], l["share"]) for l in as_list(ctx["inventory"].get("languages"))[:6])
    w("- **Languages:** %s" % (langs or "-"))
    w("- **Frameworks / libraries:** %s" % (", ".join(map(str, as_list(recon.get("frameworks")) or as_list(ctx["inventory"].get("frameworks_detected")))) or "-"))
    for key, label in (("build", "Build"), ("test", "Test"), ("lint", "Lint / static analysis"), ("run", "Run locally")):
        if conv.get(key):
            w("- **%s:** `%s`" % (label, conv[key]))
    if conv.get("summary"):
        w("- **Conventions:** %s" % conv["summary"])
    for item in as_list(conv.get("style")):
        w("  - %s" % item)
    for item in as_list(conv.get("patterns")):
        w("  - %s" % item)
    if conv.get("security_libraries"):
        w("- **Security mechanisms already in use (reuse them):** %s" % ", ".join(map(str, as_list(conv["security_libraries"]))))
    if conv.get("agent_instructions_files"):
        w("- **Also obey:** %s" % ", ".join("`%s`" % x for x in as_list(conv["agent_instructions_files"])))
    if conv.get("test_conventions"):
        w("- **Tests:** %s" % conv["test_conventions"])
    w("")
    w("## 2. Shared prerequisites\n")
    if plan.get("shared_prerequisites"):
        for p in plan["shared_prerequisites"]:
            w("### %s - %s\n" % (p.get("id", "PRE"), p.get("title")))
            w("%s\n" % p.get("detail", ""))
            w("Blocks: %s\n" % ", ".join(task_id.get(b, b) for b in p.get("blocks", [])))
    else:
        w("None.\n")
    w("## 3. Execution plan\n")
    w("| # | Task | Finding | Severity | Title | Depends on | Parallel group | Effort |\n|---:|---|---|---|---|---|---|---|")
    for n, fid in enumerate(order, 1):
        f = fmap[fid]
        dep = [task_id.get(d, d) for d in deps.get(fid, []) + as_list((f.get("remediation") or {}).get("depends_on"))] + prereq_for.get(fid, [])
        w("| %d | %s | %s | %s | %s | %s | %s | %s |" % (n, task_id[fid], fid, f["severity"], md_escape_cell(f["title"]),
                                                         ", ".join(sorted(set(dep))) or "-", groups.get(fid, "-"), (f.get("remediation") or {}).get("effort", "-")))
    w("\n## 4. Tasks\n")
    for fid in order:
        f = fmap[fid]
        if f["severity"] == "info" and fid == (info[0]["id"] if info else None):
            w("### Optional hardening (info)\n")
        rem = f.get("remediation") or {}
        tid = task_id[fid]
        w("### %s - %s\n" % (tid, f["title"]))
        w("```yaml")
        w("id: %s" % tid)
        w("finding: %s" % fid)
        w("status: open            # open | in-progress | done | needs-decision | needs-human | obsolete | wont-fix")
        w("severity: %s" % f["severity"])
        if f.get("cvss_score") is not None:
            w("cvss: %.1f  # %s" % (f["cvss_score"], f["cvss_vector"]))
        w("confidence: %s" % f.get("confidence", "possible"))
        w("cwe: [%s]" % ", ".join(f.get("cwe", [])))
        w("check: %s" % f.get("check_id", "-"))
        w("files:")
        for l in f.get("locations", []) or [{}]:
            w("  - %s" % loc_text(l))
        dep = [task_id.get(d, d) for d in deps.get(fid, []) + as_list(rem.get("depends_on"))] + prereq_for.get(fid, [])
        w("depends_on: [%s]" % ", ".join(sorted(set(dep))))
        w("parallel_group: %s" % groups.get(fid, "-"))
        w("effort: %s" % rem.get("effort", "-"))
        w("breaking_change_risk: %s" % rem.get("breaking_change_risk", "unknown"))
        w("```\n")
        w("**Problem.** %s\n" % (f.get("description") or "").strip())
        if f.get("data_flow"):
            w("**Data flow.**")
            for s in as_list(f["data_flow"]):
                w("- %s" % s)
            w("")
        if f.get("evidence"):
            w("**Anchor (code as audited).**\n")
            for e in f["evidence"][:3]:
                if e.get("file"):
                    w("`%s`" % loc_text({"file": e.get("file"), "start_line": e.get("start_line"), "end_line": e.get("end_line")}))
                w("```%s\n%s\n```\n" % (code_lang(e), e.get("code", "").rstrip("\n")))
        steps = as_list(rem.get("steps"))
        w("**Required change.**")
        if steps:
            for i, s in enumerate(steps, 1):
                w("%d. %s" % (i, s))
        else:
            w(f.get("recommendation") or rem.get("summary") or "See finding in report.md.")
        w("")
        if rem.get("code_example"):
            ex = rem["code_example"]
            w("**Reference sketch** (adapt to the surrounding code; do not paste blindly).\n\n%s\n" % (ex if "```" in ex else "```\n%s\n```" % ex))
        if rem.get("preserve"):
            w("**Preserve (must not change).**")
            for s in as_list(rem["preserve"]):
                w("- %s" % s)
            w("")
        if rem.get("do_not"):
            w("**Do not.**")
            for s in as_list(rem["do_not"]):
                w("- %s" % s)
            w("")
        if f.get("security_requirement"):
            w("**Security requirement this task must satisfy.** %s\n" % f["security_requirement"])
        if rem.get("defense_in_depth"):
            w("**Defense in depth** (optional; only code-level items, only if low-risk and in scope - otherwise list them in the completion log for humans).")
            for s in as_list(rem["defense_in_depth"]):
                w("- %s" % s)
            w("")
        w("**Acceptance criteria.**")
        for s in as_list(rem.get("acceptance_criteria")) or ["The vulnerable behavior described above is no longer possible.", "All existing tests pass."]:
            w("- [ ] %s" % s)
        w("")
        if rem.get("regression_test"):
            w("**Regression test.** %s\n" % rem["regression_test"])
        cmds = as_list(rem.get("verification_commands")) or ([conv["test"]] if conv.get("test") else [])
        if cmds:
            w("**Verification.**")
            for c in cmds:
                w("- `%s`" % c)
            w("")
        if rem.get("verifier_notes"):
            w("**Notes from verification.** %s\n" % rem["verifier_notes"])
        if f.get("references"):
            w("**References.** %s\n" % " · ".join(as_list(f["references"])[:5]))
        w("---\n")
    if deferred:
        w("## Deferred tasks (blocked by a human precondition)\n")
        w("Do **not** implement these on the main line until the precondition is met; then treat them like normal tasks (they keep their finding id).\n")
        for f in deferred:
            rem = f.get("remediation") or {}
            w("- **%s** (%s, %s) - waiting for: %s. Steps: %s" % (f["id"], f["severity"], f["title"], rem.get("defer_until"),
                                                               " ".join(map(str, as_list(rem.get("steps")))) or rem.get("summary", "")))
        w("")
    if human:
        w("## Human actions (not for the agent)\n")
        w("These need a person (credentials, accounts, infrastructure, legal/product decisions). Do not attempt them; list them in the completion log.\n")
        for f in human:
            rem = f.get("remediation") or {}
            w("- **%s** (%s, %s): %s" % (f["id"], f["severity"], f["title"], " ".join(map(str, as_list(rem.get("steps")))) or rem.get("summary") or f.get("recommendation", "")))
        w("")
    w("## 5. Completion log\n")
    w("| Task | Status | Commit | Notes |\n|---|---|---|---|")
    for fid in order:
        w("| %s | open | | |" % task_id[fid])
    for f in deferred:
        w("| %s (deferred) | blocked | | %s |" % (f["id"], md_escape_cell((f.get("remediation") or {}).get("defer_until"))))
    for f in human:
        w("| %s (human) | open | | |" % f["id"])
    w("")
    w("Final build/test result: _(fill in)_\n")
    return "\n".join(o)


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def find_browser():
    cands = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ] + [shutil.which(n) for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "msedge", "chrome")]
    return next((c for c in cands if c and os.path.exists(c)), None)


MERMAID_JS = Path(__file__).resolve().parent / "vendor" / "mermaid.min.js"
_SVG_RE = re.compile(r"<svg\b.*?</svg>", re.S)


def render_mermaid_svg(src):
    """Mermaid source -> static SVG via headless Chromium, or None.

    Rendered once at build time so the report carries no script (it is confidential and must
    open offline) and the diagram also appears in the PDF. securityLevel "strict" because node
    labels come from the audited code base and must not become markup.
    """
    exe = find_browser()
    if not exe or not MERMAID_JS.exists() or not src:
        return None
    page = ('<!doctype html><meta charset="utf-8"><body><pre class="mermaid">%s</pre>'
            '<script src="%s"></script><script>'
            'mermaid.initialize({startOnLoad:false,securityLevel:"strict",theme:"neutral",'
            'flowchart:{htmlLabels:false}});'
            'mermaid.run().catch(function(){document.body.innerHTML="";});'
            '</script></body>') % (esc(src), MERMAID_JS.as_uri())
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "dfd.html"
        f.write_text(page, encoding="utf-8")
        cmd = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--virtual-time-budget=15000",
               "--dump-dom", f.as_uri()]
        try:
            out = subprocess.run(cmd, capture_output=True, timeout=90, text=True).stdout
        except Exception:  # noqa: BLE001
            return None
    m = _SVG_RE.search(out or "")
    return m.group(0) if m else None


def try_pdf(html_path):
    exe = find_browser()
    if not exe:
        return None, "no Chromium-based browser found - open report.html and print to PDF"
    pdf = html_path.with_suffix(".pdf")
    cmd = [exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", "--no-first-run",
           "--print-to-pdf=%s" % pdf, html_path.resolve().as_uri()]
    try:
        subprocess.run(cmd, capture_output=True, timeout=120)
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)
    return (pdf, None) if pdf.exists() and pdf.stat().st_size > 0 else (None, "browser did not produce a PDF")


# ---------------------------------------------------------------------------

RATING_NOTE = {
    "en": "The severity of a finding is its **risk**, determined qualitatively as a function of **likelihood of a successful attack** and **impact** (NIST 800-30, three levels each), combined in the five-level risk matrix below. Likelihood considers the threat agent's motivation and capability and the effectiveness of controls already in place; impact aims at business impact (loss of assets, mission, reputation). Where the rating was uncertain (unfamiliar vulnerability or attacker type, partially effective controls) the auditors used the **OWASP Risk Rating Methodology** for a structured, explainable estimate. A **CVSS v3.1** base vector is added as a supplementary, industry-standard technical score; it does not determine the severity. Ratings from a static review are reviewable estimates: deployment, threat landscape and business value were inferred, not observed.",
    "de": "Der Schweregrad eines Befunds ist sein **Risiko**, qualitativ bestimmt aus **Eintrittswahrscheinlichkeit eines erfolgreichen Angriffs** und **Schadensausmass** (NIST 800-30, je drei Stufen), kombiniert in der fünfstufigen Risikomatrix unten. Die Wahrscheinlichkeit berücksichtigt Motivation und Fähigkeit des Bedrohungsakteurs sowie die Wirksamkeit bestehender Kontrollen; das Ausmass zielt auf die geschäftliche Auswirkung (Verlust von Werten, Auftrag, Reputation). Bei unsicherer Einschätzung (unbekannte Schwachstellen- oder Angreifertypen, teilweise wirksame Kontrollen) wurde die **OWASP Risk Rating Methodology** für eine strukturierte, nachvollziehbare Bewertung verwendet. Ein **CVSS-v3.1**-Basisvektor ergänzt als branchenüblicher technischer Wert; er bestimmt den Schweregrad nicht. Bewertungen aus einer statischen Prüfung sind überprüfbare Schätzungen: Betrieb, Bedrohungslage und Geschäftswert wurden abgeleitet, nicht beobachtet.",
}
OWASP_NOTE = {
    "en": "Likelihood = average of the rated threat-agent factors (skill level, motive, opportunity, size) and vulnerability factors (ease of discovery, ease of exploit, awareness, intrusion detection); impact = average of the business-impact factors (financial damage, reputation damage, non-compliance, privacy violation), or of the technical-impact factors (loss of confidentiality, integrity, availability, accountability) if the business impact cannot be determined. Factors range 0-9; irrelevant factors are omitted. Averages map to **Low (0 to <3)**, **Medium (3 to <6)**, **High (6 to 9)** and are combined with the same matrix.",
    "de": "Wahrscheinlichkeit = Mittelwert der bewerteten Faktoren zu Bedrohungsakteur (Skill Level, Motive, Opportunity, Size) und Schwachstelle (Ease of Discovery, Ease of Exploit, Awareness, Intrusion Detection); Ausmass = Mittelwert der Business-Impact-Faktoren (Financial Damage, Reputation Damage, Non-Compliance, Privacy Violation) bzw. der technischen Faktoren (Verlust von Vertraulichkeit, Integrität, Verfügbarkeit, Nachvollziehbarkeit), falls der Geschäftsschaden nicht bestimmbar ist. Faktoren 0-9; irrelevante Faktoren werden weggelassen. Mittelwerte werden auf **Niedrig (0 bis <3)**, **Mittel (3 bis <6)**, **Hoch (6 bis 9)** abgebildet und mit derselben Matrix kombiniert.",
}


def main():
    global LBL, LANG
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--pdf", action="store_true")
    ap.add_argument("--previous", default=None)
    ap.add_argument("--lang", default=None)
    ap.add_argument("--no-diagrams", action="store_true", help="skip rendering the DFD to SVG (no browser start)")
    args = ap.parse_args()
    run = Path(args.run_dir).resolve()
    warnings = []
    inv = load_json(run / "inventory.json", {}) or {}
    recon = load_json(run / "recon.json", {}) or {}
    cands = load_json(run / "candidates.json", None)
    if cands is None:
        print("ERROR: %s missing - run merge_findings.py first" % (run / "candidates.json"), file=sys.stderr)
        return 1
    cons = load_json(run / "consolidation.json", {}) or {}
    target = Path(inv.get("target") or ".")
    config = load_json(target / ".security-audit" / "config.json", {}) or {}
    LANG = (args.lang or cons.get("report_language") or config.get("report_language") or "en").lower()[:2]
    if LANG not in L:
        LANG = "en"
    LBL = L[LANG]

    findings, dropped = apply_consolidation(cands, cons, warnings)
    rejected = as_list(cands.get("rejected")) + dropped
    id_map = assign_ids(findings)
    # mask_deep is a safety net: agents must already mask secrets, but one plaintext key in a
    # report that gets mailed around is one too many
    findings = [mask_deep(drop_self_refs(remap_ids(f, id_map))) for f in findings]
    findings = [label_old_ids(f) for f in findings]
    for key in ("executive_summary", "overall_risk_rationale", "key_recommendations", "limitations"):
        if cons.get(key):
            cons[key] = remap_ids(cons[key], id_map)
    if cons.get("remediation_plan"):
        cons["remediation_plan"]["shared_prerequisites"] = remap_ids(
            as_list(cons["remediation_plan"].get("shared_prerequisites")), id_map)
    for f in findings:
        v = f.get("verification") or {}
        if not v.get("verdict") and f.get("found_by") == "verifier":
            f["verification"] = {"verdict": f.get("confidence", "likely"), "reasoning": t("found_by_verifier")}
    prev = find_previous(run, args.previous or cons.get("previous_findings"))
    comparison = compare_previous(findings, prev)
    apply_accepted(findings, config)
    plan = remap_plan(cons.get("remediation_plan"), id_map)
    if not plan.get("phases"):
        plan["phases"] = default_phases(findings)
    extra = [str((target / d).resolve()) for d in as_list(config.get("extra_checklists"))]
    if (target / ".security-audit" / "checks").is_dir():
        extra.append(str(target / ".security-audit" / "checks"))
    catalog = load_catalog(extra)
    # lead corrections of recon/threat model, coverage and positives
    ro = cons.get("recon_overrides") or {}
    for k, val in ro.items():
        if k == "threats" and isinstance(val, dict):
            for th in as_list(recon.get("threats")):
                th.update(val.get(th.get("id"), {}))
        else:
            recon[k] = val
    recon = mask_deep(remap_ids(recon, id_map))
    cov = dict(cands.get("coverage") or {})
    for co in as_list(cons.get("coverage_overrides")):
        if co.get("check_id"):
            cov[co["check_id"]] = dict(cov.get(co["check_id"], {}), **co)
    cov = {k: remap_ids(v, id_map) for k, v in cov.items()}
    positives = as_list(cons["positives_replace"]) if "positives_replace" in cons else as_list(cands.get("positives")) + as_list(cons.get("positives"))
    positives = mask_deep(remap_ids(positives, id_map))
    rejected = mask_deep(remap_ids(rejected, id_map))
    run_meta = load_json(run / "run.json", {}, warn=False) or {}
    depth = norm_depth(run_meta.get("depth"))
    coverage_modules = build_coverage(catalog, cov, recon, findings, depth)
    git = inv.get("git") or {}
    meta = {
        "project": cons.get("project_display_name") or config.get("project_name") or inv.get("project_name") or target.name,
        "target": str(target),
        "commit": git.get("commit"), "commit_short": (git.get("commit") or "")[:10], "branch": git.get("branch"),
        "date": cons.get("audit_date") or (run.name[:10] if re.match(r"\d{4}-\d{2}-\d{2}", run.name) else dt.date.today().isoformat()),
        "version": str(cons.get("report_version") or "1.0"),
        "classification": cons.get("classification") or config.get("classification") or t("classification"),
        "depth": depth, "depth_text": t("depth_" + depth),
    }
    scope_info = load_json(run / "scope.json", {}, warn=False) or {}
    if scope_info.get("mode") == "incremental":
        base = scope_info.get("base") or {}
        meta["mode_text"] = t("mode_incremental") % dict(scope_info.get("counts") or {}, base=" ".join(
            str(x) for x in (base.get("date") or base.get("since"), ("(%s)" % str(base["commit"])[:10]) if base.get("commit") else None) if x) or "?")
        cons["limitations"] = as_list(cons.get("limitations")) + [t("limit_incremental")]
    else:
        meta["mode_text"] = t("mode_full")
    meta["paths_text"] = ", ".join(as_list(scope_info.get("paths"))) or None
    # the audit reads a snapshot of the commit; only a worktree snapshot contains uncommitted changes
    if run_meta.get("snapshot") == "worktree" or (not run_meta and git.get("dirty")):
        meta["commit"] = (meta["commit"] or "") + " (+ uncommitted changes)"
    counts = {s: sum(1 for f in findings if f["severity"] == s and f.get("status") != "accepted") for s in SEVERITIES}
    orisk = overall_risk(findings, cons)
    for key in ("executive_summary", "overall_risk_rationale"):
        cons[key] = fill_placeholders(cons.get(key), counts, sum(counts.values()), orisk)
    cons["key_recommendations"] = [fill_placeholders(x, counts, sum(counts.values()), orisk) for x in as_list(cons.get("key_recommendations"))]
    if "open_questions" in cons:  # lead-curated list replaces the raw auditor questions
        oq = [q if isinstance(q, dict) else {"module": "", "question": q} for q in as_list(cons["open_questions"])]
    else:
        oq = as_list(cands.get("open_questions"))
    oq = [mask_deep(remap_ids(q, id_map)) for q in oq]
    validate_tasks(findings, plan, warnings)
    ctx = {
        "inventory": inv, "recon": recon, "findings": findings, "consolidation": cons, "comparison": comparison,
        "meta": meta, "plan": plan, "coverage_modules": coverage_modules, "rejected": rejected,
        "positives": positives,
        "open_questions": oq, "overall_risk": orisk,
        "rating_note": RATING_NOTE[LANG], "owasp_note": OWASP_NOTE[LANG],
        "dfd_svg": None if args.no_diagrams else render_mermaid_svg(recon.get("dfd_mermaid")),
    }
    final = {
        "meta": dict(meta, audit_date=meta["date"], skill_version=SKILL_VERSION, language=LANG,
                     overall_risk=ctx["overall_risk"]),
        "summary": {s: sum(1 for f in findings if f["severity"] == s and f.get("status") != "accepted") for s in SEVERITIES},
        "findings": findings, "rejected": rejected, "comparison": comparison, "remediation_plan": plan,
        "coverage": [{"module": m["id"], "applicable": m["applicable"], "checks": m["rows"]} for m in coverage_modules],
        "positives": ctx["positives"], "id_map": id_map,
    }
    dump_json(final, run / "findings.json")
    terms = as_list(config.get("redact")) + as_list(cons.get("redact"))
    home = os.path.expanduser("~")
    split = len(findings) > SPLIT_AT
    for name in ("report-full.html", "report-full.md"):
        if (run / name).exists() and not split:
            (run / name).unlink()  # stale from an earlier render with more findings
    if split:
        (run / "report-full.html").write_text(redact(render_html(dict(ctx, short=False)), terms, home), encoding="utf-8")
        (run / "report-full.md").write_text(redact(render_md(dict(ctx, short=False)), terms, home), encoding="utf-8")
    ctx["short"] = split
    (run / "report.html").write_text(redact(render_html(ctx), terms, home), encoding="utf-8")
    (run / "report.md").write_text(redact(render_md(ctx), terms, home), encoding="utf-8")
    tasks_text, parts = split_tasks(render_tasks(ctx), ctx)
    (run / "remediation-tasks.md").write_text(redact(tasks_text, terms, home), encoding="utf-8")
    rdir = run / "remediation"
    if rdir.exists():
        for old in rdir.glob("*.md"):
            old.unlink()
    for name, text in parts:
        rdir.mkdir(exist_ok=True)
        (rdir / name).write_text(redact(text, terms, home), encoding="utf-8")
    print("Wrote %s/{findings.json, report.html, report.md, remediation-tasks.md}%s%s" % (
        run, " + report-full.html/.md" if split else "", (" + remediation/ (%d files)" % len(parts)) if parts else ""))
    print("Findings: %d (%s); rejected: %d; overall risk: %s" % (
        len(findings), ", ".join("%s %d" % (s, final["summary"][s]) for s in SEVERITIES if final["summary"][s]), len(rejected), ctx["overall_risk"]))
    if args.pdf:
        pdf, err = try_pdf(run / "report.html")
        print("PDF: %s" % (pdf if pdf else "skipped (%s)" % err))
    for wmsg in warnings + ctx.get("warnings", []):
        print("WARN: " + wmsg)
    return 0


LANG = "en"

if __name__ == "__main__":
    sys.exit(main())
