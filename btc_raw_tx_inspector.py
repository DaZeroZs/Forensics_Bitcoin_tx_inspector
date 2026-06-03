#!/usr/bin/env python3
"""
₿ Bitcoin Transaction Inspector
=================================

Decodes, explains, and audits Bitcoin transactions.
Pure Python 3.8+ — no external dependencies.

Features:
  - Full binary parsing: Legacy, SegWit, Taproot
  - Script explanation: step-by-step execution in plain language
  - Signature analysis: ECDSA/Schnorr, all 8 SIGHASH combinations
  - Script auditing: 18 security/correctness checks
  - Lightning detection: Funding TX, HTLC, Commitment TX
  - Quantum risk analysis: per address type
  - Privacy analysis: address reuse, change detection, wallet fingerprinting
  - Address intelligence: OFAC, exchanges, scams (layered confidence model)
  - Interactive HTML report with dark/light theme
  - Findings system with stable codes for machine processing

Usage:
  python btc_raw_tx_inspector.py <txid>                    # Analyze transaction
  python btc_raw_tx_inspector.py <txid> --html --open      # HTML report in browser
  python btc_raw_tx_inspector.py <txid> --findings          # Show findings only
  python btc_raw_tx_inspector.py <txid> --findings --json   # Machine-readable findings
  python btc_raw_tx_inspector.py <txid> --fetch-fee-estimates  # Compare to mempool
  python btc_raw_tx_inspector.py --rawhex <hex>             # Offline analysis
  python btc_raw_tx_inspector.py --update-intel             # Download OFAC + create templates
  python btc_raw_tx_inspector.py --network testnet --api https://mempool.space/testnet/api <txid>

See README.md for full documentation.
"""

import argparse
import hashlib
import html as html_mod
import json
import os
import sys
import urllib.request
import webbrowser
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import List, Optional, Tuple, Dict, Any

VERSION = "3.1"


# =====================================================================
# Section 1 – Opcode names
# =====================================================================

OPCODES: Dict[int, str] = {
    0x00: "OP_0",
    0x4c: "OP_PUSHDATA1",
    0x4d: "OP_PUSHDATA2",
    0x4e: "OP_PUSHDATA4",
    0x4f: "OP_1NEGATE",
    0x51: "OP_1",  0x52: "OP_2",  0x53: "OP_3",  0x54: "OP_4",
    0x55: "OP_5",  0x56: "OP_6",  0x57: "OP_7",  0x58: "OP_8",
    0x59: "OP_9",  0x5a: "OP_10", 0x5b: "OP_11", 0x5c: "OP_12",
    0x5d: "OP_13", 0x5e: "OP_14", 0x5f: "OP_15", 0x60: "OP_16",
    0x61: "OP_NOP",
    0x63: "OP_IF",       0x64: "OP_NOTIF",
    0x67: "OP_ELSE",     0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",   0x6a: "OP_RETURN",
    0x6b: "OP_TOALTSTACK",  0x6c: "OP_FROMALTSTACK",
    0x73: "OP_IFDUP",    0x74: "OP_DEPTH",
    0x75: "OP_DROP",     0x76: "OP_DUP",
    0x77: "OP_NIP",      0x78: "OP_OVER",
    0x79: "OP_PICK",     0x7a: "OP_ROLL",
    0x7b: "OP_ROT",      0x7c: "OP_SWAP",    0x7d: "OP_TUCK",
    0x82: "OP_SIZE",
    0x87: "OP_EQUAL",    0x88: "OP_EQUALVERIFY",
    0xa6: "OP_RIPEMD160", 0xa7: "OP_SHA1",
    0xa8: "OP_SHA256",    0xa9: "OP_HASH160",
    0xaa: "OP_HASH256",
    0xab: "OP_CODESEPARATOR",
    0xac: "OP_CHECKSIG",          0xad: "OP_CHECKSIGVERIFY",
    0xae: "OP_CHECKMULTISIG",     0xaf: "OP_CHECKMULTISIGVERIFY",
    0xb1: "OP_CHECKLOCKTIMEVERIFY",
    0xb2: "OP_CHECKSEQUENCEVERIFY",
    0xba: "OP_CHECKSIGADD",
}


# =====================================================================
# Section 1b – Known address intelligence
#
# Quellenbasiertes Adressen-Intelligence-System.
#
# Jede Adresse hat ein Confidence-Level das angibt wie belastbar
# die Attribution ist:
#
#   official         – OFAC SDN, FBI, DOJ, Gerichtsdokument
#   public_reported  – Seriöse Analyseberichte, Exchange-Selbstauskunft
#   community        – BitcoinAbuse, Chainabuse, Foren, OSINT
#   heuristic        – Cluster-Analyse, Vermutung
#
# WICHTIG: Diese eingebaute Liste ist eine DEMO für Lernen und
# Analyse. Sie ist NICHT vollständig. Für professionelle Compliance
# sind kommerzielle Dienste (Chainalysis, Elliptic) nötig.
#
# Die Daten können extern als known_addresses.json ergänzt werden.
# =====================================================================

# Confidence-Stufen mit Priorität (höher = belastbarer)
# Unterstützt auch die erweiterten Stufen aus den JSON-Dateien
_CONFIDENCE_PRIORITY: Dict[str, int] = {
    "official": 100,
    "blockchain_fact": 100,                        # Direkt aus der Blockchain verifizierbar
    "blockchain_fact_plus_historical_context": 95,  # Blockchain + historischer Kontext
    "historical_protocol_fact": 95,
    "public_reported": 70,
    "public_historical_context": 70,
    "public_protocol_context": 70,
    "community": 40,
    "heuristic": 25,
    "unknown": 0,
}

# Wie der Confidence-Level im Report formuliert wird
_CONFIDENCE_LANGUAGE: Dict[str, str] = {
    "official": "Offiziell belegt (Regierungsbehörde, Gerichtsdokument)",
    "blockchain_fact": "Blockchain-Fakt (direkt auf der Blockchain verifizierbar)",
    "blockchain_fact_plus_historical_context": "Blockchain-Fakt + historischer Kontext",
    "historical_protocol_fact": "Historisches Protokoll-Fakt",
    "public_reported": "Öffentlich berichtet (seriöse Quelle, nicht unabhängig verifiziert)",
    "public_historical_context": "Öffentlicher historischer Kontext",
    "public_protocol_context": "Öffentlicher Protokoll-Kontext",
    "community": "Community-Meldung (Hinweis, kein gerichtsfester Nachweis)",
    "heuristic": "Heuristisch vermutet (automatische Analyse, kann falsch sein)",
    "unknown": "Quelle unbekannt",
}

@dataclass
class KnownAddressEntry:
    """Ein Eintrag in der Adressen-Intelligence-Datenbank."""
    address: str
    category: str           # exchange_hot, exchange_cold, sanctioned, scam, etc.
    label: str              # Menschenlesbarer Name
    risk: str               # NONE, LOW, MEDIUM, HIGH, CRITICAL
    description: str        # Ausführliche Beschreibung
    confidence: str         # official, public_reported, community, heuristic
    source: str             # z.B. "OFAC SDN List", "blockchain.info labels"
    case_name: str = ""     # Optionaler Fall-Name (z.B. "Twitter-Hack 2020")

# Verfeinerte Kategorien
_ADDR_CATEGORY_DISPLAY: Dict[str, Tuple[str, str, str]] = {
    "exchange_hot":     ("#2196F3", "🏦", "Exchange Hot Wallet"),
    "exchange_cold":    ("#1565C0", "🏦", "Exchange Cold Wallet"),
    "exchange":         ("#2196F3", "🏦", "Exchange"),
    "mixer":            ("#FF9800", "🌀", "Mixer/Tumbler"),
    "sanctioned":       ("#F44336", "⛔", "Sanktioniert"),
    "historical":       ("#9C27B0", "📜", "Historisch"),
    "scam":             ("#F44336", "🚨", "Scam/Betrug"),
    "ponzi":            ("#F44336", "🚨", "Ponzi-Schema"),
    "ransomware":       ("#D32F2F", "💀", "Ransomware"),
    "hack_proceeds":    ("#F44336", "🔓", "Hack-Erlöse"),
    "darknet":          ("#F44336", "🕸️", "Darknet"),
    "seized":                  ("#FF5722", "👮", "Beschlagnahmt"),
    "mining_pool":             ("#4CAF50", "⛏️", "Mining-Pool"),
    "donation":                ("#8BC34A", "💚", "Spende"),
    "burn":                    ("#607D8B", "🔥", "Burn-Adresse"),
    "exchange_cold_or_reserve": ("#1565C0", "🏦", "Exchange Cold/Reserve"),
    "proof_of_burn":           ("#607D8B", "🔥", "Proof-of-Burn"),
}

# Lookup-Dict – wird beim Import aus allen Intel-Quellen befüllt
_KNOWN_ADDR_LOOKUP: Dict[str, KnownAddressEntry] = {}

# Teaching Cases – Fälle mit Lernpunkten (geladen aus intel/teaching_cases.json)
_TEACHING_CASES: Dict[str, Dict[str, Any]] = {}  # address → case dict


def _load_intel_folder() -> None:
    """
    Lädt alle Intel-Quellen aus dem /intel/ Ordner und known_addresses.json.

    Reihenfolge (höhere Confidence überschreibt niedrigere):
      1. intel/teaching_cases.json     → Lehr-Fälle mit Lernpunkten
      2. intel/ofac_addresses.json     → OFAC-sanktionierte Adressen
      3. intel/exchange_addresses.json → Exchange/Mining/Mixer
      4. intel/bitcoinabuse_cache.json → Community-Reports (optional)
      5. known_addresses.json          → Legacy-Datei (Abwärtskompatibilität)

    Jede Quelle wird mit ihrem Confidence-Level geladen.
    Bei Duplikaten gewinnt die Quelle mit höherer Confidence.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    intel_dir = os.path.join(script_dir, "intel")
    loaded_count = 0

    def _add_entry(entry: KnownAddressEntry) -> None:
        nonlocal loaded_count
        existing = _KNOWN_ADDR_LOOKUP.get(entry.address)
        if existing:
            # Höhere Confidence überschreibt niedrigere
            existing_prio = _CONFIDENCE_PRIORITY.get(existing.confidence, 0)
            new_prio = _CONFIDENCE_PRIORITY.get(entry.confidence, 0)
            if new_prio <= existing_prio:
                return  # Bestehender Eintrag hat höhere/gleiche Confidence
        _KNOWN_ADDR_LOOKUP[entry.address] = entry
        loaded_count += 1

    # ── 1. Teaching Cases ──
    tc_path = os.path.join(intel_dir, "teaching_cases.json")
    if os.path.exists(tc_path):
        try:
            with open(tc_path, "r", encoding="utf-8") as f:
                tc_raw = json.load(f)
            # Unterstütze beide Formate:
            #   Alt: [{case_name, addresses, ...}, ...]
            #   Neu: {"_meta": {...}, "cases": [{case_name, addresses, ...}, ...]}
            if isinstance(tc_raw, dict) and "cases" in tc_raw:
                cases = tc_raw["cases"]
            elif isinstance(tc_raw, list):
                cases = tc_raw
            else:
                cases = []
            for case in cases:
                if isinstance(case, dict) and "addresses" in case:
                    case_name = case.get("case_name", "")
                    case_source = case.get("source", "teaching_cases.json")
                    case_conf = case.get("confidence", "public_reported")
                    for addr_info in case.get("addresses", []):
                        addr = addr_info.get("address", "")
                        if not addr:
                            continue
                        _add_entry(KnownAddressEntry(
                            address=addr,
                            category=addr_info.get("category", "historical"),
                            label=addr_info.get("label", ""),
                            risk=addr_info.get("risk", "NONE"),
                            description=addr_info.get("description", ""),
                            confidence=case_conf,
                            source=case_source,
                            case_name=case_name,
                        ))
                        # Teaching Points + Instructor Notes speichern
                        tp = case.get("teaching_points", [])
                        instructor_note = case.get("instructor_note", "")
                        _TEACHING_CASES[addr] = {
                            "case_name": case_name,
                            "case_type": case.get("case_type", ""),
                            "teaching_points": tp,
                            "instructor_note": instructor_note,
                            "date": case.get("date", ""),
                            "source_url": case.get("source_url", ""),
                        }
        except Exception as e:
            print(f"⚠ teaching_cases.json: {e}", file=sys.stderr)

    # ── 2. OFAC Adressen ──
    ofac_path = os.path.join(intel_dir, "ofac_addresses.json")
    if os.path.exists(ofac_path):
        try:
            with open(ofac_path, "r", encoding="utf-8") as f:
                ofac_data = json.load(f)
            for entry in ofac_data:
                addr = entry.get("address", "")
                if not addr:
                    continue
                _add_entry(KnownAddressEntry(
                    address=addr,
                    category="sanctioned",
                    label=entry.get("label", "OFAC-sanktioniert"),
                    risk=entry.get("risk", "CRITICAL"),
                    description=entry.get("description", "Von OFAC sanktionierte Adresse."),
                    confidence="official",
                    source=f"OFAC SDN List ({entry.get('program', '')})",
                    case_name=entry.get("entity", ""),
                ))
        except Exception as e:
            print(f"⚠ ofac_addresses.json: {e}", file=sys.stderr)

    # ── 3. Exchange / Mining / Mixer Adressen ──
    exch_path = os.path.join(intel_dir, "exchange_addresses.json")
    if os.path.exists(exch_path):
        try:
            with open(exch_path, "r", encoding="utf-8") as f:
                exch_raw = json.load(f)
            # Unterstütze beide Formate:
            #   Alt: [{address, label, ...}, ...]
            #   Neu: {"_meta": {...}, "addresses": [{address, label, ...}, ...]}
            if isinstance(exch_raw, dict) and "addresses" in exch_raw:
                exch_data = exch_raw["addresses"]
            elif isinstance(exch_raw, list):
                exch_data = exch_raw
            else:
                exch_data = []
            for entry in exch_data:
                addr = entry.get("address", "")
                if not addr:
                    continue
                desc = entry.get("description", "")
                if not desc:
                    desc = f"{entry.get('label', '')} ({entry.get('entity', '')})"
                teaching_note = entry.get("teaching_note", "")
                if teaching_note:
                    desc += f"\n\nLEHRHINWEIS: {teaching_note}"
                _add_entry(KnownAddressEntry(
                    address=addr,
                    category=entry.get("category", "exchange"),
                    label=entry.get("label", ""),
                    risk=entry.get("risk", "NONE"),
                    description=desc,
                    confidence=entry.get("confidence", "public_reported"),
                    source=entry.get("source", "exchange_addresses.json"),
                ))
        except Exception as e:
            print(f"⚠ exchange_addresses.json: {e}", file=sys.stderr)

    # ── 4. BitcoinAbuse Cache (optional) ──
    abuse_path = os.path.join(intel_dir, "bitcoinabuse_cache.json")
    if os.path.exists(abuse_path):
        try:
            with open(abuse_path, "r", encoding="utf-8") as f:
                abuse_data = json.load(f)
            for entry in abuse_data:
                addr = entry.get("address", "")
                if not addr:
                    continue
                _add_entry(KnownAddressEntry(
                    address=addr,
                    category=entry.get("category", "scam"),
                    label=entry.get("label", "Community-gemeldeter Missbrauch"),
                    risk=entry.get("risk", "MEDIUM"),
                    description=entry.get("description", ""),
                    confidence="community",
                    source=entry.get("source", "BitcoinAbuse"),
                ))
        except Exception as e:
            print(f"⚠ bitcoinabuse_cache.json: {e}", file=sys.stderr)

    # ── 5. Legacy known_addresses.json (Abwärtskompatibilität) ──
    legacy_path = os.path.join(script_dir, "known_addresses.json")
    if os.path.exists(legacy_path):
        try:
            with open(legacy_path, "r", encoding="utf-8") as f:
                legacy_data = json.load(f)
            for entry in legacy_data:
                addr = entry.get("address", "")
                if not addr or addr.startswith("BEISPIEL"):
                    continue
                _add_entry(KnownAddressEntry(
                    address=addr,
                    category=entry.get("category", "unknown"),
                    label=entry.get("label", ""),
                    risk=entry.get("risk", "LOW"),
                    description=entry.get("description", ""),
                    confidence=entry.get("confidence", "unknown"),
                    source=entry.get("source", "known_addresses.json"),
                    case_name=entry.get("case_name", ""),
                ))
        except Exception as e:
            print(f"⚠ known_addresses.json: {e}", file=sys.stderr)


# Lade alle Intel-Quellen beim Import
_load_intel_folder()


def lookup_known_address(address: str) -> Optional[KnownAddressEntry]:
    """Prüft ob eine Adresse in der Intelligence-Datenbank ist."""
    return _KNOWN_ADDR_LOOKUP.get(address)


# =====================================================================
# Section 2 – German educational explanations
# =====================================================================

EXPLANATIONS_DE: Dict[str, Dict[str, str]] = {
    # ── Identifikatoren ──
    "txid": {
        "kurz": "Eindeutige Transaktions-ID",
        "detail": (
            "Die TXID ist ein doppelter SHA-256-Hash der serialisierten Transaktion "
            "(ohne Witness-Daten). Sie dient als eindeutiger Fingerabdruck und wird "
            "verwendet, um die Transaktion in der Blockchain zu referenzieren."
        ),
    },
    "wtxid": {
        "kurz": "Witness-Transaktions-ID",
        "detail": (
            "Die WTXID ist der doppelte SHA-256-Hash der vollständigen Transaktion "
            "inklusive Witness-Daten (SegWit). Bei Legacy-Transaktionen ist WTXID = TXID."
        ),
    },
    "version": {
        "kurz": "Transaktionsversion",
        "detail": (
            "Die Version gibt an, welche Regeln für die Transaktion gelten. "
            "Version 1 ist Standard. Version 2 aktiviert BIP-68 relative Timelocks "
            "(Sequence-Feld wird als Zeitsperre interpretiert)."
        ),
    },
    "locktime": {
        "kurz": "Frühester Zeitpunkt für die Aufnahme in einen Block",
        "detail": (
            "Locktime bestimmt, ab wann die Transaktion gültig ist. "
            "Werte < 500.000.000 werden als Block-Höhe interpretiert, "
            "Werte ≥ 500.000.000 als Unix-Zeitstempel. "
            "Locktime wird nur erzwungen, wenn mindestens ein Input eine "
            "Sequence < 0xFFFFFFFF hat."
        ),
    },
    "sequence": {
        "kurz": "Sequenznummer des Inputs",
        "detail": (
            "Die Sequence-Nummer hat mehrere Bedeutungen:\n"
            "• 0xFFFFFFFF: Final – kein RBF, Locktime wird ignoriert\n"
            "• 0xFFFFFFFE: Locktime aktiv, aber kein RBF-Signal\n"
            "• < 0xFFFFFFFE: RBF-Signal (Replace-By-Fee, BIP-125)\n"
            "• Bei Version 2: BIP-68 relative Timelocks können kodiert sein"
        ),
    },
    "rbf": {
        "kurz": "Replace-By-Fee – Transaktion kann durch höhere Gebühr ersetzt werden",
        "detail": (
            "BIP-125 definiert: Wenn mindestens ein Input eine Sequence < 0xFFFFFFFE hat, "
            "signalisiert die Transaktion, dass sie durch eine Version mit höherer Gebühr "
            "ersetzt werden kann, solange sie unbestätigt ist."
        ),
    },
    "segwit": {
        "kurz": "Segregated Witness – Signatur-Daten werden getrennt gespeichert",
        "detail": (
            "SegWit (BIP-141) trennt die Signatur-Daten (Witness) vom Rest der Transaktion. "
            "Vorteile: Behebung der Transaction-Malleability, effizientere Blocknutzung "
            "durch Weight Units statt reiner Byte-Größe, und niedrigere Gebühren."
        ),
    },
    "p2pkh": {
        "kurz": "Pay-to-Public-Key-Hash (Legacy)",
        "detail": (
            "Der älteste Adress-Typ (beginnt mit '1'). Das Script prüft: "
            "OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG. "
            "Der Empfänger muss den öffentlichen Schlüssel und eine gültige Signatur liefern."
        ),
    },
    "p2sh": {
        "kurz": "Pay-to-Script-Hash",
        "detail": (
            "Adressen beginnen mit '3'. Der Sender zahlt an einen Script-Hash. "
            "Der Empfänger enthüllt das Redeem-Script beim Ausgeben. "
            "Wird häufig für Multisig-Wallets verwendet."
        ),
    },
    "p2wpkh": {
        "kurz": "Pay-to-Witness-Public-Key-Hash (Native SegWit)",
        "detail": (
            "Native SegWit-Adressen (beginnen mit 'bc1q'). "
            "Wie P2PKH, aber die Signatur wird im Witness-Bereich gespeichert. "
            "Niedrigere Gebühren als Legacy-Transaktionen."
        ),
    },
    "p2wsh": {
        "kurz": "Pay-to-Witness-Script-Hash (Native SegWit Script)",
        "detail": (
            "Wie P2SH, aber mit SegWit. Die Script-Ausführung erfolgt "
            "über den Witness-Stack. Für komplexe Scripts wie Multisig."
        ),
    },
    "p2tr": {
        "kurz": "Pay-to-Taproot",
        "detail": (
            "Der neueste Adress-Typ (beginnt mit 'bc1p'). "
            "Taproot (BIP-341) nutzt Schnorr-Signaturen und ermöglicht "
            "sowohl einfache Key-Path-Ausgaben als auch komplexe Script-Pfade, "
            "die für Außenstehende identisch aussehen → bessere Privatsphäre."
        ),
    },
    "op_return": {
        "kurz": "Daten-Output (nicht ausgebbar)",
        "detail": (
            "OP_RETURN markiert einen Output als nachweislich nicht ausgebbar. "
            "Wird verwendet, um beliebige Daten in der Blockchain zu verankern "
            "(z.B. Zeitstempel, Nachrichten, Protokoll-Metadaten). "
            "Maximal 80 Bytes Daten sind standardmäßig erlaubt."
        ),
    },
    "fee": {
        "kurz": "Transaktionsgebühr",
        "detail": (
            "Die Gebühr = Summe aller Input-Werte − Summe aller Output-Werte. "
            "Sie geht an den Miner, der die Transaktion in einen Block aufnimmt. "
            "Die Fee-Rate (sat/vB) bestimmt die Priorität im Mempool."
        ),
    },
    "fee_rate": {
        "kurz": "Gebühr pro virtuellem Byte",
        "detail": (
            "Die Fee-Rate in Satoshi pro virtuellem Byte (sat/vB) ist das "
            "entscheidende Maß für die Transaktionspriorität. "
            "Miner bevorzugen Transaktionen mit höherer Fee-Rate.\n\n"
            "Richtwerte (können stark schwanken):\n"
            "• < 5 sat/vB: Sehr niedrig – kann Stunden/Tage dauern\n"
            "• 5–20 sat/vB: Niedrig – nächste ~6 Blöcke\n"
            "• 20–50 sat/vB: Mittel – nächste ~3 Blöcke\n"
            "• 50–100 sat/vB: Hoch – nächster Block wahrscheinlich\n"
            "• > 100 sat/vB: Sehr hoch – sofortige Bestätigung"
        ),
    },
    "weight": {
        "kurz": "Gewicht in Weight Units (WU)",
        "detail": (
            "Seit SegWit wird die Transaktionsgröße in Weight Units gemessen: "
            "Weight = (Stripped Size × 4) + Witness Size. "
            "Ein Block darf max. 4.000.000 WU enthalten. "
            "SegWit-Transaktionen sind effizienter, weil Witness-Daten "
            "nur 1× statt 4× gezählt werden."
        ),
    },
    "vsize": {
        "kurz": "Virtuelle Größe in vBytes",
        "detail": (
            "vSize = Weight ÷ 4 (aufgerundet). Wird für die Fee-Rate-Berechnung "
            "verwendet. Bei Legacy-Transaktionen ist vSize = tatsächliche Größe."
        ),
    },
    "witness": {
        "kurz": "Witness-Daten (Signaturen & Beweise)",
        "detail": (
            "Der Witness-Bereich enthält die Daten, die beweisen, dass der Absender "
            "berechtigt ist, die Inputs auszugeben – typischerweise Signaturen und "
            "öffentliche Schlüssel. Bei SegWit werden diese Daten getrennt vom "
            "Rest der Transaktion gespeichert."
        ),
    },
    "sighash_all": {
        "kurz": "Signiert alle Inputs und Outputs",
        "detail": (
            "SIGHASH_ALL (0x01) ist der Standard-Modus. Die Signatur bindet sich an "
            "alle Inputs und alle Outputs der Transaktion. Änderungen an einem "
            "beliebigen Teil machen die Signatur ungültig → maximale Sicherheit."
        ),
    },
    "sighash_none": {
        "kurz": "⚠ Signiert keine Outputs",
        "detail": (
            "SIGHASH_NONE (0x02) bindet sich NICHT an die Outputs. "
            "Das bedeutet: Jeder, der die Transaktion sieht, kann die Outputs ändern "
            "und die Coins woandershin leiten! Wird selten verwendet und ist riskant."
        ),
    },
    "sighash_single": {
        "kurz": "⚠ Signiert nur den Output am gleichen Index",
        "detail": (
            "SIGHASH_SINGLE (0x03) bindet sich nur an den Output, der denselben Index "
            "wie der signierte Input hat. Andere Outputs können geändert werden.\n\n"
            "GEFAHR bei Legacy-ECDSA: Wenn input_index ≥ output_count, wird historisch "
            "nicht die echte Transaktion gehasht, sondern der konstante Wert 0x01 "
            "(32 Bytes, Little-Endian). Eine gültige Signatur über diesen Konstantwert "
            "kann in passenden Spezialfällen wiederverwendet werden.\n\n"
            "Bei Taproot (BIP-341) gelten andere Regeln: SIGHASH_SINGLE ohne "
            "korrespondierenden Output ist ein Konsens-Fehler und macht die TX ungültig."
        ),
    },
    "anyonecanpay": {
        "kurz": "⚠ Bindet sich nur an diesen einen Input",
        "detail": (
            "ANYONECANPAY (Flag 0x80) bedeutet: Die Signatur bindet sich nur an den "
            "eigenen Input, nicht an die anderen. Andere können ihre Inputs frei "
            "hinzufügen oder entfernen. Wird für Crowdfunding-artige Transaktionen "
            "verwendet (z.B. SIGHASH_ALL|ANYONECANPAY)."
        ),
    },
    "der_signature": {
        "kurz": "ECDSA-Signatur im DER-Format",
        "detail": (
            "ECDSA (Elliptic Curve Digital Signature Algorithm) ist der klassische "
            "Signatur-Algorithmus von Bitcoin. Das DER-Format kodiert die zwei Werte "
            "R und S als ASN.1-Sequenz. Am Ende steht ein SIGHASH-Byte."
        ),
    },
    "schnorr_signature": {
        "kurz": "Schnorr-Signatur (Taproot)",
        "detail": (
            "Schnorr-Signaturen (BIP-340) sind 64 Bytes lang (oder 65 mit SIGHASH-Byte). "
            "Sie sind effizienter als ECDSA, ermöglichen Key-Aggregation und "
            "verbessern die Privatsphäre bei Multisig-Transaktionen."
        ),
    },
    "multisig": {
        "kurz": "Mehrfach-Signatur (m-von-n)",
        "detail": (
            "Ein Multisig-Script erfordert m Signaturen von n möglichen Schlüsseln. "
            "Z.B. erfordert ein 2-von-3-Multisig mindestens 2 der 3 hinterlegten "
            "Schlüssel, um die Coins auszugeben. Wird für gemeinsame Wallets, "
            "Escrow und erhöhte Sicherheit verwendet."
        ),
    },
    "coinbase": {
        "kurz": "Coinbase-Input (Miner-Belohnung)",
        "detail": (
            "Die erste Transaktion in jedem Block ist die Coinbase-Transaktion. "
            "Sie hat keinen echten vorherigen Output (prev_txid = 00…00). "
            "Das ScriptSig enthält stattdessen die Block-Höhe und optional "
            "eine Miner-Nachricht (z.B. den Pool-Namen)."
        ),
    },
    # ── Historische Script-Typen ──
    "p2pk": {
        "kurz": "Pay-to-Public-Key (Ur-Format)",
        "detail": (
            "P2PK ist der älteste Output-Typ in Bitcoin – verwendet von Satoshi "
            "selbst in den ersten Transaktionen. Das Script enthält den vollständigen "
            "öffentlichen Schlüssel (65 Bytes unkomprimiert oder 33 Bytes komprimiert) "
            "gefolgt von OP_CHECKSIG.\n\n"
            "Anders als P2PKH hat P2PK keine 'Adresse' im klassischen Sinn. "
            "Der Public Key liegt direkt im Script offen, was weniger privat ist. "
            "Heute wird P2PK nicht mehr verwendet – es wurde durch P2PKH, "
            "dann SegWit und Taproot abgelöst."
        ),
    },
    # ── Lightning Network ──
    "lightning": {
        "kurz": "Lightning Network Transaktion",
        "detail": (
            "Das Lightning Network ist eine 'Second Layer' Lösung über Bitcoin.\n\n"
            "GRUNDPRINZIP:\n"
            "Zwei Parteien sperren Coins in einen 2-von-2 Multisig (Funding TX).\n"
            "Danach können sie beliebig viele Zahlungen austauschen, ohne die\n"
            "Blockchain zu belasten. Nur das Öffnen und Schließen des Kanals\n"
            "erscheint on-chain.\n\n"
            "HTLC (Hash Time-Locked Contract):\n"
            "Lightning-Zahlungen über mehrere Hops nutzen HTLCs – bedingte\n"
            "Zahlungen die entweder mit einem Geheimnis (Hash-Preimage) eingelöst\n"
            "oder nach Timeout zurückgeholt werden können."
        ),
    },
    # ── Quantensicherheit ──
    "quantum": {
        "kurz": "Quantencomputer-Risiko",
        "detail": (
            "Quantencomputer könnten in Zukunft ECDSA-Signaturen brechen.\n\n"
            "SHOR'S ALGORITHMUS: Kann aus einem Public Key den Private Key berechnen.\n"
            "GROVER'S ALGORITHMUS: Kann Hashes schneller umkehren (quadratische Beschleunigung).\n\n"
            "RISIKOABSTUFUNG:\n"
            "• P2PK (Public Key offen): HOCH – Angreifer hat unbegrenzt Zeit\n"
            "• P2PKH/P2WPKH (gehasht): NIEDRIG – Key erst beim Ausgeben sichtbar\n"
            "• P2TR (x-only Key offen): MITTEL – Key sichtbar, aber Tweaked\n\n"
            "ZEITRAHMEN: Frühestens 2030-2040 für kryptografisch relevante QC.\n"
            "Die Bitcoin-Community arbeitet an post-quantum Signaturverfahren."
        ),
    },
    # ── Privacy ──
    "address_reuse": {
        "kurz": "Dieselbe Adresse wird mehrfach verwendet",
        "detail": (
            "Adress-Wiederverwendung ist eines der größten Privacy-Probleme bei Bitcoin.\n\n"
            "Wenn eine Adresse als Input UND Output in derselben Transaktion erscheint, "
            "kann ein Blockchain-Beobachter sofort erkennen:\n"
            "• Welcher Output das Wechselgeld ist (→ geht an die bekannte Adresse)\n"
            "• Welcher Output die eigentliche Zahlung ist (→ der andere)\n"
            "• Wie hoch das verbleibende Guthaben des Absenders ist\n\n"
            "Analysefirmen (Chainalysis, Elliptic) nutzen dies, um Transaktionsketten "
            "zu verfolgen und Wallets zu clustern.\n\n"
            "Moderne Wallets erzeugen automatisch neue Adressen für Wechselgeld "
            "(HD-Wallets nach BIP-32/44/84)."
        ),
    },
    # ── Gebühren-Kontext ──
    "zero_fee": {
        "kurz": "Gebühr = 0 (historisch oder Coinbase)",
        "detail": (
            "Eine Gebühr von 0 Satoshi ist heute extrem ungewöhnlich, war aber in den "
            "Anfangstagen von Bitcoin (2009–2012) völlig normal.\n\n"
            "Gründe für Fee = 0:\n"
            "• Frühe Transaktionen: In den ersten Jahren gab es kaum Konkurrenz "
            "um Block-Platz, daher wurden auch gebührenfreie Transaktionen aufgenommen.\n"
            "• Coinbase-Transaktionen: Die Miner-Belohnung hat per Definition "
            "keine Gebühr (sie hat keine echten Inputs).\n"
            "• Prioritäts-basierte Aufnahme: Vor 2016 konnten 'alte' Coins "
            "mit hoher 'Coin-Age-Priority' gebührenfrei gesendet werden.\n\n"
            "Heute sind Transaktionen mit Fee = 0 praktisch nicht mehr bestätigbar, "
            "da Miner nach Fee-Rate (sat/vB) priorisieren."
        ),
    },
}


# =====================================================================
# Section 3 – Data classes
#
# Diese Klassen definieren die Struktur einer dekodierten Transaktion.
# @dataclass generiert automatisch __init__, __repr__, etc.
# field(default_factory=...) wird für mutable Defaults verwendet (Listen/Dicts).
# =====================================================================

@dataclass
class TxInput:
    """Ein einzelner Transaktions-Input – referenziert einen früheren Output (UTXO)."""
    index: int                                      # Position in der Transaktion (0-basiert)
    prev_txid: str                                  # TXID des referenzierten Outputs (Hex, reversed)
    prev_vout: int                                  # Index des referenzierten Outputs (0-basiert)
    script_sig_hex: str                             # ScriptSig (Hex) – Signatur + Pubkey bei Legacy
    script_sig_asm: str                             # ScriptSig als menschenlesbare Opcodes
    sequence: int                                   # Sequence-Nummer (RBF, Timelocks)
    sequence_hex: str                               # Sequence als Hex-String
    signatures: List[Dict[str, Any]]                # Erkannte Signaturen aus dem ScriptSig
    sequence_interpretation: Dict[str, Any] = field(default_factory=dict)  # BIP-68/125 Analyse
    is_coinbase: bool = False                       # True wenn Coinbase-Input (Miner-Belohnung)
    redeem_script_info: Optional[Dict[str, Any]] = None   # P2SH RedeemScript / P2WSH WitnessScript Analyse


@dataclass
class TxOutput:
    """Ein einzelner Transaktions-Output – definiert Empfänger und Betrag."""
    index: int                                      # Position in der Transaktion (0-basiert)
    value_sats: int                                 # Betrag in Satoshi (1 BTC = 100.000.000 sats)
    value_btc: str                                  # Betrag als BTC-String (8 Dezimalstellen)
    script_pubkey_hex: str                          # ScriptPubKey (Hex) – definiert Ausgabe-Bedingung
    script_pubkey_asm: str                          # ScriptPubKey als menschenlesbare Opcodes
    script_type_guess: str                          # Erkannter Typ: p2pkh, p2sh, p2wpkh, p2tr, etc.
    address: Optional[str] = None                   # Abgeleitete Bitcoin-Adresse (wenn möglich)
    op_return_data: Optional[str] = None            # Dekodierter OP_RETURN-Text (UTF-8)
    op_return_hex: Optional[str] = None             # OP_RETURN-Rohdaten als Hex
    multisig_info: Optional[Dict[str, Any]] = None  # m-von-n Multisig-Details (wenn erkannt)


@dataclass
class Finding:
    """Zentraler Befund aus der Transaktions-Analyse."""
    severity: str       # INFO, LOW, MEDIUM, HIGH, CRITICAL
    category: str       # sighash, script, fee, parser, privacy, timelock
    location: str       # z.B. "input[0].witness[1]", "output[2]", "tx"
    message: str        # Kurzbeschreibung
    detail: str = ""    # Ausführliche Erklärung
    code: str = ""      # Stabiler maschinenlesbarer Code (z.B. LEGACY_SIGHASH_SINGLE_BUG)


@dataclass
class WitnessItem:
    """Ein einzelnes Element im Witness-Stack eines SegWit-Inputs."""
    input_index: int                                # Zu welchem Input gehört dieses Element?
    item_index: int                                 # Position im Witness-Stack (0-basiert)
    size: int                                       # Größe in Bytes
    hex: str                                        # Inhalt als Hex-String
    signature_hint: Optional[Dict[str, Any]]        # Signatur-Analyse (wenn als Signatur erkannt)


@dataclass
class DecodedTransaction:
    """Vollständig dekodierte Bitcoin-Transaktion mit allen Analyse-Ergebnissen."""
    # ── Identifikatoren ──
    txid: str                                       # Transaktions-ID (Hash ohne Witness)
    wtxid: str                                      # Witness-TXID (Hash mit Witness)
    # ── Header-Felder ──
    version: int                                    # TX-Version (1 = Standard, 2 = BIP-68)
    locktime: int                                   # Frühester Zeitpunkt (Block-Höhe oder Timestamp)
    is_segwit: bool                                 # Hat die TX Witness-Daten?
    marker: Optional[int]                           # SegWit-Marker (0x00)
    flag: Optional[int]                             # SegWit-Flag (0x01)
    # ── Inputs & Outputs ──
    input_count: int                                # Anzahl der Inputs
    output_count: int                               # Anzahl der Outputs
    inputs: List[TxInput]                           # Alle dekodierten Inputs
    outputs: List[TxOutput]                         # Alle dekodierten Outputs
    witness: List[List[WitnessItem]]                # Witness-Stack pro Input
    # ── Serialisierung ──
    raw_hex: str                                    # Vollständige TX als Hex (mit Witness)
    stripped_hex: str                                # TX ohne Witness (für TXID-Berechnung)
    # ── Größenmetriken ──
    size_bytes: int                                 # Gesamtgröße in Bytes
    stripped_size_bytes: int                         # Größe ohne Witness-Daten
    weight: int                                     # Weight Units = stripped×4 + witness
    vsize: int                                      # Virtuelle Bytes = weight÷4 (aufgerundet)
    # ── Analyse-Ergebnisse ──
    locktime_interpretation: Dict[str, Any] = field(default_factory=dict)  # Was bedeutet locktime?
    fee_sats: Optional[int] = None                  # Gebühr in Satoshi (aus Explorer-API)
    fee_rate_sat_vb: Optional[float] = None         # Gebühr pro vByte
    total_input_value: Optional[int] = None         # Summe aller Input-Werte (aus Explorer)
    total_output_value: int = 0                     # Summe aller Output-Werte (berechnet)
    findings: List[Finding] = field(default_factory=list)  # Zentrale Befunde/Warnungen


# =====================================================================
# Section 4 – Binary reader
#
# Bitcoin-Transaktionen sind binär kodiert (Little-Endian).
# Diese Klasse liest Bytes sequenziell aus einem Byte-Array.
# Alle Ganzzahlen in Bitcoin sind Little-Endian (niedrigstes Byte zuerst).
# Variable-Length Integers (VarInt) verwenden ein Präfix-Schema:
#   0x00-0xFC  → 1 Byte  (Wert direkt)
#   0xFD       → 2 Bytes folgen
#   0xFE       → 4 Bytes folgen
#   0xFF       → 8 Bytes folgen
# =====================================================================

class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError(f"Unexpected end of data at offset {self.pos}, need {n} bytes")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def read_u8(self) -> int:
        return self.read(1)[0]

    def read_u32_le(self) -> int:
        return int.from_bytes(self.read(4), "little", signed=False)

    def read_i32_le(self) -> int:
        return int.from_bytes(self.read(4), "little", signed=True)

    def read_u64_le(self) -> int:
        return int.from_bytes(self.read(8), "little", signed=False)

    def read_varint(self) -> int:
        first = self.read_u8()
        if first < 0xfd:
            return first
        if first == 0xfd:
            return int.from_bytes(self.read(2), "little", signed=False)
        if first == 0xfe:
            return int.from_bytes(self.read(4), "little", signed=False)
        return int.from_bytes(self.read(8), "little", signed=False)


# =====================================================================
# Section 5 – Hash helpers
#
# Bitcoin verwendet zwei zentrale Hash-Verfahren:
#   SHA256d  = SHA256(SHA256(x))  – für TXIDs, Block-Hashes, Merkle-Trees
#   HASH160  = RIPEMD160(SHA256(x)) – für Adressen (P2PKH, P2SH)
#
# Die TXID wird aus der serialisierten TX berechnet und dann umgekehrt
# (reversed), weil Bitcoin intern Little-Endian speichert, aber die
# TXID üblicherweise in Big-Endian (natürliche Leserichtung) angezeigt wird.
# =====================================================================

def sha256d(b: bytes) -> bytes:
    """Doppelter SHA-256 – Bitcoins Standard-Hash (für TXIDs, Blöcke)."""
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def hash160(b: bytes) -> bytes:
    """RIPEMD160(SHA256(x)) – für Bitcoin-Adressen (20 Bytes Ergebnis)."""
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def txid_from_serialized(serialized: bytes) -> str:
    """Berechnet die TXID: SHA256d → Byte-Reihenfolge umkehren → Hex."""
    return sha256d(serialized)[::-1].hex()


def btc_from_sats(sats: int) -> str:
    """Konvertiert Satoshi zu BTC (1 BTC = 100.000.000 Satoshi)."""
    return f"{sats / 100_000_000:.8f}"


# =====================================================================
# Section 6 – Address encoding (Base58Check + Bech32 / Bech32m)
#
# Bitcoin kennt drei Adress-Kodierungen:
#
# 1) BASE58CHECK (BIP-13, legacy)
#    - Alphabet: 123456789ABCDEFGH JKLMN PQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
#      (kein 0, O, I, l – um Verwechslungen zu vermeiden)
#    - Aufbau: [Version-Byte] + [Payload] + [4-Byte-Checksum]
#    - Version 0x00 → P2PKH (beginnt mit '1')
#    - Version 0x05 → P2SH  (beginnt mit '3')
#
# 2) BECH32 (BIP-173, SegWit v0)
#    - Format: bc1q… (Human-Readable Part + Separator + Daten + Checksum)
#    - Witness-Version 0 + 20 oder 32 Byte Programm
#    - Checksum-Konstante: 1
#
# 3) BECH32M (BIP-350, SegWit v1+ / Taproot)
#    - Format: bc1p… (wie Bech32, aber andere Checksum-Konstante)
#    - Witness-Version 1 + 32 Byte (Tweaked Public Key)
#    - Checksum-Konstante: 0x2bc830a3
# =====================================================================

# ── Netzwerk-Konfiguration ──
# Version-Bytes und Bech32 Human-Readable Parts für verschiedene Netzwerke.
NETWORKS: Dict[str, Dict[str, Any]] = {
    "mainnet": {"p2pkh": 0x00, "p2sh": 0x05, "hrp": "bc",   "label": "Bitcoin Mainnet"},
    "testnet": {"p2pkh": 0x6f, "p2sh": 0xc4, "hrp": "tb",   "label": "Bitcoin Testnet"},
    "signet":  {"p2pkh": 0x6f, "p2sh": 0xc4, "hrp": "tb",   "label": "Bitcoin Signet"},
    "regtest": {"p2pkh": 0x6f, "p2sh": 0xc4, "hrp": "bcrt", "label": "Bitcoin Regtest"},
}

# Globaler Netzwerk-State (wird von main() gesetzt)
_active_network: Dict[str, Any] = NETWORKS["mainnet"]
_active_network_name: str = "mainnet"


def _explorer_url() -> str:
    """Gibt die passende mempool.space-Basis-URL für das aktive Netzwerk zurück."""
    return {
        "mainnet": "https://mempool.space",
        "testnet": "https://mempool.space/testnet",
        "signet": "https://mempool.space/signet",
        "regtest": "",  # kein öffentlicher Explorer für regtest
    }.get(_active_network_name, "https://mempool.space")

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(version_byte: int, payload: bytes) -> str:
    """
    Encode payload with a version byte into a Base58Check address.

    Schritte:
      1. Version-Byte + Payload zusammensetzen
      2. Checksum = erste 4 Bytes von SHA256d(version + payload)
      3. Gesamtes Ergebnis in Base58 kodieren
      4. Führende Null-Bytes als '1' beibehalten
    """
    data = bytes([version_byte]) + payload
    checksum = sha256d(data)[:4]
    data += checksum

    # Convert to big-endian integer
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n > 0:
        n, r = divmod(n, 58)
        chars.append(_B58_ALPHABET[r])
    # Preserve leading zero bytes
    for byte in data:
        if byte == 0:
            chars.append(_B58_ALPHABET[0])
        else:
            break
    return "".join(reversed(chars))


# ---------- Bech32 / Bech32m (BIP-173 / BIP-350) ----------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2bc830a3


def _bech32_polymod(values: List[int]) -> int:
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_create_checksum(hrp: str, data: List[int], spec: int) -> List[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> Optional[str]:
    """Encode a witness program as Bech32 (v0) address."""
    conv = _convertbits(witprog, 8, 5)
    if conv is None:
        return None
    data = [witver] + conv
    checksum = _bech32_create_checksum(hrp, data, _BECH32_CONST)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def bech32m_encode(hrp: str, witver: int, witprog: bytes) -> Optional[str]:
    """Encode a witness program as Bech32m (v1+) address."""
    conv = _convertbits(witprog, 8, 5)
    if conv is None:
        return None
    data = [witver] + conv
    checksum = _bech32_create_checksum(hrp, data, _BECH32M_CONST)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


# =====================================================================
# Section 7 – HTTP helpers
#
# Kommunikation mit der Esplora-API (mempool.space oder blockstream.info).
# Zwei Endpunkte werden genutzt:
#   /tx/{txid}/hex  → Rohe Transaktion als Hex-String
#   /tx/{txid}      → JSON mit Metadaten (Fee, Prevout-Werte, Block-Info)
# =====================================================================

def http_get_text(url: str, timeout: int = 20) -> str:
    """HTTP-GET-Request – gibt den Body als String zurück."""
    req = urllib.request.Request(url, headers={"User-Agent": "btc-raw-tx-inspector/3.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} from {url}")
        return resp.read().decode("utf-8").strip()


def fetch_raw_tx_hex(txid: str, api_base: str) -> str:
    url = f"{api_base.rstrip('/')}/tx/{txid}/hex"
    return http_get_text(url).strip()


def fetch_explorer_json(txid: str, api_base: str) -> Optional[Dict[str, Any]]:
    url = f"{api_base.rstrip('/')}/tx/{txid}"
    try:
        return json.loads(http_get_text(url))
    except Exception:
        return None


# =====================================================================
# Section 8 – Script decoding
# =====================================================================

@dataclass
class ScriptDecodeResult:
    """Ergebnis der Script-Dekodierung mit optionalen Warnungen."""
    asm: str
    pushes: List[bytes]
    warnings: List[str]
    parse_error: Optional[str] = None


def decode_script_detailed(script: bytes) -> ScriptDecodeResult:
    """
    Dekodiert ein Bitcoin-Script in ASM und extrahiert Pushes.
    Gibt Warnungen bei abgeschnittenen oder nicht-standardisierten Elementen.
    """
    out: list[str] = []
    pushes: list[bytes] = []
    warnings: list[str] = []
    i = 0

    while i < len(script):
        op = script[i]
        i += 1

        if 1 <= op <= 75:
            if i + op > len(script):
                remaining = len(script) - i
                warnings.append(f"Truncated push at offset {i-1}: erwartet {op} Bytes, verfügbar {remaining}")
                out.append(f"<truncated_push_{op}_got_{remaining}>")
                break
            payload = script[i:i + op]
            pushes.append(payload)
            out.append(payload.hex())
            i += op
            continue

        if op == 0x4c:  # OP_PUSHDATA1
            if i + 1 > len(script):
                warnings.append(f"Truncated OP_PUSHDATA1 at offset {i-1}: size byte missing")
                out.append("OP_PUSHDATA1 <truncated>")
                break
            size = script[i]; i += 1
            if i + size > len(script):
                remaining = len(script) - i
                warnings.append(f"Truncated OP_PUSHDATA1: erwartet {size} Bytes, verfügbar {remaining}")
                out.append(f"OP_PUSHDATA1 <truncated_{size}_got_{remaining}>")
                break
            payload = script[i:i + size]
            pushes.append(payload)
            out.append(f"OP_PUSHDATA1 {payload.hex()}")
            i += size
            continue

        if op == 0x4d:  # OP_PUSHDATA2
            if i + 2 > len(script):
                warnings.append(f"Truncated OP_PUSHDATA2 at offset {i-1}")
                out.append("OP_PUSHDATA2 <truncated>")
                break
            size = int.from_bytes(script[i:i + 2], "little"); i += 2
            if i + size > len(script):
                remaining = len(script) - i
                warnings.append(f"Truncated OP_PUSHDATA2: erwartet {size} Bytes, verfügbar {remaining}")
                break
            payload = script[i:i + size]
            pushes.append(payload)
            out.append(f"OP_PUSHDATA2 {payload.hex()}")
            i += size
            continue

        if op == 0x4e:  # OP_PUSHDATA4
            if i + 4 > len(script):
                warnings.append(f"Truncated OP_PUSHDATA4 at offset {i-1}")
                out.append("OP_PUSHDATA4 <truncated>")
                break
            size = int.from_bytes(script[i:i + 4], "little"); i += 4
            if i + size > len(script):
                remaining = len(script) - i
                warnings.append(f"Truncated OP_PUSHDATA4: erwartet {size} Bytes, verfügbar {remaining}")
                break
            payload = script[i:i + size]
            pushes.append(payload)
            out.append(f"OP_PUSHDATA4 {payload.hex()}")
            i += size
            continue

        out.append(OPCODES.get(op, f"OP_UNKNOWN_{op:02x}"))

    return ScriptDecodeResult(
        asm=" ".join(out),
        pushes=pushes,
        warnings=warnings,
    )


def decode_script_asm(script: bytes) -> str:
    """Kompatibilitäts-Wrapper – gibt nur den ASM-String zurück."""
    return decode_script_detailed(script).asm


def _classify_push(blob: bytes, *, script_context: str = "") -> str:
    """
    Klassifiziert einen Push-Datensatz semantisch.

    Args:
        blob:            Die Push-Daten als Bytes
        script_context:  Optionaler Kontext des umgebenden Scripts, z.B.
                         "v0_p2wpkh", "v0_p2wsh", "v1_p2tr", "p2pkh", "p2sh".
                         Wird verwendet um 20/32-Byte Werte korrekt einzuordnen.
    """
    # ── ECDSA DER-Signatur + SIGHASH ──
    if looks_like_der_signature_with_sighash(blob):
        sh = decode_sighash_byte(blob[-1])
        sh_name = sh["base"]
        if sh["anyonecanpay"]:
            sh_name += "|ANYONECANPAY"
        return f"<sig:ECDSA/{sh_name} [{len(blob)}B]>"

    # ── Schnorr-Signatur (64/65 Bytes, kein 0x04-Pubkey) ──
    if looks_like_schnorr_signature(blob):
        if len(blob) == 64:
            return f"<sig:Schnorr/DEFAULT [64B]>"
        sh = decode_sighash_byte(blob[-1])
        return f"<sig:Schnorr/{sh['base']} [65B]>"

    # ── Public Key (über zentrale Funktion _looks_like_pubkey) ──
    if _looks_like_pubkey(blob):
        if len(blob) == 65:
            return f"<pubkey:uncompressed [65B] {blob[1:5].hex()}…>"
        else:
            parity = "even" if blob[0] == 0x02 else "odd"
            return f"<pubkey:compressed/{parity} [33B] {blob[1:5].hex()}…>"

    # ── 32-Byte Push: Kontextabhängig ──
    if len(blob) == 32:
        if script_context == "v1_p2tr":
            return f"<tweaked_pubkey:x-only [32B] {blob[:4].hex()}…>"
        if script_context == "v0_p2wsh":
            return f"<witness_program:SHA256 [32B] {blob[:4].hex()}…>"
        if script_context in ("p2pkh", "p2sh"):
            return f"<script_hash [32B] {blob[:4].hex()}…>"
        return f"<data:32B {blob[:4].hex()}…>"

    # ── 20-Byte Push: Kontextabhängig ──
    if len(blob) == 20:
        if script_context == "v0_p2wpkh":
            return f"<witness_program:HASH160 [20B] {blob.hex()}>"
        if script_context == "p2sh":
            return f"<script_hash:HASH160 [20B] {blob.hex()}>"
        if script_context == "p2pkh":
            return f"<pubkey_hash:HASH160 [20B] {blob.hex()}>"
        return f"<hash160 [20B] {blob.hex()}>"

    # ── Kleiner Push (OP_RETURN-Daten, Flags, etc.) ──
    if len(blob) <= 4:
        return f"<data:{blob.hex()}>"

    # ── Fallback: Hex, ggf. gekürzt ──
    if len(blob) > 40:
        return f"<data:[{len(blob)}B] {blob[:8].hex()}…{blob[-4:].hex()}>"
    return blob.hex()


def decode_script_annotated(script: bytes, *, script_context: str = "") -> str:
    """
    Dekodiert ein Script mit semantischen Annotationen.

    Args:
        script:          Das Script als Bytes
        script_context:  Der Script-Typ (z.B. "v0_p2wpkh"), damit Pushes
                         korrekt eingeordnet werden (20B = witness_program vs hash160).
                         Wenn leer, wird der Typ automatisch erkannt.
    """
    # Auto-detect context wenn nicht angegeben
    if not script_context:
        script_context = guess_script_type(script)

    result = decode_script_detailed(script)
    out: list[str] = []
    push_idx = 0
    i = 0

    while i < len(script):
        op = script[i]
        i += 1

        if 1 <= op <= 75:
            if i + op > len(script):
                out.append(f"<truncated_push_{op}>")
                break
            if push_idx < len(result.pushes):
                out.append(_classify_push(result.pushes[push_idx], script_context=script_context))
                push_idx += 1
            i += op
            continue

        if op in (0x4c, 0x4d, 0x4e):
            if op == 0x4c:
                if i >= len(script): break
                size = script[i]; i += 1
            elif op == 0x4d:
                if i + 2 > len(script): break
                size = int.from_bytes(script[i:i+2], "little"); i += 2
            else:
                if i + 4 > len(script): break
                size = int.from_bytes(script[i:i+4], "little"); i += 4
            if i + size > len(script): break
            if push_idx < len(result.pushes):
                out.append(_classify_push(result.pushes[push_idx], script_context=script_context))
                push_idx += 1
            i += size
            continue

        out.append(OPCODES.get(op, f"OP_UNKNOWN_{op:02x}"))

    return " ".join(out)


# =====================================================================
# Section 8c – Script explanation & SIGHASH coverage
#
# Erklärt, wie ScriptSig + ScriptPubKey zusammenarbeiten und
# zeigt an, welche Felder der Transaktion durch welche SIGHASH-Flags
# tatsächlich geschützt (signiert) sind.
# =====================================================================

def explain_scriptsig(
    script_sig: bytes,
    prevout_type: str,
    witness_items: Optional[list] = None,
    *,
    outer_prevout_type: str = "",
    redeem_script_info: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Erzeugt eine schrittweise Erklärung der Script-Ausführung.

    Args:
        script_sig:         Der ScriptSig als Bytes
        prevout_type:       Der effektive Prevout-Typ (bei nested SegWit der innere Typ)
        witness_items:      Witness-Stack Elemente
        outer_prevout_type: Der äußere Prevout-Typ (z.B. "p2sh" bei P2SH-P2WPKH)
        redeem_script_info: RedeemScript-Analyse (wenn vorhanden)

    Returns:
        Liste von Erklärungszeilen
    """
    lines: list[str] = []
    pushes = extract_pushes_from_script(script_sig)

    # ── Hilfsfunktion für Witness-Element Klassifikation ──
    def _w(idx: int) -> str:
        if not witness_items or idx >= len(witness_items):
            return "<nicht vorhanden>"
        item = witness_items[idx]
        return _classify_push(bytes.fromhex(item.hex)) if item.hex else "<leer>"

    # ══════════════════════════════════════════════════════
    # P2SH-wrapped SegWit (P2SH-P2WPKH / P2SH-P2WSH)
    # ══════════════════════════════════════════════════════
    if outer_prevout_type in ("p2sh",) and prevout_type in ("v0_p2wpkh", "v0_p2wsh"):
        inner_label = "P2WPKH" if prevout_type == "v0_p2wpkh" else "P2WSH"
        lines.append(f"Script-Ausführung (P2SH-{inner_label} – Nested SegWit):")
        lines.append(f"  Diese Transaktion verwendet zwei verschachtelte Schichten:")
        lines.append(f"  Die Adresse beginnt mit '3' (P2SH), aber innen steckt SegWit.")
        lines.append(f"")
        lines.append(f"  Schicht 1 – P2SH (die äußere Hülle):")
        if pushes:
            lines.append(f"  1. Im ScriptSig steht das RedeemScript: {_classify_push(pushes[-1])}")
            lines.append(f"     Das ist quasi der 'Schlüssel zur ersten Tür'.")
        lines.append(f"  2. Der Node berechnet den Hash des RedeemScripts und vergleicht")
        lines.append(f"     ihn mit dem Hash im Output. Stimmt er? → Weiter zu Schicht 2.")
        lines.append(f"")
        lines.append(f"  Schicht 2 – {inner_label} (die innere SegWit-Logik):")

        if prevout_type == "v0_p2wpkh" and witness_items and len(witness_items) >= 2:
            lines.append(f"  3. Witness[0]: Signatur       → {_w(0)}")
            lines.append(f"  4. Witness[1]: Public Key     → {_w(1)}")
            lines.append(f"  5. Das eigentliche Prüf-Script wird vom Protokoll rekonstruiert.")
            lines.append(f"     Es steht NICHT in der Transaktion – der Node baut es automatisch:")
            lines.append(f"     OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG")
            lines.append(f"     Das ist dieselbe Logik wie bei Legacy P2PKH.")
        elif prevout_type == "v0_p2wsh" and witness_items and len(witness_items) >= 1:
            lines.append(f"  3. Der Witness-Stack hat {len(witness_items)} Elemente.")
            lines.append(f"  4. Das letzte Element ist das WitnessScript – das eigentliche Script,")
            lines.append(f"     das die Ausgabebedingungen definiert.")
            ms_info = redeem_script_info.get("multisig") if redeem_script_info else None
            if ms_info:
                lines.append(f"  → Es ist ein {ms_info['m']}-von-{ms_info['n']} Multisig.")
                lines.append(f"    Das heißt: {ms_info['m']} von {ms_info['n']} Schlüsselinhabern müssen unterschreiben.")

        lines.append(f"")
        lines.append(f"  WARUM SO KOMPLIZIERT?")
        lines.append(f"  P2SH-{inner_label} (Adresse '3…') wurde als Übergangslösung erfunden,")
        lines.append(f"  weil nicht alle Wallets und Dienste sofort SegWit-Adressen (bc1q…)")
        lines.append(f"  unterstützt haben. Alte Software sieht nur 'P2SH' und kann zahlen.")
        lines.append(f"  Heute ist Native SegWit (bc1q…) besser: billiger und einfacher.")
        return lines

    # ══════════════════════════════════════════════════════
    # Reine Typen (nicht nested)
    # ══════════════════════════════════════════════════════

    if prevout_type in ("p2pkh",):
        if len(pushes) >= 2:
            sig_class = _classify_push(pushes[0])
            pk_class = _classify_push(pushes[1])
            lines.append("Script-Ausführung (P2PKH – Legacy):")
            lines.append(f"  Der Absender muss beweisen, dass er den richtigen Schlüssel besitzt.")
            lines.append(f"  Dazu liefert er zwei Dinge im ScriptSig:")
            lines.append(f"")
            lines.append(f"  1. Signatur           → {sig_class}")
            lines.append(f"     Beweis: 'Ich kenne den Private Key und habe diese TX signiert.'")
            lines.append(f"")
            lines.append(f"  2. Public Key          → {pk_class}")
            lines.append(f"     Der öffentliche Schlüssel, der zur Adresse gehört.")
            lines.append(f"")
            lines.append(f"  Der Node prüft dann in 3 Schritten:")
            lines.append(f"  3. HASH160(Public Key) berechnen → ergibt einen 20-Byte Hash")
            lines.append(f"  4. Vergleich: Ist der berechnete Hash == der Hash im Output-Script?")
            lines.append(f"     → Wenn nein: ABGELEHNT (falscher Public Key)")
            lines.append(f"  5. Signaturprüfung: Ist die Signatur gültig für diesen Key?")
            lines.append(f"     → Wenn nein: ABGELEHNT (falsche Signatur)")
            lines.append(f"")
            lines.append(f"  → Nur wenn beides passt, darf der Absender die Coins ausgeben.")
        elif len(pushes) == 1:
            lines.append("Script (P2PKH): Nur 1 Push gefunden – der Public Key fehlt. Ungewöhnlich.")

    elif prevout_type in ("p2pk",):
        if len(pushes) >= 1:
            sig_class = _classify_push(pushes[0])
            lines.append("Script-Ausführung (P2PK – Ur-Format von 2009):")
            lines.append(f"  Das älteste Bitcoin-Script. Der Public Key steht direkt im Output,")
            lines.append(f"  daher muss der Absender nur eine Signatur liefern:")
            lines.append(f"")
            lines.append(f"  1. Signatur           → {sig_class}")
            lines.append(f"  2. OP_CHECKSIG prüft die Signatur gegen den Pubkey im Output.")
            lines.append(f"")
            lines.append(f"  Anders als bei P2PKH gibt es keinen Hash-Check – der Public Key")
            lines.append(f"  liegt offen in der Blockchain. Das ist weniger privat und macht")
            lines.append(f"  den Output größer (65 statt 20 Bytes), war aber Satoshis erstes Design.")

    elif prevout_type in ("p2sh",):
        if len(pushes) >= 1:
            redeem = pushes[-1]
            rs_type = guess_script_type(redeem)
            lines.append("Script-Ausführung (P2SH – Pay to Script Hash):")
            lines.append(f"  Bei P2SH versteckt der Empfänger seine Ausgabebedingungen hinter")
            lines.append(f"  einem Hash. Erst beim Ausgeben wird das eigentliche Script enthüllt.")
            lines.append(f"")
            lines.append(f"  1. Der ScriptSig enthält {len(pushes)-1} Argument(e) und das RedeemScript.")
            lines.append(f"  2. Das RedeemScript [{len(redeem)}B] hat den Typ: {rs_type}")
            lines.append(f"  3. Der Node hasht das RedeemScript und prüft: passt der Hash")
            lines.append(f"     zu dem, der im Output steht? → Wenn ja: RedeemScript ausführen.")
            ms = detect_multisig(redeem)
            if ms:
                lines.append(f"")
                lines.append(f"  Das RedeemScript ist ein {ms['m']}-von-{ms['n']} Multisig:")
                lines.append(f"  → {ms['m']} von {ms['n']} Schlüsselinhabern müssen unterschreiben.")
                sigs_found = sum(1 for p in pushes[:-1] if looks_like_der_signature_with_sighash(p))
                lines.append(f"  → Im ScriptSig sind {sigs_found} Signatur(en), {ms['m']} werden benötigt.")

    elif prevout_type in ("v0_p2wpkh",) and witness_items:
        lines.append("Script-Ausführung (P2WPKH – Native SegWit):")
        if len(witness_items) >= 2:
            lines.append(f"  Die Signatur und der Public Key liegen im Witness-Bereich")
            lines.append(f"  (nicht im ScriptSig, der ist leer). Das spart Gebühren.")
            lines.append(f"")
            lines.append(f"  1. Witness[0]: Signatur       → {_w(0)}")
            lines.append(f"  2. Witness[1]: Public Key     → {_w(1)}")
            lines.append(f"")
            lines.append(f"  Das eigentliche Prüf-Script wird vom Protokoll rekonstruiert –")
            lines.append(f"  es steht NICHT in der Transaktion. Der Node sieht im Output nur")
            lines.append(f"  'OP_0 <20 Bytes>' und weiß automatisch: das ist P2WPKH, also")
            lines.append(f"  führe die gleiche Logik wie bei P2PKH aus:")
            lines.append(f"     OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG")
            lines.append(f"")
            lines.append(f"  WARUM WIRD DAS SCRIPT NICHT EXPLIZIT GESPEICHERT?")
            lines.append(f"  → Platzsparend: nur 22 statt 25 Bytes im Output.")
            lines.append(f"  → Die Prüflogik ist immer gleich, also muss sie nicht")
            lines.append(f"    wiederholt werden – der Konsensus-Code kennt sie bereits.")

    elif prevout_type in ("v0_p2wsh",) and witness_items:
        lines.append("Script-Ausführung (P2WSH – Native SegWit Script Hash):")
        lines.append(f"  Wie P2SH, aber für SegWit. Das eigentliche Script (WitnessScript)")
        lines.append(f"  wird erst beim Ausgeben im Witness enthüllt.")
        lines.append(f"")
        lines.append(f"  1. Der Witness-Stack hat {len(witness_items)} Elemente.")
        if len(witness_items) >= 1:
            last = witness_items[-1]
            lines.append(f"  2. Das letzte Element ist das WitnessScript [{last.size}B].")
            lines.append(f"     Dieses Script definiert die Ausgabebedingungen.")
            if last.hex:
                ws_type = guess_script_type(bytes.fromhex(last.hex))
                ms = detect_multisig(bytes.fromhex(last.hex))
                if ms:
                    lines.append(f"     → Es ist ein {ms['m']}-von-{ms['n']} Multisig.")
                    lines.append(f"       {ms['m']} von {ms['n']} Schlüsselinhabern müssen unterschreiben.")
                else:
                    lines.append(f"     → Typ: {ws_type}")
            lines.append(f"  3. Der Node berechnet SHA256(WitnessScript) und vergleicht ihn")
            lines.append(f"     mit dem 32-Byte Hash im Output. Stimmt er? → Script ausführen.")

    elif prevout_type in ("v1_p2tr",) and witness_items:
        if len(witness_items) == 1:
            lines.append("Script-Ausführung (P2TR – Taproot Key Path):")
            lines.append(f"  Der einfachste Taproot-Pfad: nur eine Signatur, kein Script nötig.")
            lines.append(f"")
            lines.append(f"  1. Witness[0]: Schnorr-Signatur → {_w(0)}")
            lines.append(f"     Die Signatur wird gegen den Tweaked Public Key im Output geprüft.")
            lines.append(f"")
            lines.append(f"  Von außen sieht diese TX identisch aus wie jede andere Taproot-Zahlung –")
            lines.append(f"  man kann nicht unterscheiden, ob dahinter ein einfacher Key oder ein")
            lines.append(f"  komplexes Multisig/Timelock-Script steht. Das ist beabsichtigt und")
            lines.append(f"  verbessert die Privatsphäre aller Taproot-Nutzer.")
        elif len(witness_items) >= 2:
            lines.append("Script-Ausführung (P2TR – Taproot Script Path):")
            lines.append(f"  Hier wird nicht der Key Path verwendet, sondern ein Script enthüllt.")
            lines.append(f"  Das bedeutet: entweder kann/will der Key-Inhaber nicht signieren,")
            lines.append(f"  oder es gibt bewusst einen alternativen Ausgabepfad.")
            lines.append(f"")
            lines.append(f"  Der Witness hat {len(witness_items)} Elemente:")
            for idx in range(len(witness_items) - 2):
                lines.append(f"    Argument #{idx}: {_w(idx)}")
            lines.append(f"    Tapscript:      das auszuführende Script (vorletztes Element)")
            lines.append(f"    Control Block:   Merkle-Proof + interner Pubkey (letztes Element)")
            lines.append(f"")
            lines.append(f"  Der Control Block beweist kryptographisch, dass das Tapscript")
            lines.append(f"  beim Erstellen des Outputs als möglicher Pfad hinterlegt wurde.")

    if not lines and pushes:
        lines.append(f"Script-Ausführung (Typ '{prevout_type}'):")
        lines.append(f"  {len(pushes)} Push-Element(e) im ScriptSig:")
        for i, p in enumerate(pushes):
            lines.append(f"  Push #{i}: {_classify_push(p)}")

    return lines


def sighash_coverage_map(sighash: Dict[str, Any], input_index: int,
                         input_count: int, output_count: int) -> List[str]:
    """
    Erzeugt eine visuelle Karte, die zeigt welche TX-Felder
    durch diese Signatur geschützt (✓) oder ungeschützt (✗) sind.
    """
    base = sighash.get("base", "")
    acp = sighash.get("anyonecanpay", False)
    is_all = "ALL" in base or "DEFAULT" in base
    is_none = "NONE" in base
    is_single = "SINGLE" in base

    lines: list[str] = []
    lines.append(f"SIGHASH Coverage ({base}{'|ANYONECANPAY' if acp else ''}) [didaktisch vereinfacht]:")

    # ── Header fields (always signed) ──
    lines.append(f"  ✓ version, locktime")

    # ── Inputs ──
    if acp:
        lines.append(f"  ✓ input[{input_index}] (dieser Input)")
        if input_count > 1:
            others = [f"input[{i}]" for i in range(input_count) if i != input_index]
            display = ", ".join(others[:3])
            if len(others) > 3:
                display += f" … (+{len(others)-3})"
            lines.append(f"  ✗ {display}  ← NICHT signiert, frei änderbar")
    else:
        if input_count <= 6:
            inp_list = ", ".join(f"input[{i}]" for i in range(input_count))
            lines.append(f"  ✓ {inp_list}")
        else:
            lines.append(f"  ✓ alle {input_count} Inputs (Prevouts + Sequences)")

    # ── Outputs ──
    if is_all:
        if output_count <= 6:
            out_list = ", ".join(f"output[{i}]" for i in range(output_count))
            lines.append(f"  ✓ {out_list}")
        else:
            lines.append(f"  ✓ alle {output_count} Outputs (Werte + Scripts)")
    elif is_none:
        if output_count <= 6:
            out_list = ", ".join(f"output[{i}]" for i in range(output_count))
            lines.append(f"  ✗ {out_list}  ← KEIN Output signiert!")
        else:
            lines.append(f"  ✗ alle {output_count} Outputs  ← KEIN Output signiert!")
        lines.append(f"    ⚠ Jeder kann die Outputs ändern und Coins umleiten")
    elif is_single:
        for i in range(output_count):
            if i == input_index:
                lines.append(f"  ✓ output[{i}]  ← nur dieser (gleicher Index wie Input)")
            else:
                lines.append(f"  ✗ output[{i}]  ← NICHT signiert")
        if input_index >= output_count:
            lines.append(f"  ⚠ KEIN korrespondierender Output (index {input_index} ≥ {output_count})!")
            lines.append(f"    → Legacy: Hash wird Konstante 0x01 – Signatur wiederverwendbar")

    return lines


def guess_script_type(script: bytes) -> str:
    """
    Identifiziert den Script-Typ anhand des Byte-Musters.

    Unterstützte Typen (in Prüfreihenfolge):
      p2pkh        – OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG   (Adresse beginnt mit '1')
      p2sh         – OP_HASH160 <20 bytes> OP_EQUAL                             (Adresse beginnt mit '3')
      v0_p2wpkh    – OP_0 <20 bytes>                                            (bc1q…)
      v0_p2wsh     – OP_0 <32 bytes>                                            (bc1q…, 62 Zeichen)
      v1_p2tr      – OP_1 <32 bytes>                                            (bc1p…)
      p2pk         – <33|65 bytes pubkey> OP_CHECKSIG                            (kein Adress-Format)
      op_return    – OP_RETURN …                                                 (nicht ausgebbar)
    """
    # P2PKH: 76 a9 14 <20-byte-hash> 88 ac
    # Beispiel: OP_DUP OP_HASH160 <pubkey-hash> OP_EQUALVERIFY OP_CHECKSIG
    if len(script) == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14 and script[23] == 0x88 and script[24] == 0xac:
        return "p2pkh"

    # P2SH: a9 14 <20-byte-hash> 87
    # Beispiel: OP_HASH160 <script-hash> OP_EQUAL
    if len(script) == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87:
        return "p2sh"

    # P2WPKH (Native SegWit v0): 00 14 <20-byte-witness-program>
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "v0_p2wpkh"

    # P2WSH (Native SegWit v0): 00 20 <32-byte-witness-program>
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "v0_p2wsh"

    # P2TR (Taproot, SegWit v1): 51 20 <32-byte-tweaked-pubkey>
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "v1_p2tr"

    # P2PK (Pay-to-Public-Key) – Satoshis Ur-Format:
    #   <65 bytes uncompressed pubkey> OP_CHECKSIG   →  67 Bytes total
    #   <33 bytes compressed pubkey> OP_CHECKSIG     →  35 Bytes total
    # Der erste Byte ist die Push-Länge (0x41=65 oder 0x21=33),
    # der letzte Byte ist OP_CHECKSIG (0xac).
    if script and script[-1] == 0xac:
        # Unkomprimierter Public Key: 04 + 64 Bytes (x,y-Koordinaten)
        if len(script) == 67 and script[0] == 65 and script[1] == 0x04:
            return "p2pk"
        # Komprimierter Public Key: 02|03 + 32 Bytes (x-Koordinate)
        if len(script) == 35 and script[0] == 33 and script[1] in (0x02, 0x03):
            return "p2pk"

    # OP_RETURN: Daten-Output, nicht ausgebbar (0x6a = OP_RETURN)
    if len(script) > 0 and script[0] == 0x6a:
        return "op_return"

    if len(script) == 0:
        return "empty"

    return "custom_or_unknown"


def extract_pushes_from_script(script: bytes) -> List[bytes]:
    """Extrahiert alle Push-Daten aus einem Script. Delegiert an decode_script_detailed()."""
    return decode_script_detailed(script).pushes


# =====================================================================
# Section 8b – P2SH/P2WSH inner script extraction
#
# Bei P2SH liegt das eigentliche Script (RedeemScript) als letzter Push
# im ScriptSig. Bei P2WSH ist es das letzte Element im Witness-Stack.
# Ohne die Analyse dieser inneren Scripts sieht man nur den Wrapper,
# nicht die tatsächliche Script-Logik (z.B. Multisig).
# =====================================================================

def extract_redeem_script_from_p2sh(script_sig: bytes) -> Optional[bytes]:
    """Extrahiert das RedeemScript aus einem P2SH-ScriptSig (letzter Push)."""
    pushes = extract_pushes_from_script(script_sig)
    if not pushes:
        return None
    return pushes[-1]


def extract_witness_script_from_p2wsh(witness_items: list) -> Optional[bytes]:
    """Extrahiert das WitnessScript aus dem Witness-Stack (letztes Element)."""
    if not witness_items:
        return None
    last = witness_items[-1]
    if isinstance(last, WitnessItem):
        return bytes.fromhex(last.hex) if last.hex else None
    return None


# =====================================================================
# Section 8d – Script auditing
#
# Prüft Scripts auf bekannte Fehler, Anomalien und Sicherheitsprobleme.
# Jede Prüfung erzeugt ein Finding-Objekt mit Severity und Erklärung.
#
# Geprüft werden:
#   OUTPUT-SCRIPTS (ScriptPubKey):
#     - Unbekannte/nicht-standardisierte Script-Typen
#     - OP_RETURN mit überlanger Payload (>80 Bytes)
#     - Leere Scripts (jeder kann ausgeben)
#     - Bare Multisig (Privacy/Effizienz-Problem)
#     - Unkomprimierte Public Keys (Privacy + Blockplatz)
#
#   INPUT-SCRIPTS (ScriptSig + Witness):
#     - Truncated/kaputte Push-Daten
#     - Unnötig große Signaturen (Non-Low-S, unnötiges Padding)
#     - Fehlende Signaturen bei bekanntem Prevout-Typ
#     - P2SH ohne RedeemScript
#     - Ungewöhnliche ScriptSig bei SegWit (sollte leer sein)
#
#   INNERE SCRIPTS (RedeemScript / WitnessScript):
#     - Multisig mit unkomprimierten Keys
#     - Multisig m=1 (Warum Multisig wenn 1 Signatur reicht?)
#     - Sehr großes n (>5 Keys: Effizienzproblem)
#     - Unbekanntes RedeemScript-Muster
# =====================================================================

def audit_scripts(
    inputs: List[TxInput],
    outputs: List[TxOutput],
    witness: List[List[WitnessItem]],
    prevout_type_map: Dict[int, str],
) -> List[Finding]:
    """
    Prüft alle Scripts der Transaktion auf Fehler und Anomalien.
    Gibt eine Liste von Finding-Objekten zurück.
    """
    findings: list[Finding] = []

    # ════════════════════════════════════════════════════════════════
    # OUTPUT-SCRIPT AUDITS
    # ════════════════════════════════════════════════════════════════
    for out in outputs:
        loc = f"output[{out.index}]"
        script = bytes.fromhex(out.script_pubkey_hex)
        stype = out.script_type_guess
        decoded = decode_script_detailed(script)

        # ── Parser-Warnungen aus dem Script ──
        for warn in decoded.warnings:
            findings.append(Finding("HIGH", "script", f"{loc}.scriptPubKey", warn,
                "Truncated oder ungültige Push-Daten im Output-Script. "
                "Das kann auf ein absichtlich kaputtes oder non-standard Script hindeuten.",
                code="SCRIPT_PARSE_WARNING"))

        # ── Leeres Script (jeder kann ausgeben!) ──
        if stype == "empty":
            findings.append(Finding("CRITICAL", "script", loc,
                "Leeres ScriptPubKey – Coins können von JEDEM ausgegeben werden!",
                (
                    "Dieser Output hat ein leeres Script – es gibt KEINE Bedingung, "
                    "die erfüllt werden muss, um die Coins auszugeben.\n\n"
                    "WAS KANN PASSIEREN?\n"
                    "• Jeder Miner kann die Coins sofort beanspruchen, indem er eine TX "
                    "erstellt, die diesen Output ausgibt (mit leerem ScriptSig).\n"
                    "• Auch jeder andere Netzwerkteilnehmer kann eine Spending-TX "
                    "ins Netzwerk senden – der schnellste Miner gewinnt.\n"
                    "• Bots überwachen die Blockchain aktiv nach solchen Outputs.\n\n"
                    "WARUM PASSIERT DAS?\n"
                    "• Programmierfehler in der Wallet-Software\n"
                    "• Absichtliches 'Verbrennen' von Coins (selten sinnvoll)\n"
                    "• Fehlerhaft konstruierte Smart-Contract-ähnliche Scripts"
                ),
                code="EMPTY_SCRIPTPUBKEY"))

        # ── Non-standard Script-Typ ──
        if stype == "custom_or_unknown" and len(script) > 0:
            findings.append(Finding("MEDIUM", "script", loc,
                f"Nicht-standardisierter Script-Typ ({len(script)} Bytes)",
                "Dieses Script folgt keinem bekannten Muster (P2PKH, P2SH, SegWit, Taproot). "
                "Non-standard Scripts werden von den meisten Nodes nicht weitergeleitet "
                "(IsStandard-Check) und können nur von Minern direkt aufgenommen werden. "
                "MÖGLICHE GRÜNDE: Experimentelles Protokoll, absichtliche Puzzle-Outputs, "
                "oder fehlerhaft konstruiertes Script.",
                code="NON_STANDARD_SCRIPT"))

        # ── OP_RETURN mit überlanger Payload ──
        if stype == "op_return" and len(script) > 83:  # OP_RETURN + OP_PUSH + 80 Bytes
            findings.append(Finding("LOW", "script", loc,
                f"OP_RETURN Payload überlang: {len(script)-1} Bytes (Standard-Limit: 80)",
                "Bitcoin Core leitet standardmäßig nur OP_RETURN mit max. 80 Bytes Daten weiter. "
                "Längere Payloads sind konsens-gültig, aber non-standard. "
                "Ein Miner muss die TX direkt aufnehmen.",
                code="OP_RETURN_OVERSIZED"))

        # ── Bare Multisig (nicht in P2SH/P2WSH gewrappt) ──
        if out.multisig_info and stype not in ("p2sh", "v0_p2wsh"):
            ms = out.multisig_info
            findings.append(Finding("MEDIUM", "script", loc,
                f"Bare Multisig {ms['m']}-von-{ms['n']} ohne P2SH/P2WSH Wrapper",
                "Bare Multisig legt alle Public Keys direkt im Output-Script offen "
                "(Privacy-Problem) und ist seit langem als non-standard markiert. "
                "Moderne Wallets verwenden stattdessen P2SH oder P2WSH, wo nur ein "
                "Hash im Output steht und die Keys erst beim Ausgeben offengelegt werden.",
                code="BARE_MULTISIG"))

        # ── Unkomprimierter Public Key im Output ──
        if stype == "p2pk" and len(script) == 67:  # 65-Byte unkomprimierter Key
            findings.append(Finding("LOW", "script", loc,
                "P2PK mit unkomprimiertem Public Key (65 Bytes statt 33)",
                "Unkomprimierte Public Keys sind doppelt so groß wie komprimierte und "
                "bieten keinen Sicherheitsvorteil. Sie kosten mehr Blockplatz und "
                "exponieren den vollständigen Punkt (x,y) auf der Kurve.\n"
                "HISTORISCH: Satoshis frühe Transaktionen nutzen unkomprimierte Keys, "
                "weil die Bitcoin-Software anfangs nur dieses Format unterstützte.\n"
                "QUANTENSICHERHEIT: Bei unkomprimierten Keys liegt der Public Key offen – "
                "theoretisch ein Risiko falls Quantencomputer ECDSA brechen könnten.",
                code="UNCOMPRESSED_PUBKEY_OUTPUT"))

    # ════════════════════════════════════════════════════════════════
    # INPUT-SCRIPT AUDITS
    # ════════════════════════════════════════════════════════════════
    for inp in inputs:
        loc = f"input[{inp.index}]"
        if inp.is_coinbase:
            continue  # Coinbase-ScriptSig hat andere Regeln

        prevout_type = prevout_type_map.get(inp.index, "")

        # ── ScriptSig Parser-Warnungen ──
        if inp.script_sig_hex:
            decoded = decode_script_detailed(bytes.fromhex(inp.script_sig_hex))
            for warn in decoded.warnings:
                findings.append(Finding("HIGH", "script", f"{loc}.scriptSig", warn,
                    "Truncated oder ungültige Push-Daten im ScriptSig. "
                    "Kann auf eine manipulierte oder fehlerhaft signierte Transaktion hindeuten.",
                    code="SCRIPTSIG_PARSE_WARNING"))

        # ── SegWit-Input mit nicht-leerem ScriptSig (sollte leer sein, außer bei P2SH-wrapped) ──
        if prevout_type in ("v0_p2wpkh", "v0_p2wsh", "v1_p2tr") and inp.script_sig_hex:
            findings.append(Finding("HIGH", "script", loc,
                f"Native SegWit Input ({prevout_type}) hat nicht-leeren ScriptSig",
                "Bei Native SegWit (bc1q… / bc1p…) muss der ScriptSig leer sein – "
                "alle Autorisierungsdaten gehören in den Witness. "
                "Ein nicht-leerer ScriptSig deutet auf eine fehlerhafte oder "
                "manipulierte Transaktion hin.",
                code="SEGWIT_NONEMPTY_SCRIPTSIG"))

        # ── Unkomprimierter Public Key im ScriptSig oder Witness ──
        if inp.script_sig_hex:
            for push in extract_pushes_from_script(bytes.fromhex(inp.script_sig_hex)):
                if len(push) == 65 and push[0] == 0x04:
                    findings.append(Finding("LOW", "script", f"{loc}.scriptSig",
                        "Unkomprimierter Public Key im ScriptSig (65 Bytes)",
                        "Der unkomprimierte Public Key belegt 32 Bytes mehr als nötig und "
                        "wurde seit ~2012 durch komprimierte Keys (33 Bytes) ersetzt. "
                        "KOSTEN: ~32 Bytes × Fee-Rate mehr Gebühren pro Input.\n"
                        "PRIVACY: Der volle Kurvenpunkt (x,y) ist sichtbar.",
                        code="UNCOMPRESSED_PUBKEY_INPUT"))
                    break  # nur einmal pro Input melden

        # ── Signature-Anomalien: DER high-S ──
        for sig in inp.signatures:
            blob = bytes.fromhex(sig["push_hex"])
            if looks_like_der_signature_with_sighash(blob):
                # DER-Signatur prüfen: High-S?
                # BIP-62 / BIP-146 verlangt Low-S (s <= n/2)
                # DER: 30 len 02 rlen R 02 slen S sighash
                try:
                    rlen = blob[3]
                    s_start = 4 + rlen + 2  # nach R: 02 slen
                    slen = blob[4 + rlen + 1]
                    s_bytes = blob[s_start:s_start + slen]
                    s_int = int.from_bytes(s_bytes, "big")
                    # secp256k1 order n / 2
                    half_n = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
                    if s_int > half_n:
                        findings.append(Finding("MEDIUM", "script", f"{loc}.scriptSig",
                            "High-S Signatur (BIP-62/BIP-146 Verletzung)",
                            (
                                "Die S-Komponente der ECDSA-Signatur ist größer als n/2.\n\n"
                                "WAS IST DAS PROBLEM?\n"
                                "ECDSA-Signaturen haben eine Eigenschaft: Zu jeder gültigen "
                                "Signatur (r, s) ist auch (r, n-s) gültig. Ein Angreifer kann also "
                                "eine High-S Signatur in eine Low-S Version umwandeln (oder umgekehrt), "
                                "OHNE den Private Key zu kennen.\n\n"
                                "WARUM IST DAS GEFÄHRLICH?\n"
                                "Das ändert den Hash der Transaktion (TXID) – obwohl die TX semantisch "
                                "identisch bleibt. Das nennt man 'Transaction Malleability'. Systeme "
                                "die auf die TXID angewiesen sind (z.B. Lightning Channels, Bestätigungs-"
                                "Tracking) können dadurch verwirrt werden.\n\n"
                                "REGELN:\n"
                                "• BIP-62: Low-S Signaturen als Standard-Regel (seit 2015)\n"
                                "• BIP-146: Bei SegWit-Inputs ist High-S konsens-ungültig\n"
                                "• Moderne Wallets erzeugen ausschließlich Low-S Signaturen"
                            ),
                            code="HIGH_S_SIGNATURE"))
                except (IndexError, ValueError):
                    pass  # Kaputte DER-Struktur – wird von anderen Checks gefangen

        # ── Witness-Element-Warnungen ──
        if inp.index < len(witness):
            w_items = witness[inp.index]
            for item in w_items:
                if item.hex and len(item.hex) > 0:
                    w_blob = bytes.fromhex(item.hex)
                    # Unkomprimierter Pubkey im Witness
                    if _looks_like_pubkey(w_blob) and len(w_blob) == 65:
                        findings.append(Finding("MEDIUM", "script", f"{loc}.witness[{item.item_index}]",
                            "Unkomprimierter Public Key im Witness",
                            "SegWit (BIP-143) verlangt komprimierte Public Keys. "
                            "Unkomprimierte Keys im Witness sollten bei P2WPKH/P2WSH "
                            "zu einer Konsens-Ungültigkeit führen.",
                            code="UNCOMPRESSED_PUBKEY_WITNESS"))

    # ════════════════════════════════════════════════════════════════
    # INNERE SCRIPT AUDITS (RedeemScript / WitnessScript)
    # ════════════════════════════════════════════════════════════════
    for inp in inputs:
        loc = f"input[{inp.index}]"
        rs = inp.redeem_script_info
        if not rs:
            continue

        source = rs["source"]
        label = "RedeemScript" if "p2sh" in source else "WitnessScript"
        rs_type = rs.get("type", "")
        ms = rs.get("multisig")

        # ── Parser-Warnungen im inneren Script ──
        if rs.get("hex"):
            inner_decoded = decode_script_detailed(bytes.fromhex(rs["hex"]))
            for warn in inner_decoded.warnings:
                findings.append(Finding("HIGH", "script", f"{loc}.{label}", warn,
                    f"Truncated oder ungültige Push-Daten im {label}.",
                    code="INNER_SCRIPT_PARSE_WARNING"))

        # ── Lightning/HTLC Erkennung im inneren Script ──
        if rs.get("hex"):
            ln_detect = detect_lightning_patterns(bytes.fromhex(rs["hex"]))
            if ln_detect:
                findings.append(Finding("INFO", "lightning", f"{loc}.{label}",
                    f"⚡ {ln_detect['label']}",
                    ln_detect["detail"],
                    code=f"LIGHTNING_{ln_detect['type'].upper()}"))

        # ── Unbekanntes RedeemScript-Muster (nur wenn kein Lightning erkannt) ──
        if rs_type == "custom_or_unknown":
            ln_check = detect_lightning_patterns(bytes.fromhex(rs["hex"])) if rs.get("hex") else None
            if not ln_check:
                findings.append(Finding("MEDIUM", "script", f"{loc}.{label}",
                    f"{label} hat unbekanntes Script-Muster",
                    "Das innere Script folgt keinem Standard-Muster. "
                    "Könnte ein HTLC, Atomic Swap, oder experimentelles Protokoll sein.",
                    code="UNKNOWN_INNER_SCRIPT"))

        # ── Multisig-spezifische Prüfungen ──
        if ms:
            m, n = ms["m"], ms["n"]

            # m=1: Warum Multisig?
            if m == 1:
                findings.append(Finding("LOW", "script", f"{loc}.{label}",
                    f"1-von-{n} Multisig – nur 1 Signatur nötig",
                    "Bei m=1 kann jeder einzelne der n Schlüsselinhaber die Coins allein "
                    "ausgeben. Das bietet keine zusätzliche Sicherheit gegenüber einem "
                    "einfachen P2PKH/P2WPKH. MÖGLICHE GRÜNDE: Backup-Schlüssel auf "
                    "verschiedenen Geräten, oder irrtümlich konfiguriert.",
                    code="MULTISIG_M_EQUALS_1"))

            # m=n: alle müssen unterschreiben
            if m == n and n > 1:
                findings.append(Finding("INFO", "script", f"{loc}.{label}",
                    f"{m}-von-{n} Multisig – ALLE Schlüssel müssen signieren",
                    "Wenn alle n Schlüsselinhaber unterschreiben müssen, gibt es kein "
                    "Redundanz-Netz: Geht ein Schlüssel verloren, sind die Coins "
                    "unwiederbringlich verloren. Übliche Empfehlung: m < n (z.B. 2-von-3).",
                    code="MULTISIG_M_EQUALS_N"))

            # Großes n
            if n > 5:
                findings.append(Finding("LOW", "script", f"{loc}.{label}",
                    f"Großes Multisig: {m}-von-{n} ({n} Public Keys)",
                    f"Multisig mit {n} Keys erzeugt sehr große Witness-/ScriptSig-Daten und "
                    "kostet deutlich mehr Gebühren. Ab n>15 ist OP_CHECKMULTISIG "
                    "nicht mehr möglich. Alternative: MuSig2/FROST über Taproot (sieht "
                    "von außen wie eine einzelne Signatur aus).",
                    code="MULTISIG_LARGE_N"))

            # Unkomprimierte Keys im Multisig
            if ms.get("pubkeys"):
                uncompr_count = sum(1 for pk in ms["pubkeys"] if len(pk) == 130 and pk[:2] == "04")
                if uncompr_count > 0:
                    findings.append(Finding("MEDIUM", "script", f"{loc}.{label}",
                        f"{uncompr_count} unkomprimierte(r) Public Key(s) im {m}-von-{n} Multisig",
                        "Unkomprimierte Keys in Multisig verschwenden Blockplatz: "
                        f"ca. {uncompr_count * 32} Bytes mehr als nötig. "
                        "Bei P2WSH sind unkomprimierte Keys sogar konsens-ungültig (BIP-143).",
                        code="MULTISIG_UNCOMPRESSED_KEYS"))

    return findings


# =====================================================================
# Section 9 – Address derivation
# =====================================================================

def derive_address_from_script(script: bytes) -> Optional[str]:
    """
    Derive a Bitcoin mainnet address from an output script.

    Ablauf:
      1) Script-Typ erkennen (guess_script_type)
      2) Hash/Program/Pubkey aus dem Script extrahieren
      3) In das passende Adress-Format kodieren:
         - P2PKH/P2SH        → Base58Check
         - P2WPKH/P2WSH      → Bech32 (bc1q…)
         - P2TR               → Bech32m (bc1p…)
         - P2PK               → Hash160 des Pubkeys → Base58Check (wie P2PKH)
         - OP_RETURN / leer   → None (keine Adresse)
    """
    net = _active_network
    stype = guess_script_type(script)

    if stype == "p2pkh":
        return base58check_encode(net["p2pkh"], script[3:23])

    if stype == "p2sh":
        return base58check_encode(net["p2sh"], script[2:22])

    if stype == "v0_p2wpkh":
        return bech32_encode(net["hrp"], 0, script[2:22])

    if stype == "v0_p2wsh":
        return bech32_encode(net["hrp"], 0, script[2:34])

    if stype == "v1_p2tr":
        return bech32m_encode(net["hrp"], 1, script[2:34])

    if stype == "p2pk":
        # P2PK: Adresse = HASH160(pubkey) → Base58Check wie P2PKH
        push_len = script[0]            # 33 oder 65
        pubkey = script[1:1 + push_len]
        pubkey_hash = hash160(pubkey)
        return base58check_encode(net["p2pkh"], pubkey_hash)

    return None


# =====================================================================
# Section 10 – Locktime & Sequence interpretation
#
# LOCKTIME (4 Bytes am Ende der Transaktion):
#   0              → Sofort gültig (Locktime deaktiviert)
#   1–499.999.999  → Block-Höhe (TX gültig ab diesem Block)
#   ≥500.000.000   → Unix-Zeitstempel (TX gültig ab dieser Zeit)
#   Wird nur erzwungen, wenn mindestens ein Input sequence < 0xFFFFFFFF hat.
#
# SEQUENCE (4 Bytes pro Input):
#   0xFFFFFFFF  → Final – Locktime ignoriert, kein RBF
#   0xFFFFFFFE  → Locktime aktiv, aber KEIN RBF-Signal
#   <0xFFFFFFFE → RBF-Signal (BIP-125: Replace-By-Fee)
#
#   Bei TX-Version ≥ 2 (BIP-68):
#     Bit 31 (0x80000000) → 1 = BIP-68 deaktiviert
#     Bit 22 (0x00400000) → 0 = Blockbasiert, 1 = Zeitbasiert
#     Bits 0-15           → Wert (Blöcke oder Vielfache von 512 Sekunden)
# =====================================================================

def interpret_locktime(locktime: int) -> Dict[str, Any]:
    """Interpretiert den Locktime-Wert und gibt eine menschenlesbare Erklärung zurück."""
    if locktime == 0:
        return {
            "type": "disabled",
            "meaning": "Keine Einschränkung – Transaktion ist sofort gültig",
            "raw": locktime,
        }
    if locktime < 500_000_000:
        return {
            "type": "block_height",
            "block": locktime,
            "meaning": f"Gültig ab Block-Höhe {locktime:,}",
            "raw": locktime,
        }
    dt = datetime.fromtimestamp(locktime, tz=timezone.utc)
    return {
        "type": "timestamp",
        "unix": locktime,
        "datetime": dt.isoformat(),
        "human": dt.strftime("%d.%m.%Y %H:%M:%S UTC"),
        "meaning": f"Gültig ab {dt.strftime('%d.%m.%Y %H:%M:%S')} UTC",
        "raw": locktime,
    }


def interpret_sequence(sequence: int, tx_version: int) -> Dict[str, Any]:
    seq_hex = f"0x{sequence:08x}"
    result: Dict[str, Any] = {
        "raw": sequence,
        "hex": seq_hex,
        "rbf_signal": False,
        "locktime_enabled": True,
        "relative_timelock": None,
        "meaning_parts": [],
    }

    if sequence == 0xFFFFFFFF:
        result["locktime_enabled"] = False
        result["meaning_parts"].append("Final – Locktime deaktiviert, kein RBF")
        return result

    if sequence == 0xFFFFFFFE:
        result["meaning_parts"].append("Locktime aktiv, aber kein RBF-Signal (Opt-out)")
        return result

    # sequence < 0xFFFFFFFE  →  RBF signalled
    result["rbf_signal"] = True
    result["meaning_parts"].append("RBF-Signal aktiv (Replace-By-Fee, BIP-125)")

    # BIP-68 relative timelock (only for version >= 2)
    if tx_version >= 2:
        disable_flag = bool(sequence & 0x80000000)
        if disable_flag:
            result["meaning_parts"].append("BIP-68 deaktiviert (Bit 31 gesetzt)")
        else:
            type_flag = bool(sequence & 0x00400000)
            value = sequence & 0x0000FFFF
            if type_flag:
                seconds = value * 512
                hours = seconds / 3600
                result["relative_timelock"] = {
                    "type": "time",
                    "value_units": value,
                    "seconds": seconds,
                    "human": f"{seconds:,} Sekunden ({hours:.1f} Stunden)",
                }
                result["meaning_parts"].append(
                    f"BIP-68 relative Zeitsperre: {seconds:,}s ({hours:.1f}h)"
                )
            else:
                result["relative_timelock"] = {
                    "type": "blocks",
                    "value": value,
                    "human": f"{value} Blöcke",
                }
                result["meaning_parts"].append(
                    f"BIP-68 relative Blocksperre: {value} Blöcke"
                )

    return result


# =====================================================================
# Section 11 – OP_RETURN decoding
#
# OP_RETURN (0x6a) markiert einen Output als nachweislich nicht ausgebbar.
# Damit können beliebige Daten (bis 80 Bytes Standard) in der Blockchain
# verankert werden – z.B. Zeitstempel, Nachrichten, Protokoll-Metadaten.
# Bekannte Protokolle: Omni Layer, OpenTimestamps, Counterparty.
# =====================================================================

def decode_op_return(script: bytes) -> Tuple[Optional[str], str]:
    """
    Dekodiert OP_RETURN-Daten aus einem Output-Script.

    Versucht zuerst UTF-8-Dekodierung (für menschenlesbare Nachrichten).
    Falls das fehlschlägt, wird nur die Hex-Darstellung zurückgegeben.

    Returns: (text_or_none, hex_string)
    """
    if len(script) < 2 or script[0] != 0x6a:
        return None, script.hex()

    # Extract payload (skip OP_RETURN byte, then parse pushes)
    pushes = extract_pushes_from_script(script[1:])
    if not pushes:
        # Might be raw data after OP_RETURN without proper push
        raw_data = script[1:]
        hex_str = raw_data.hex()
        try:
            text = raw_data.decode("utf-8")
            if text.isprintable():
                return text, hex_str
        except (UnicodeDecodeError, ValueError):
            pass
        return None, hex_str

    combined = b"".join(pushes)
    hex_str = combined.hex()
    try:
        text = combined.decode("utf-8")
        if all(c.isprintable() or c in "\n\r\t" for c in text):
            return text, hex_str
    except (UnicodeDecodeError, ValueError):
        pass
    return None, hex_str


# =====================================================================
# Section 12 – Fee analysis
#
# Die Gebühr (Fee) einer Bitcoin-Transaktion ist:
#   Fee = Summe(Input-Werte) − Summe(Output-Werte)
#
# Die Fee-Rate (sat/vB) bestimmt die Priorität im Mempool:
#   Fee-Rate = Fee_sats / vSize_vB
#
# Miner ordnen Transaktionen nach Fee-Rate und nehmen die profitabelsten
# zuerst auf. Die Richtwerte hier sind Annäherungen – tatsächliche
# Bestätigungszeiten hängen von der aktuellen Mempool-Auslastung ab.
# =====================================================================

def classify_fee_rate(rate: float) -> Dict[str, str]:
    """Ordnet eine Fee-Rate in eine Dringlichkeitsstufe ein."""
    if rate < 1:
        return {"level": "minimal", "label": "Minimal", "color": "#9E9E9E",
                "desc": "Unter 1 sat/vB – wird von den meisten Nodes nicht weitergeleitet"}
    if rate < 5:
        return {"level": "sehr_niedrig", "label": "Sehr niedrig", "color": "#2196F3",
                "desc": "Kann Stunden oder Tage dauern bis zur Bestätigung"}
    if rate < 20:
        return {"level": "niedrig", "label": "Niedrig", "color": "#4CAF50",
                "desc": "Bestätigung wahrscheinlich innerhalb einiger Blöcke"}
    if rate < 50:
        return {"level": "mittel", "label": "Mittel", "color": "#FFC107",
                "desc": "Bestätigung innerhalb von ca. 3 Blöcken (~30 Min.)"}
    if rate < 100:
        return {"level": "hoch", "label": "Hoch", "color": "#FF9800",
                "desc": "Bestätigung im nächsten Block sehr wahrscheinlich"}
    return {"level": "sehr_hoch", "label": "Sehr hoch", "color": "#F44336",
            "desc": "Sofortige Bestätigung – zeitkritische Transaktion"}


def fetch_fee_estimates(api_base: str) -> Optional[Dict[str, Any]]:
    """
    Holt aktuelle Fee-Schätzungen von der Esplora-API.
    Endpunkt: /v1/fees/recommended
    Gibt z.B. {"fastestFee":25,"halfHourFee":20,"hourFee":15,"economyFee":10,"minimumFee":5} zurück.
    """
    url = f"{api_base.rstrip('/')}/v1/fees/recommended"
    try:
        return json.loads(http_get_text(url))
    except Exception:
        return None


def compare_to_mempool_fees(fee_rate: float, estimates: Dict[str, Any]) -> str:
    """Vergleicht die TX Fee-Rate mit den aktuellen Mempool-Schätzungen."""
    fastest = estimates.get("fastestFee", 0)
    half_hour = estimates.get("halfHourFee", 0)
    hour = estimates.get("hourFee", 0)
    economy = estimates.get("economyFee", 0)
    minimum = estimates.get("minimumFee", 0)

    if fee_rate >= fastest:
        return f"≥ fastestFee ({fastest} sat/vB) – sofortige Bestätigung"
    if fee_rate >= half_hour:
        return f"≥ halfHourFee ({half_hour} sat/vB) – ~30 Min."
    if fee_rate >= hour:
        return f"≥ hourFee ({hour} sat/vB) – ~1 Stunde"
    if fee_rate >= economy:
        return f"≥ economyFee ({economy} sat/vB) – mehrere Blöcke"
    if fee_rate >= minimum:
        return f"≥ minimumFee ({minimum} sat/vB) – kann lange dauern"
    return f"< minimumFee ({minimum} sat/vB) – wird vermutlich nicht weitergeleitet"


def calculate_fee_info(fee_sats: Optional[int], vsize: int) -> Optional[Dict[str, Any]]:
    if fee_sats is None or vsize == 0:
        return None
    rate = fee_sats / vsize
    return {
        "fee_sats": fee_sats,
        "fee_btc": btc_from_sats(fee_sats),
        "fee_rate_sat_vb": round(rate, 2),
        "classification": classify_fee_rate(rate),
    }


# =====================================================================
# Section 13 – Multisig detection
#
# Standard-Multisig-Scripts haben das Muster:
#   OP_M <pubkey1> <pubkey2> … <pubkeyN> OP_N OP_CHECKMULTISIG
#
# Beispiel 2-von-3 Multisig:
#   OP_2 <pk1> <pk2> <pk3> OP_3 OP_CHECKMULTISIG
#
# Dies wird bei P2SH (Redeem-Script) oder bare Multisig Outputs verwendet.
# Moderne Multisig nutzt P2WSH oder Taproot (MuSig2/FROST).
# =====================================================================

def detect_multisig(script: bytes) -> Optional[Dict[str, Any]]:
    """
    Erkennt Standard m-von-n Multisig-Muster in einem Script.

    Pattern: OP_M <pubkey1> ... <pubkeyN> OP_N OP_CHECKMULTISIG
    Gibt {"m": int, "n": int, "pubkeys": [hex...]} zurück oder None.
    """
    if len(script) < 4:
        return None
    # Last byte should be OP_CHECKMULTISIG (0xae)
    if script[-1] != 0xae:
        return None

    # First byte: OP_M (0x51 = OP_1 ... 0x60 = OP_16)
    m_op = script[0]
    if not (0x51 <= m_op <= 0x60):
        return None
    m = m_op - 0x50

    # Second-to-last byte before OP_CHECKMULTISIG: OP_N
    n_op = script[-2]
    if not (0x51 <= n_op <= 0x60):
        return None
    n = n_op - 0x50

    if m > n:
        return None

    # Extract pubkeys between OP_M and OP_N
    pushes = extract_pushes_from_script(script[1:-2])
    if len(pushes) != n:
        return None

    # Verify all pushes look like compressed (33 bytes) or uncompressed (65 bytes) pubkeys
    pubkeys = []
    for p in pushes:
        if len(p) in (33, 65):
            pubkeys.append(p.hex())
        else:
            return None

    return {"m": m, "n": n, "pubkeys": pubkeys}


# =====================================================================
# Section 14 – Signature / SIGHASH detection
#
# Bitcoin verwendet zwei Signatur-Algorithmen:
#
# 1) ECDSA (secp256k1) – klassisch, seit 2009
#    - DER-kodiert: 0x30 [Länge] 0x02 [R-Länge] [R] 0x02 [S-Länge] [S]
#    - Gefolgt von einem SIGHASH-Byte (bestimmt, was signiert wurde)
#    - Typische Größe: 71-73 Bytes (inkl. SIGHASH)
#
# 2) Schnorr (BIP-340) – seit Taproot (Nov. 2021)
#    - Immer genau 64 Bytes (oder 65 mit explizitem SIGHASH-Byte)
#    - Effizienter, ermöglicht Key-Aggregation (MuSig2)
#
# SIGHASH-Flags (bestimmen, welche Teile der TX signiert werden):
#   0x01 = ALL          – Alle Inputs & Outputs (Standard, sicher)
#   0x02 = NONE         – Alle Inputs, KEINE Outputs (gefährlich!)
#   0x03 = SINGLE       – Alle Inputs, nur der Output am gleichen Index
#   0x80 = ANYONECANPAY – Nur dieser eine Input (kombinierbar mit obigen)
#   0x00 = DEFAULT      – Nur bei Taproot: entspricht ALL
# =====================================================================

def decode_sighash_byte(b: int) -> Dict[str, Any]:
    """Dekodiert das SIGHASH-Byte einer Signatur in seine Komponenten."""
    base = b & 0x1f       # Untere 5 Bits: ALL/NONE/SINGLE
    anyonecanpay = bool(b & 0x80)  # Bit 7: ANYONECANPAY-Flag
    base_name = {
        0x00: "SIGHASH_DEFAULT_TAPROOT_ONLY",
        0x01: "SIGHASH_ALL",
        0x02: "SIGHASH_NONE",
        0x03: "SIGHASH_SINGLE",
    }.get(base, f"UNKNOWN_BASE_{base:#x}")
    return {
        "raw_byte_hex": f"0x{b:02x}",
        "raw_byte_int": b,
        "base": base_name,
        "anyonecanpay": anyonecanpay,
        "is_single": base == 0x03,
        "is_none": base == 0x02,
        "is_all": base == 0x01,
    }


def looks_like_der_signature_with_sighash(blob: bytes) -> bool:
    if len(blob) < 9:
        return False
    if blob[0] != 0x30:
        return False
    der_len = blob[1]
    if der_len + 3 != len(blob):
        return False
    if len(blob) < 7 or blob[2] != 0x02:
        return False
    rlen = blob[3]
    s_pos = 4 + rlen
    if s_pos + 2 >= len(blob):
        return False
    if blob[s_pos] != 0x02:
        return False
    return True


def _looks_like_pubkey(blob: bytes) -> bool:
    """
    Prüft, ob ein Blob wie ein Bitcoin Public Key aussieht.
    - 65 Bytes + beginnt mit 0x04: unkomprimierter Pubkey
    - 33 Bytes + beginnt mit 0x02 oder 0x03: komprimierter Pubkey
    - 32 Bytes + x-only (Taproot): kein Präfix-Check möglich, aber ≠ 64/65
    """
    if len(blob) == 65 and blob[0] == 0x04:
        return True
    if len(blob) == 33 and blob[0] in (0x02, 0x03):
        return True
    return False


def looks_like_schnorr_signature(blob: bytes) -> bool:
    """
    Taproot Schnorr-Signaturen sind 64 Bytes (SIGHASH_DEFAULT) oder
    65 Bytes (mit explizitem SIGHASH-Byte).

    WICHTIG: 65-Byte-Blobs die mit 0x04 beginnen sind unkomprimierte
    Public Keys, KEINE Schnorr-Signaturen! Diese müssen ausgefiltert werden.
    """
    if len(blob) not in (64, 65):
        return False
    # Unkomprimierter Public Key ausschließen (0x04 + 64 Bytes x,y)
    if len(blob) == 65 and blob[0] == 0x04:
        return False
    return True


def _build_sighash_risk_notes(
    sighash: Dict[str, Any],
    input_index: Optional[int],
    output_count: Optional[int],
    *,
    is_taproot: bool = False,
) -> List[str]:
    """
    Erzeugt kontextabhängige Risiko-Hinweise für eine SIGHASH-Kombination.
    Zentrale Funktion für ECDSA und Schnorr – unterscheidet Legacy vs. Taproot
    und bewertet jede Base+ACP Kombination einzeln.

    Alle 8 möglichen Kombinationen:
      ALL                    – Standard, sicher
      ALL|ANYONECANPAY       – Outputs geschützt, Inputs offen
      NONE                   – Keine Outputs geschützt (gefährlich)
      NONE|ANYONECANPAY      – Nichts geschützt (maximal gefährlich)
      SINGLE                 – Nur 1 Output geschützt
      SINGLE|ANYONECANPAY    – 1 Input + 1 Output
      DEFAULT (Taproot only) – Wie ALL
      unbekannt              – Sollte nicht vorkommen
    """
    risk: list[str] = []
    acp = sighash.get("anyonecanpay", False)
    base = sighash.get("base", "")

    # ══════════════════════════════════════════════════════
    # SIGHASH_ALL / SIGHASH_DEFAULT — der Normalfall
    # ══════════════════════════════════════════════════════
    if sighash.get("is_all") or "DEFAULT" in base:
        if acp:
            risk.append(
                "INFO: ANYONECANPAY|ALL – die Signatur bindet sich an alle Outputs, "
                "aber nur an DIESEN einen Input. "
                "BEDEUTUNG VOR BESTÄTIGUNG: Solange die TX im Mempool liegt, könnten andere "
                "Parteien ihre eigenen Inputs zur TX hinzufügen, ohne diese Signatur ungültig "
                "zu machen. Die Outputs (Empfänger und Beträge) bleiben dabei geschützt. "
                "NACH BESTÄTIGUNG: Sobald die TX in einem Block ist, ist sie endgültig – "
                "es können keine Inputs mehr geändert oder hinzugefügt werden. "
                "EINSATZ: Crowdfunding (jeder fügt seinen Input hinzu, der Empfänger steht fest), "
                "Payjoin, oder interaktive Protokolle."
            )
        # ALL ohne ACP: Standard-Signatur, kein Risk-Note nötig
        return risk

    # ══════════════════════════════════════════════════════
    # SIGHASH_NONE — kein Output geschützt
    # ══════════════════════════════════════════════════════
    if sighash.get("is_none"):
        if acp:
            risk.append(
                "CRITICAL: ANYONECANPAY|NONE – die Signatur bindet sich weder an andere "
                "Inputs noch an irgendwelche Outputs! "
                "VOR BESTÄTIGUNG: Jeder, der diese signierte Eingabe sieht, kann sie in eine "
                "völlig andere TX einbauen – andere Inputs, andere Outputs, anderer Empfänger. "
                "Nur dieser eine Input mit seinem Prevout ist fest. "
                "Das ist praktisch ein blanko-signierter Input. "
                "NACH BESTÄTIGUNG: Die TX ist endgültig, es kann nichts mehr geändert werden. "
                "RISIKO: Maximal – sollte fast nie in normalen Transaktionen vorkommen."
            )
        else:
            risk.append(
                "WARNING: SIGHASH_NONE – die Signatur schützt KEINEN Output. "
                "VOR BESTÄTIGUNG: Jeder, der die TX im Mempool sieht (z.B. Miner, "
                "Netzwerk-Beobachter), kann die Outputs ändern und die Coins an eine eigene "
                "Adresse umleiten. Alle Inputs bleiben gebunden, aber das Ziel ist frei wählbar. "
                "NACH BESTÄTIGUNG: Die TX ist in einem Block und endgültig – Outputs sind fest. "
                "EINSATZ: Extrem selten – theoretisch für Konstrukte wo der Empfänger egal ist."
            )
        return risk

    # ══════════════════════════════════════════════════════
    # SIGHASH_SINGLE — nur der Output am gleichen Index
    # ══════════════════════════════════════════════════════
    if sighash.get("is_single"):
        # Zuerst: Bug-Check (input_index >= output_count)
        if output_count is not None and input_index is not None:
            if input_index >= output_count:
                if is_taproot:
                    risk.append(
                        "INVALID: Taproot SIGHASH_SINGLE ohne korrespondierenden Output – "
                        f"Input-Index {input_index} ≥ Output-Count {output_count}. "
                        "Bei Taproot (BIP-341) ist dies ein Konsens-Fehler: die TX ist ungültig. "
                        "Dies ist NICHT der Legacy-Hash-1-Bug."
                    )
                else:
                    risk.append(
                        "CRITICAL: SIGHASH_SINGLE ohne korrespondierenden Output – "
                        f"Input-Index {input_index} ≥ Output-Count {output_count}. "
                        "Legacy-Bug: der signierte Hash wird zum Konstantwert 0x0000…0001. "
                        "Eine gültige Signatur über diesen Wert ist wiederverwendbar."
                    )
            else:
                risk.append(
                    f"OK: SIGHASH_SINGLE mit korrespondierendem Output[{input_index}]. "
                    "VOR BESTÄTIGUNG: Nur dieser Output ist geschützt – andere Outputs könnten "
                    "von einem Miner oder Beobachter geändert werden. "
                    "NACH BESTÄTIGUNG: Alle Outputs sind endgültig. "
                    "EINSATZ: Atomic Swaps, interaktive Protokolle, bestimmte Coinjoin-Konstrukte."
                )
        else:
            risk.append(
                "SIGHASH_SINGLE: Input-Index oder Output-Count unbekannt – "
                "Bug-Bedingung (input_index ≥ output_count) kann nicht geprüft werden."
            )

        # Dann: ANYONECANPAY-Kombination
        if acp:
            risk.append(
                "WARNING: ANYONECANPAY|SINGLE – die Signatur bindet sich nur an diesen "
                f"Input und nur an den Output am gleichen Index{f' [{input_index}]' if input_index is not None else ''}. "
                "VOR BESTÄTIGUNG: Alle anderen Inputs und Outputs können frei geändert werden. "
                "NACH BESTÄTIGUNG: Die TX ist endgültig. "
                "EINSATZ: Atomic Swaps, DEX-ähnliche Tauschprotokolle, wo jede Seite "
                "genau einen Input und einen Output beisteuert."
            )
        return risk

    # ══════════════════════════════════════════════════════
    # Unbekannter Base-Typ (sollte nicht vorkommen)
    # ══════════════════════════════════════════════════════
    risk.append(f"WARNING: Unbekannter SIGHASH-Typ '{base}' – manuelle Prüfung empfohlen.")
    if acp:
        risk.append(
            "INFO/WARNING: ANYONECANPAY – die Signatur bindet sich nur an diesen Input. "
            "Andere Inputs können frei hinzugefügt oder entfernt werden."
        )
    return risk


def signature_hint(
    blob: bytes,
    input_index: Optional[int],
    output_count: Optional[int],
    *,
    is_taproot_key_path: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Analysiert ein Witness-/ScriptSig-Element auf Signatur-Eigenschaften.

    is_taproot_key_path=True wird gesetzt, wenn der Kontext eindeutig ist:
    Prevout = v1_p2tr und Witness hat genau 1 Element (64/65 Bytes).
    Ohne diesen Kontext wird Schnorr nur als "möglich" markiert, um
    Fehlklassifikationen bei Taproot Script Path, Control Blocks oder
    zufällig gleich langen Daten zu vermeiden.
    """
    if looks_like_der_signature_with_sighash(blob):
        sighash = decode_sighash_byte(blob[-1])
        risk: list[str] = _build_sighash_risk_notes(sighash, input_index, output_count, is_taproot=False)
        return {"signature_format_guess": "ecdsa_der_plus_sighash", "size": len(blob), "sighash": sighash, "risk_notes": risk}

    if looks_like_schnorr_signature(blob):
        if len(blob) == 64:
            sighash = {
                "raw_byte_hex": None, "raw_byte_int": None,
                "base": "SIGHASH_DEFAULT", "anyonecanpay": False,
                "is_single": False, "is_none": False, "is_all": True,
            }
        else:
            sighash = decode_sighash_byte(blob[-1])
        risk: list[str] = _build_sighash_risk_notes(sighash, input_index, output_count, is_taproot=True)

        # Einordnung der Erkennungssicherheit
        if is_taproot_key_path:
            fmt = "schnorr_taproot_key_path"
        else:
            fmt = "possible_schnorr_or_witness_item"
            risk.append(
                "HINWEIS: 64/65-Byte-Element – könnte Schnorr-Signatur sein, aber auch "
                "Control Block, Tapscript-Argument oder anderes Witness-Element. "
                "Ohne Prevout-Kontext (v1_p2tr + genau 1 Element) nicht sicher bestimmbar."
            )
        return {"signature_format_guess": fmt, "size": len(blob), "sighash": sighash, "risk_notes": risk}

    return None


# =====================================================================
# Section 15 – Transaction parser
#
# Eine Bitcoin-Transaktion hat folgendes Binärformat:
#
# ┌─────────────────────────────────────────────────────────────────┐
# │  VERSION (4 Bytes, Little-Endian, signed)                       │
# ├─────────────────────────────────────────────────────────────────┤
# │  [SegWit: MARKER (0x00) + FLAG (0x01)]  ← optional             │
# ├─────────────────────────────────────────────────────────────────┤
# │  INPUT_COUNT (VarInt)                                           │
# │  ┌─ INPUT 0 ──────────────────────────────────────────────────┐ │
# │  │  PREV_TXID (32 Bytes, reversed)                            │ │
# │  │  PREV_VOUT (4 Bytes)                                       │ │
# │  │  SCRIPT_SIG_LEN (VarInt)                                   │ │
# │  │  SCRIPT_SIG (variable)                                     │ │
# │  │  SEQUENCE (4 Bytes)                                        │ │
# │  └────────────────────────────────────────────────────────────┘ │
# ├─────────────────────────────────────────────────────────────────┤
# │  OUTPUT_COUNT (VarInt)                                          │
# │  ┌─ OUTPUT 0 ─────────────────────────────────────────────────┐ │
# │  │  VALUE (8 Bytes, Satoshi)                                  │ │
# │  │  SCRIPT_PUBKEY_LEN (VarInt)                                │ │
# │  │  SCRIPT_PUBKEY (variable)                                  │ │
# │  └────────────────────────────────────────────────────────────┘ │
# ├─────────────────────────────────────────────────────────────────┤
# │  [SegWit: WITNESS pro Input]  ← optional                       │
# ├─────────────────────────────────────────────────────────────────┤
# │  LOCKTIME (4 Bytes)                                             │
# └─────────────────────────────────────────────────────────────────┘
# =====================================================================

def serialize_varint(n: int) -> bytes:
    """Kodiert eine Ganzzahl als Bitcoin VarInt (für die Stripped-Serialisierung)."""
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# =====================================================================
# Section 15b – Wallet Fingerprinting & TX Profiling
#
# Aus einer Transaktion lassen sich Rückschlüsse auf die verwendete
# Wallet-Software, das Privacy-Verhalten und die Absender-Situation
# ziehen. Blockchain-Analysefirmen nutzen diese Heuristiken aktiv.
# =====================================================================

# =====================================================================
# Section 15c – Lightning Network / HTLC Detection
#
# Lightning-Kanäle nutzen spezifische Script-Muster die erkennbar sind:
#
# 1) FUNDING TX: 2-von-2 Multisig in P2WSH
#    → OP_2 <pubkey_A> <pubkey_B> OP_2 OP_CHECKMULTISIG
#
# 2) COMMITMENT TX: Komplexe Scripts mit Timelocks
#    → OP_IF <revocation_key> OP_ELSE <delay> OP_CHECKSEQUENCEVERIFY
#      OP_DROP <local_key> OP_ENDIF OP_CHECKSIG
#
# 3) HTLC (Hash Time-Locked Contract):
#    → OP_IF OP_HASH160 <payment_hash> OP_EQUALVERIFY <remote_key>
#      OP_ELSE <timeout> OP_CHECKLOCKTIMEVERIFY OP_DROP <local_key>
#      OP_ENDIF OP_CHECKSIG
#
# 4) ANCHOR OUTPUTS (seit LN 1.0):
#    → <local_key> OP_CHECKSIG OP_IFDUP OP_NOTIF OP_16 OP_CSV OP_ENDIF
# =====================================================================

def detect_lightning_patterns(script: bytes) -> Optional[Dict[str, Any]]:
    """
    Erkennt Lightning-Network-typische Script-Muster.
    Gibt ein Dict mit Typ und Erklärung zurück, oder None.
    """
    if len(script) < 10:
        return None

    asm = decode_script_asm(script)
    opcodes_in_script = set()
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            i += op
        elif op == 0x4c and i < len(script):
            i += 1 + script[i]
        elif op == 0x4d and i + 1 < len(script):
            i += 2 + int.from_bytes(script[i:i+2], "little")
        elif op == 0x4e and i + 3 < len(script):
            i += 4 + int.from_bytes(script[i:i+4], "little")
        else:
            opcodes_in_script.add(op)

    has_if = 0x63 in opcodes_in_script          # OP_IF
    has_else = 0x67 in opcodes_in_script        # OP_ELSE
    has_endif = 0x68 in opcodes_in_script       # OP_ENDIF
    has_checksig = 0xac in opcodes_in_script     # OP_CHECKSIG
    has_checkmultisig = 0xae in opcodes_in_script  # OP_CHECKMULTISIG
    has_hash160 = 0xa9 in opcodes_in_script     # OP_HASH160
    has_equalverify = 0x88 in opcodes_in_script # OP_EQUALVERIFY
    has_csv = 0xb2 in opcodes_in_script         # OP_CHECKSEQUENCEVERIFY
    has_cltv = 0xb1 in opcodes_in_script        # OP_CHECKLOCKTIMEVERIFY
    has_drop = 0x75 in opcodes_in_script        # OP_DROP

    # ── Lightning Funding TX: 2-von-2 Multisig ──
    ms = detect_multisig(script)
    if ms and ms["m"] == 2 and ms["n"] == 2:
        # Alle Keys komprimiert?
        all_compressed = all(len(pk) == 66 for pk in ms["pubkeys"])  # 33 bytes = 66 hex chars
        if all_compressed:
            return {
                "type": "lightning_funding",
                "label": "Lightning Funding TX (wahrscheinlich)",
                "detail": (
                    "Dieses Script ist ein 2-von-2 Multisig mit komprimierten Keys.\n"
                    "Das ist das Standard-Muster für einen Lightning-Kanal:\n\n"
                    "WAS IST DAS?\n"
                    "Zwei Parteien (z.B. dein Wallet und ein Lightning-Node) legen Coins\n"
                    "in einen gemeinsamen 2-von-2 Multisig Output. Beide müssen unterschreiben,\n"
                    "um die Coins zu bewegen. Das ist die 'Funding Transaction' eines Kanals.\n\n"
                    "WIE FUNKTIONIERT EIN LIGHTNING-KANAL?\n"
                    "• Funding TX: Coins werden in den 2-von-2 Multisig gesperrt\n"
                    "• Off-chain: Die Parteien tauschen signierte 'Commitment TXs' aus\n"
                    "• Closing TX: Der Kanal wird geschlossen, Coins werden on-chain verteilt\n\n"
                    "HINWEIS: Nicht jedes 2-von-2 Multisig ist Lightning – es könnte auch\n"
                    "ein normaler 2-von-2 Sicherheits-Setup sein."
                ),
            }

    # ── HTLC (Hash Time-Locked Contract) ──
    if has_if and has_else and has_endif and has_hash160 and has_equalverify:
        if has_cltv or has_csv:
            return {
                "type": "htlc",
                "label": "HTLC (Hash Time-Locked Contract)",
                "detail": (
                    "Dieses Script enthält die typischen Elemente eines HTLC:\n"
                    "OP_IF/ELSE/ENDIF (bedingte Ausführung), OP_HASH160 + OP_EQUALVERIFY\n"
                    "(Hash-Prüfung), und einen Timelock (OP_CHECKLOCKTIMEVERIFY oder\n"
                    "OP_CHECKSEQUENCEVERIFY).\n\n"
                    "WAS IST EIN HTLC?\n"
                    "Ein Smart Contract mit zwei Ausgabepfaden:\n"
                    "• PFAD 1 (Hash-Lock): Wer das Geheimnis (Preimage) kennt, kann sofort\n"
                    "  ausgeben. Dazu muss er einen Wert liefern, dessen Hash mit dem im\n"
                    "  Script hinterlegten Hash übereinstimmt.\n"
                    "• PFAD 2 (Time-Lock): Nach Ablauf einer Frist kann der Absender die\n"
                    "  Coins zurückholen, falls der Empfänger nicht reagiert hat.\n\n"
                    "EINSATZ:\n"
                    "• Lightning Network: Jede Lightning-Zahlung nutzt HTLCs\n"
                    "• Atomic Swaps: Tausch zwischen verschiedenen Blockchains\n"
                    "• Escrow: Bedingte Zahlungen mit Zeitlimit"
                ),
            }

    # ── Lightning Commitment TX (CSV + IF/ELSE + CHECKSIG) ──
    if has_if and has_else and has_endif and has_csv and has_checksig and has_drop:
        return {
            "type": "lightning_commitment",
            "label": "Lightning Commitment TX (wahrscheinlich)",
            "detail": (
                "Dieses Script enthält OP_IF/ELSE mit OP_CHECKSEQUENCEVERIFY und\n"
                "OP_CHECKSIG – das typische Muster einer Lightning Commitment TX.\n\n"
                "WAS IST DAS?\n"
                "Eine Commitment TX repräsentiert den aktuellen Stand eines Lightning-\n"
                "Kanals. Jede Seite hat eine eigene Version. Wenn der Kanal geschlossen\n"
                "wird, wird eine davon auf die Blockchain geschrieben.\n\n"
                "DIE ZWEI PFADE:\n"
                "• SOFORT (Revocation): Wenn die andere Seite betrügt (eine alte Version\n"
                "  sendet), kann man mit dem Revocation Key die Coins sofort beanspruchen.\n"
                "• VERZÖGERT (Timelock): Die eigenen Coins können erst nach einer Wartezeit\n"
                "  (z.B. 144 Blöcke ≈ 24h) abgeholt werden. Das gibt der anderen Seite\n"
                "  Zeit, Betrug zu erkennen."
            ),
        }

    # ── Einfacher CSV-Timelock (kein IF/ELSE) ──
    if has_csv and has_checksig and not has_if:
        return {
            "type": "csv_timelock",
            "label": "Relativer Timelock (CSV)",
            "detail": (
                "Dieses Script enthält OP_CHECKSEQUENCEVERIFY – einen relativen Timelock.\n"
                "Die Coins können erst nach einer bestimmten Wartezeit (Blöcke oder Zeit)\n"
                "nach Bestätigung der Funding-TX ausgegeben werden.\n\n"
                "EINSATZ: Lightning Anchor Outputs, Vault-Konstrukte, Erbschafts-Scripts."
            ),
        }

    # ── Einfacher CLTV-Timelock (kein IF/ELSE) ──
    if has_cltv and has_checksig and not has_if:
        return {
            "type": "cltv_timelock",
            "label": "Absoluter Timelock (CLTV)",
            "detail": (
                "Dieses Script enthält OP_CHECKLOCKTIMEVERIFY – einen absoluten Timelock.\n"
                "Die Coins können erst ab einem bestimmten Block oder Zeitpunkt\n"
                "ausgegeben werden.\n\n"
                "EINSATZ: Zeitgesperrte Verträge, HTLC-Timeout-Pfade, Vesting-Schedules."
            ),
        }

    return None


# =====================================================================
# Section 15d – Quantum Computer Risk Analysis
#
# Verschiedene Bitcoin-Adress-Typen sind unterschiedlich anfällig
# für Angriffe mit Quantencomputern:
#
# GEFÄHRDET: Adressen deren Public Key offen liegt
#   - P2PK: Public Key steht direkt im Output-Script
#   - P2PKH/P2SH nach dem Ausgeben: Public Key liegt im ScriptSig
#   - Wiederverwendete Adressen: Key war schon mal sichtbar
#
# GESCHÜTZT (solange nicht ausgegeben):
#   - P2PKH/P2WPKH/P2WSH: Nur der Hash ist sichtbar
#   - P2TR: Nur der Tweaked Public Key (aber x-only, 32 Bytes)
#
# Ein Quantencomputer könnte mit Shor's Algorithmus aus einem
# Public Key den Private Key berechnen. Aber: Er kann NICHT
# aus einem Hash (HASH160/SHA256) den Public Key berechnen.
# =====================================================================

def analyze_quantum_risk(
    inputs: List[TxInput],
    outputs: List[TxOutput],
    witness: List[List[WitnessItem]],
    prevout_type_map: Dict[int, str],
    explorer_json: Optional[Dict[str, Any]],
) -> List[Finding]:
    """
    Analysiert die Quantencomputer-Anfälligkeit der TX.
    """
    findings: list[Finding] = []

    # ── Output-Analyse: Sind die Coins quantensicher gespeichert? ──
    for out in outputs:
        stype = out.script_type_guess
        loc = f"output[{out.index}]"

        if stype == "p2pk":
            findings.append(Finding("MEDIUM", "quantum", loc,
                f"⚛ Quantenrisiko HOCH: P2PK Output ({btc_from_sats(out.value_sats)} BTC)",
                (
                    "Der Public Key liegt OFFEN im Output-Script. Ein Quantencomputer mit\n"
                    "genügend Qubits könnte daraus den Private Key berechnen (Shor's Algorithmus).\n\n"
                    "WARUM IST P2PK BESONDERS GEFÄHRDET?\n"
                    "• Der Public Key ist sofort sichtbar – nicht erst beim Ausgeben\n"
                    "• Ein Angreifer hat unbegrenzt Zeit für den Angriff\n"
                    "• Betrifft vor allem Satoshis frühe Coins (~1.1 Mio BTC in P2PK)\n\n"
                    "AKTUELLER STAND:\n"
                    "Heutige Quantencomputer haben ~1.000-1.500 Qubits.\n"
                    "Für ECDSA-Angriff werden geschätzt 2.500-10.000 logische Qubits benötigt\n"
                    "(mit Fehlerkorrektur: Millionen physische Qubits).\n"
                    "Zeitrahmen: frühestens 2030-2040, wahrscheinlicher nach 2040.\n\n"
                    "EMPFEHLUNG: Coins von P2PK-Adressen auf SegWit/Taproot umziehen.\n"
                    "Beim Umziehen wird der Public Key zwar kurz sichtbar (im ScriptSig),\n"
                    "aber die neuen Coins liegen dann hinter einem Hash."
                ),
                code="QUANTUM_RISK_P2PK"))

        elif stype in ("p2pkh", "v0_p2wpkh"):
            findings.append(Finding("INFO", "quantum", loc,
                f"⚛ Quantenrisiko NIEDRIG: {stype} Output (Public Key ist gehasht)",
                (
                    "Der Public Key ist NICHT sichtbar – nur sein Hash (HASH160) steht\n"
                    "im Output. Ein Quantencomputer müsste zuerst den Hash umkehren\n"
                    "(Grover's Algorithmus), was deutlich schwieriger ist als Shor's.\n\n"
                    "ABER ACHTUNG:\n"
                    "• Sobald diese Coins AUSGEGEBEN werden, liegt der Public Key im\n"
                    "  ScriptSig/Witness offen. Ab dann ist die Adresse nicht mehr geschützt.\n"
                    "• Bei Adress-Wiederverwendung: Wenn die Adresse schon einmal als Input\n"
                    "  verwendet wurde, ist der Key bereits exponiert.\n\n"
                    "FAZIT: Sicher, solange die Adresse nur empfängt und nie sendet.\n"
                    "Nach dem Senden → nie wieder dieselbe Adresse verwenden!"
                ),
                code="QUANTUM_SAFE_HASHED"))

        elif stype == "v1_p2tr":
            findings.append(Finding("INFO", "quantum", loc,
                f"⚛ Quantenrisiko MITTEL: Taproot P2TR Output",
                (
                    "Bei Taproot steht ein 32-Byte 'Tweaked Public Key' im Output.\n"
                    "Das ist ein Public Key (x-Koordinate only), KEIN Hash.\n\n"
                    "BEDEUTUNG:\n"
                    "• Theoretisch ist der Public Key sichtbar → Shor's anwendbar\n"
                    "• ABER: Der Tweaked Key enthält einen Taproot-Commitment, der den\n"
                    "  Angriff leicht verkompliziert (nicht fundamental, aber relevant)\n\n"
                    "DISKUSSION IN DER COMMUNITY:\n"
                    "Taproot war kontrovers, weil es von Hash-geschützten Keys (P2WPKH)\n"
                    "zurück zu sichtbaren Keys geht. Die Argumente dafür:\n"
                    "• Wenn Quantencomputer ECDSA brechen, ist Bitcoin ohnehin in einer\n"
                    "  Krise – dann braucht es ein Protokoll-Upgrade für alle Typen\n"
                    "• Die Privacy- und Effizienzvorteile von Taproot überwiegen\n"
                    "• Es gibt genug Vorlaufzeit für einen Wechsel zu post-quantum Crypto"
                ),
                code="QUANTUM_RISK_TAPROOT"))

    # ── Input-Analyse: Ist der Public Key jetzt exponiert? ──
    exposed_keys: list[str] = []
    for inp in inputs:
        # ScriptSig-Pushes prüfen
        if inp.script_sig_hex:
            for push in extract_pushes_from_script(bytes.fromhex(inp.script_sig_hex)):
                if _looks_like_pubkey(push):
                    exposed_keys.append(f"input[{inp.index}].scriptSig")
                    break
        # Witness prüfen
        if inp.index < len(witness):
            for w_item in witness[inp.index]:
                if w_item.hex:
                    w_blob = bytes.fromhex(w_item.hex)
                    if _looks_like_pubkey(w_blob):
                        exposed_keys.append(f"input[{inp.index}].witness")
                        break

    if exposed_keys:
        findings.append(Finding("INFO", "quantum", "tx",
            f"⚛ {len(exposed_keys)} Public Key(s) jetzt exponiert (durch diese TX)",
            (
                f"Positionen: {', '.join(exposed_keys)}\n\n"
                "Durch das Ausgeben dieser Inputs sind die Public Keys jetzt in der\n"
                "Blockchain sichtbar. Das bedeutet:\n\n"
                "• Die ABSENDER-Adressen sind ab jetzt theoretisch quantenangreifbar\n"
                "• Coins die NOCH auf diesen Adressen liegen, sollten umgezogen werden\n"
                "• Die bereits ausgegebenen Coins sind nicht betroffen (sie sind weg)\n\n"
                "WICHTIG: Das ist heute kein akutes Risiko. Quantencomputer die ECDSA\n"
                "brechen können, existieren noch nicht. Aber die Information ist jetzt\n"
                "dauerhaft in der Blockchain und kann nicht gelöscht werden."
            ),
            code="QUANTUM_KEYS_EXPOSED"))

    return findings


def _analyze_wallet_fingerprint(
    inputs: List[TxInput],
    outputs: List[TxOutput],
    witness: List[List[WitnessItem]],
    version: int,
    locktime: int,
    is_segwit: bool,
    prevout_type_map: Dict[int, str],
    explorer_json: Optional[Dict[str, Any]],
) -> List[Finding]:
    """
    Analysiert TX-Merkmale, die auf Wallet-Software, Privacy-Verhalten
    und Transaktions-Muster hindeuten.
    """
    findings: list[Finding] = []
    input_count = len(inputs)
    output_count = len(outputs)

    # ══════════════════════════════════════════════════════
    # 1. LOCKTIME-ANALYSE: Anti-Fee-Sniping
    # ══════════════════════════════════════════════════════
    # Bitcoin Core setzt seit ~0.11 den Locktime auf die aktuelle Block-Höhe
    # als Anti-Fee-Sniping-Maßnahme. Das ist ein starker Wallet-Indikator.
    if locktime > 0 and locktime < 500_000_000:
        # Locktime ist eine Block-Höhe
        has_non_final_seq = any(inp.sequence != 0xFFFFFFFF for inp in inputs)
        if has_non_final_seq:
            findings.append(Finding("INFO", "wallet", "tx",
                f"Anti-Fee-Sniping: Locktime auf Block-Höhe {locktime:,} gesetzt",
                (
                    "WAS IST DAS?\n"
                    "Die Wallet hat den Locktime auf die aktuelle (oder kürzliche) Block-Höhe "
                    "gesetzt. Das ist eine Anti-Fee-Sniping-Maßnahme.\n\n"
                    "WARUM?\n"
                    "Ohne Locktime könnte ein Miner alte Blöcke neu berechnen und dabei TX-Gebühren "
                    "aus neueren Blöcken 'stehlen' (Fee-Sniping). Mit Locktime auf der aktuellen "
                    "Höhe kann die TX nicht in ältere Blöcke eingefügt werden.\n\n"
                    "WALLET-HINWEIS:\n"
                    "Bitcoin Core (seit v0.11), Electrum, und die meisten modernen Wallets "
                    "setzen dies automatisch. Es ist ein Zeichen für eine gut konfigurierte Wallet."
                ),
                code="ANTI_FEE_SNIPING"))

    # ══════════════════════════════════════════════════════
    # 2. VERSION-ANALYSE
    # ══════════════════════════════════════════════════════
    if version == 2:
        findings.append(Finding("INFO", "wallet", "tx",
            "TX-Version 2 (BIP-68 fähig)",
            (
                "Version 2 aktiviert BIP-68 relative Timelocks. "
                "Die meisten modernen Wallets nutzen Version 2 standardmäßig. "
                "Version 1 ist älter und unterstützt keine relativen Timelocks."
            ),
            code="TX_VERSION_2"))
    elif version != 1:
        findings.append(Finding("MEDIUM", "wallet", "tx",
            f"Ungewöhnliche TX-Version: {version}",
            "Standard-Versionen sind 1 und 2. Andere Werte können auf "
            "experimentelle Software oder spezielle Protokolle hindeuten.",
            code="TX_VERSION_UNUSUAL"))

    # ══════════════════════════════════════════════════════
    # 3. INPUT-TYP-MISCHUNG
    # ══════════════════════════════════════════════════════
    input_types = set(prevout_type_map.values())
    input_types.discard("")
    if len(input_types) > 1:
        types_str = ", ".join(sorted(input_types))
        findings.append(Finding("INFO", "wallet", "tx",
            f"Gemischte Input-Typen: {types_str}",
            (
                "Diese TX kombiniert Inputs verschiedener Script-Typen "
                f"({types_str}). Das kann bedeuten:\n\n"
                "• WALLET-MIGRATION: Der Nutzer wechselt von einem alten zu einem neuen "
                "Adress-Format und konsolidiert UTXOs verschiedener Typen.\n"
                "• PRIVACY-REDUKTION: Gemischte Typen sind ein starkes Clustering-Signal – "
                "Analysefirmen können daraus schließen, dass alle Inputs zum selben Wallet gehören.\n"
                "• MULTI-WALLET: Seltener – verschiedene Wallets tragen zu einer TX bei (z.B. Coinjoin)."
            ),
            code="MIXED_INPUT_TYPES"))

    # ══════════════════════════════════════════════════════
    # 4. CHANGE-OUTPUT-ERKENNUNG
    # ══════════════════════════════════════════════════════
    if output_count == 2 and input_types:
        # Heuristik: Bei 2 Outputs ist einer oft die Zahlung, der andere Change
        out0_type = outputs[0].script_type_guess
        out1_type = outputs[1].script_type_guess

        # Heuristik 1: Change hat gleichen Typ wie Inputs
        primary_input_type = max(input_types, key=lambda t: sum(1 for v in prevout_type_map.values() if v == t))
        change_candidates: list[str] = []

        if out0_type == primary_input_type and out1_type != primary_input_type:
            change_candidates.append(f"Output #0 (gleicher Typ wie Inputs: {primary_input_type})")
        elif out1_type == primary_input_type and out0_type != primary_input_type:
            change_candidates.append(f"Output #1 (gleicher Typ wie Inputs: {primary_input_type})")

        # Heuristik 2: Runder Betrag = Zahlung, unrunder = Change
        v0_round = outputs[0].value_sats > 0 and outputs[0].value_sats % 1_000_000 == 0
        v1_round = outputs[1].value_sats > 0 and outputs[1].value_sats % 1_000_000 == 0
        if v0_round and not v1_round:
            change_candidates.append("Output #1 (unrunder Betrag → wahrscheinlich Change)")
        elif v1_round and not v0_round:
            change_candidates.append("Output #0 (unrunder Betrag → wahrscheinlich Change)")

        if change_candidates:
            findings.append(Finding("INFO", "privacy", "tx",
                "Change-Output-Heuristik",
                (
                    "Bei 2 Outputs kann man oft erraten, welcher das Wechselgeld ist:\n\n"
                    + "\n".join(f"  • {c}" for c in change_candidates) + "\n\n"
                    "WARUM IST DAS RELEVANT?\n"
                    "Wenn ein Beobachter den Change-Output identifizieren kann, weiß er:\n"
                    "• Welcher Betrag die eigentliche Zahlung war\n"
                    "• Wie viel der Absender noch besitzt (Change-Wert)\n"
                    "• Wohin er das Wechselgeld geschickt hat (nächste Transaktion trackbar)\n\n"
                    "GEGENMAÀNAHMEN:\n"
                    "• Gleiche Output-Typen verwenden (z.B. beide bc1q…)\n"
                    "• Beträge weniger rund machen\n"
                    "• Payjoin verwenden (Empfänger fügt eigenen Input hinzu)"
                ),
                code="CHANGE_OUTPUT_HEURISTIC"))

    # ══════════════════════════════════════════════════════
    # 5. SEQUENCE-MUSTER
    # ══════════════════════════════════════════════════════
    sequences = [inp.sequence for inp in inputs]
    unique_seqs = set(sequences)

    if unique_seqs == {0xFFFFFFFD}:
        findings.append(Finding("INFO", "wallet", "tx",
            "Alle Sequences = 0xFFFFFFFD",
            (
                "WALLET-HINWEIS: Sequence 0xFFFFFFFD (= 0xFFFFFFFF - 2) ist der "
                "Standard-Wert von Bitcoin Core wenn RBF aktiviert ist und "
                "Anti-Fee-Sniping (Locktime) genutzt wird.\n\n"
                "Das deutet auf Bitcoin Core, Electrum, oder eine davon abgeleitete "
                "Wallet-Software hin."
            ),
            code="SEQUENCE_BITCOIN_CORE_PATTERN"))
    elif unique_seqs == {0xFFFFFFFE}:
        findings.append(Finding("INFO", "wallet", "tx",
            "Alle Sequences = 0xFFFFFFFE",
            (
                "Sequence 0xFFFFFFFE aktiviert Locktime, signalisiert aber KEIN RBF. "
                "Einige Wallets (z.B. ältere Bitcoin Core Versionen ohne RBF) nutzen diesen Wert."
            ),
            code="SEQUENCE_NO_RBF_LOCKTIME"))
    elif unique_seqs == {0xFFFFFFFF}:
        # Alle final – kein RBF, kein Locktime
        pass  # Normaler Legacy-Fall
    elif len(unique_seqs) > 1:
        findings.append(Finding("INFO", "wallet", "tx",
            f"Unterschiedliche Sequence-Werte über Inputs hinweg ({len(unique_seqs)} verschiedene)",
            (
                "Normalerweise setzen Wallets alle Sequences auf den gleichen Wert. "
                "Unterschiedliche Werte können auf:\n"
                "• Manuelle TX-Konstruktion hindeuten\n"
                "• Verschiedene Wallets die Inputs beigesteuert haben (z.B. Coinjoin)\n"
                "• Relative Timelocks (BIP-68) auf einzelnen Inputs"
            ),
            code="MIXED_SEQUENCES"))

    # ══════════════════════════════════════════════════════
    # 6. OUTPUT-TYP-ANALYSE
    # ══════════════════════════════════════════════════════
    output_types = set(o.script_type_guess for o in outputs if o.script_type_guess != "op_return")
    if len(output_types) > 1 and output_count <= 5:
        types_str = ", ".join(sorted(output_types))
        findings.append(Finding("INFO", "privacy", "tx",
            f"Gemischte Output-Typen: {types_str}",
            (
                "Die Outputs verwenden verschiedene Script-Typen. "
                "Das erleichtert die Change-Erkennung: Der Output mit dem gleichen "
                "Typ wie die Inputs ist wahrscheinlich das Wechselgeld."
            ),
            code="MIXED_OUTPUT_TYPES"))

    # ══════════════════════════════════════════════════════
    # 7. CONSOLIDATION / BATCHING ERKENNUNG
    # ══════════════════════════════════════════════════════
    if input_count >= 5 and output_count == 1:
        findings.append(Finding("INFO", "wallet", "tx",
            f"UTXO-Konsolidierung: {input_count} Inputs → 1 Output",
            (
                "Viele Inputs werden zu einem einzigen Output zusammengeführt. "
                "Das ist typisch für:\n\n"
                "• UTXO-KONSOLIDIERUNG: Wallet räumt viele kleine UTXOs auf, "
                "um zukünftige Transaktionen günstiger zu machen.\n"
                "• EXCHANGE-WALLETS: Börsen konsolidieren regelmäßig Einzahlungs-UTXOs.\n"
                "• MINING-POOLS: Sammeln viele kleine Coinbase-Outputs."
            ),
            code="UTXO_CONSOLIDATION"))
    elif output_count >= 5 and input_count <= 2:
        findings.append(Finding("INFO", "wallet", "tx",
            f"Batch-Transaktion: {input_count} Input(s) → {output_count} Outputs",
            (
                "Wenige Inputs verteilen auf viele Outputs. Typisch für:\n\n"
                "• EXCHANGE-AUSZAHLUNGEN: Börsen bündeln viele Kundenabhebungen in einer TX.\n"
                "• PAYMENT-BATCHING: Unternehmen senden an viele Empfänger gleichzeitig.\n"
                "• LOHN-/DIVIDENDENAUSSCHÜTTUNGEN\n\n"
                "VORTEIL: Spart Gebühren, weil nur 1 TX statt vieler einzelner."
            ),
            code="BATCH_TRANSACTION"))

    # ══════════════════════════════════════════════════════
    # 8. NIEDRIGE WERT-OUTPUTS (Dust)
    # ══════════════════════════════════════════════════════
    for out in outputs:
        if 0 < out.value_sats < 546 and out.script_type_guess != "op_return":
            findings.append(Finding("MEDIUM", "wallet", f"output[{out.index}]",
                f"Dust-Output: {out.value_sats} sats (unter 546 sats Dust-Limit)",
                (
                    "Dieser Output liegt unter dem Standard-Dust-Limit von 546 Satoshi.\n\n"
                    "WARUM IST DAS PROBLEMATISCH?\n"
                    "• NICHT AUSGEBBAR: Die Gebühr zum Ausgeben dieses Outputs wäre höher "
                    "als sein Wert. Er bleibt als 'Staub' in der UTXO-Datenbank.\n"
                    "• UTXO-BLOAT: Jeder unausgebbare Output belastet dauerhaft die Blockchain-Nodes.\n"
                    "• DUST-ATTACK: Winzige Beträge werden absichtlich an Adressen gesendet, "
                    "um deren Transaktionsverhalten zu tracken. Wenn der Empfänger den Dust "
                    "mit anderen UTXOs ausgibt, verknüpft er seine Adressen.\n\n"
                    "EMPFEHLUNG: Dust-Outputs nicht ausgeben – das verknüpft Adressen."
                ),
                code="DUST_OUTPUT"))

    # ══════════════════════════════════════════════════════
    # 9. SEGWIT-NUTZUNG
    # ══════════════════════════════════════════════════════
    if not is_segwit and all(prevout_type_map.get(i, "") in ("p2pkh", "p2pk", "") for i in range(input_count)):
        findings.append(Finding("INFO", "wallet", "tx",
            "Reine Legacy-Transaktion (kein SegWit)",
            (
                "Diese TX nutzt ausschließlich Legacy-Formate (P2PKH/P2PK). "
                "Das deutet auf eine ältere Wallet-Software oder bewusste Entscheidung hin.\n\n"
                "SEIT WANN GIBT ES SEGWIT?\n"
                "SegWit wurde im August 2017 aktiviert. Transaktionen nach 2017 ohne SegWit "
                "zahlen ca. 30-40% mehr Gebühren als nötig.\n\n"
                "MÖGLICHE GRÜNDE:\n"
                "• Alte Wallet-Software (vor 2017)\n"
                "• Hardware-Wallet im Legacy-Modus\n"
                "• Absichtlich (manche Privacy-Tools nutzen bewusst P2PKH)"
            ),
            code="PURE_LEGACY_TX"))

    # ══════════════════════════════════════════════════════
    # 10. NONCE-REUSE HINWEIS
    # ══════════════════════════════════════════════════════
    # Prüfe ob mehrere DER-Signaturen den gleichen R-Wert haben (ECDSA Nonce-Reuse)
    r_values: Dict[str, list[str]] = {}
    for inp in inputs:
        for sig in inp.signatures:
            blob = bytes.fromhex(sig["push_hex"])
            if looks_like_der_signature_with_sighash(blob) and len(blob) > 6:
                try:
                    rlen = blob[3]
                    r_bytes = blob[4:4 + rlen]
                    r_hex = r_bytes.hex()
                    r_values.setdefault(r_hex, []).append(f"input[{inp.index}]")
                except (IndexError, ValueError):
                    pass
    for r_hex, locations in r_values.items():
        if len(locations) > 1:
            findings.append(Finding("CRITICAL", "sighash", ", ".join(locations),
                f"ECDSA Nonce-Reuse erkannt! R-Wert {r_hex[:16]}… in {len(locations)} Signaturen",
                (
                    "KRITISCHER SICHERHEITSFEHLER!\n\n"
                    "Mehrere Signaturen in dieser TX verwenden den gleichen R-Wert (ECDSA-Nonce). "
                    "Das bedeutet: der Private Key kann mathematisch berechnet werden!\n\n"
                    "WIE FUNKTIONIERT DER ANGRIFF?\n"
                    "ECDSA-Signaturen bestehen aus (r, s). Der R-Wert kommt von einer Zufallszahl k "
                    "(der Nonce). Wenn k wiederverwendet wird, gilt:\n"
                    "  privkey = (s1*z2 - s2*z1) / (s1 - s2)  (mod n)\n"
                    "wobei z1, z2 die signierten Nachrichten-Hashes sind.\n\n"
                    "AUSWIRKUNG: Jeder, der diese TX in der Blockchain sieht, kann den "
                    "Private Key berechnen und alle Coins dieser Adresse stehlen.\n\n"
                    "URSACHE: Fehlerhafte Zufallszahlengenerierung in der Wallet-Software. "
                    "Bekannte Fälle: Android SecureRandom Bug (2013), defekte Hardware-Wallets."
                ),
                code="ECDSA_NONCE_REUSE"))

    # ══════════════════════════════════════════════════════
    # 11. BEKANNTE ADRESSEN PRÜFEN
    # ══════════════════════════════════════════════════════
    checked_addrs: set[str] = set()

    def _make_addr_finding(entry: KnownAddressEntry, location: str) -> Finding:
        """Erzeugt ein Finding aus einem KnownAddressEntry mit korrekter Sprache."""
        cat_display = _ADDR_CATEGORY_DISPLAY.get(entry.category, ("#999", "?", entry.category))
        conf_text = _CONFIDENCE_LANGUAGE.get(entry.confidence, "Quelle unbekannt")
        sev = "CRITICAL" if entry.risk == "CRITICAL" else (
            "HIGH" if entry.risk == "HIGH" else (
            "MEDIUM" if entry.risk == "MEDIUM" else "INFO"))
        case_text = f"\nFall: {entry.case_name}" if entry.case_name else ""

        # Teaching Points, Instructor Notes, Source URL hinzufügen
        tc = _TEACHING_CASES.get(entry.address)
        teaching_text = ""
        if tc:
            parts_tc: list[str] = []
            if tc.get("teaching_points"):
                parts_tc.append("LERNPUNKTE:")
                parts_tc.extend(f"  • {tp}" for tp in tc["teaching_points"])
            if tc.get("instructor_note"):
                parts_tc.append(f"\nHINWEIS FÜR DOZENTEN: {tc['instructor_note']}")
            if tc.get("source_url"):
                parts_tc.append(f"\nQUELLE: {tc['source_url']}")
            if parts_tc:
                teaching_text = "\n\n" + "\n".join(parts_tc)

        return Finding(sev, "known_address", location,
            f"{cat_display[1]} {cat_display[2]}: {entry.label} ({entry.address[:20]}…)",
            (
                f"Adresse: {entry.address}\n"
                f"Kategorie: {cat_display[2]}\n"
                f"Label: {entry.label}{case_text}\n\n"
                f"{entry.description}\n\n"
                f"QUELLENANGABE:\n"
                f"  Quelle: {entry.source}\n"
                f"  Confidence: {conf_text}\n"
                f"  Trefferart: Exakter Adress-Match (kein Cluster-/Entity-Nachweis)\n\n"
                "WICHTIG:\n"
                "  • Adress-Match ≠ Wallet-/Entity-Attribution\n"
                "  • Community-Meldung ≠ offizieller Beweis\n"
                "  • Kein Treffer ≠ saubere Adresse"
                f"{teaching_text}"
            ),
            code=f"KNOWN_ADDR_{entry.category.upper()}")

    # Output-Adressen prüfen
    for out in outputs:
        if out.address and out.address not in checked_addrs:
            checked_addrs.add(out.address)
            entry = lookup_known_address(out.address)
            if entry:
                findings.append(_make_addr_finding(entry, f"output[{out.index}]"))

    # Input-Adressen prüfen (aus Explorer-JSON)
    if explorer_json:
        for vin_idx, vin_entry in enumerate(explorer_json.get("vin", [])):
            pv = vin_entry.get("prevout", {})
            if pv:
                addr = pv.get("scriptpubkey_address", "")
                if addr and addr not in checked_addrs:
                    checked_addrs.add(addr)
                    entry = lookup_known_address(addr)
                    if entry:
                        findings.append(_make_addr_finding(entry, f"input[{vin_idx}]"))

    # ══════════════════════════════════════════════════════
    # 12. ABSENDER-PROFIL: Was kann man über den Absender ableiten?
    # ══════════════════════════════════════════════════════
    profile_lines: list[str] = []
    profile_lines.append("WAS STEHT IN DER TRANSAKTION (on-chain)?")
    profile_lines.append("")

    # Wallet-Software Hinweise
    wallet_hints: list[str] = []
    if locktime > 0 and locktime < 500_000_000 and any(inp.sequence != 0xFFFFFFFF for inp in inputs):
        wallet_hints.append("Anti-Fee-Sniping aktiv → Bitcoin Core, Electrum, oder moderne Wallet")
    if all(inp.sequence == 0xFFFFFFFD for inp in inputs):
        wallet_hints.append("Sequence 0xFFFFFFFD → Bitcoin Core / Electrum mit RBF")
    elif all(inp.sequence == 0xFFFFFFFE for inp in inputs):
        wallet_hints.append("Sequence 0xFFFFFFFE → Ältere Wallet ohne RBF")
    elif all(inp.sequence == 0xFFFFFFFF for inp in inputs):
        wallet_hints.append("Sequence final → Sehr alte Wallet oder manuelle TX-Konstruktion")
    if version == 2:
        wallet_hints.append("TX-Version 2 → Moderne Wallet (nach ~2016)")
    elif version == 1:
        wallet_hints.append("TX-Version 1 → Ältere Wallet oder bewusste Wahl")
    if is_segwit:
        if any(prevout_type_map.get(i) == "v1_p2tr" for i in range(input_count)):
            wallet_hints.append("Taproot-Inputs → Sehr moderne Wallet (nach Nov. 2021)")
        elif any(prevout_type_map.get(i) in ("v0_p2wpkh", "v0_p2wsh") for i in range(input_count)):
            wallet_hints.append("Native SegWit → Moderne Wallet (nach Aug. 2017)")

    # Nutzer-Profil
    user_hints: list[str] = []
    if input_count >= 5 and output_count == 1:
        user_hints.append("UTXO-Konsolidierung → wahrscheinlich Exchange, Mining-Pool, oder erfahrener Nutzer")
    elif output_count >= 5:
        user_hints.append("Batch-TX → wahrscheinlich Exchange, Zahlungsdienstleister, oder Unternehmen")
    total_val = sum(o.value_sats for o in outputs)
    if total_val > 100_000_000_000:  # > 1000 BTC
        user_hints.append(f"Sehr hoher Wert ({btc_from_sats(total_val)} BTC) → Institutioneller Akteur, Whale, oder Exchange")
    elif total_val > 10_000_000_000:  # > 100 BTC
        user_hints.append(f"Hoher Wert ({btc_from_sats(total_val)} BTC) → Vermögender Nutzer oder Geschäftstransaktion")

    # Zeitzone-Hinweis aus Block-Time
    time_hint = ""
    if explorer_json:
        bt = explorer_json.get("status", {}).get("block_time")
        if bt:
            dt = datetime.fromtimestamp(bt, tz=timezone.utc)
            hour_utc = dt.hour
            # Grobe Zeitzonen-Heuristik basierend auf Aktivitätszeit
            if 6 <= hour_utc <= 22:
                time_hint = f"Block-Zeit: {dt.strftime('%H:%M')} UTC – Aktivität passt zu UTC-nahen Zeitzonen (Europa, Afrika)"
            elif 14 <= hour_utc or hour_utc <= 6:
                time_hint = f"Block-Zeit: {dt.strftime('%H:%M')} UTC – Aktivität passt zu amerikanischen Zeitzonen (UTC-5 bis UTC-8)"

    # OP_RETURN Inhalte
    opreturn_hints: list[str] = []
    for out in outputs:
        if out.op_return_data:
            opreturn_hints.append(f"OP_RETURN Text: '{out.op_return_data}' – kann Absender-Hinweise enthalten")
        if out.op_return_hex:
            hex_data = out.op_return_hex
            # Bekannte Protokoll-Präfixe
            if hex_data.startswith("6f6d6e69"):  # "omni"
                opreturn_hints.append("Omni Layer Protokoll erkannt (z.B. Tether/USDT)")
            elif hex_data.startswith("0x"):
                opreturn_hints.append("Möglicher Smart-Contract-Verweis")

    # Zusammenbauen
    profile_lines.append("• WALLET-SOFTWARE:")
    for h in (wallet_hints or ["  Keine eindeutigen Hinweise"]):
        profile_lines.append(f"  → {h}")
    profile_lines.append("")
    profile_lines.append("• NUTZER-PROFIL:")
    for h in (user_hints or ["  Keine eindeutigen Hinweise"]):
        profile_lines.append(f"  → {h}")
    if time_hint:
        profile_lines.append("")
        profile_lines.append(f"• ZEITZONE (sehr grobe Heuristik):")
        profile_lines.append(f"  → {time_hint}")
        profile_lines.append(f"  ⚠ ACHTUNG: Die Block-Zeit ist die Zeit des Miners, NICHT des Absenders.")
        profile_lines.append(f"    Die TX wurde Minuten/Stunden vorher gesendet. Dieser Hinweis ist sehr ungenau.")
    if opreturn_hints:
        profile_lines.append("")
        profile_lines.append("• OP_RETURN DATEN:")
        for h in opreturn_hints:
            profile_lines.append(f"  → {h}")

    profile_lines.append("")
    profile_lines.append("WAS STEHT NICHT IN DER TRANSAKTION?")
    profile_lines.append("")
    profile_lines.append("• IP-ADRESSE: Steht NICHT in der Blockchain. Die IP wird nur beim Senden")
    profile_lines.append("  ins Netzwerk kurzzeitig sichtbar. Wer einen Full Node betreibt, kann die")
    profile_lines.append("  IP des ersten Nodes sehen, der die TX weiterleitet – aber das ist oft ein")
    profile_lines.append("  Relay, nicht der Absender. Tor/VPN verbergen die IP komplett.")
    profile_lines.append("")
    profile_lines.append("• NAME / IDENTITÄT: Bitcoin ist pseudonym, nicht anonym. Die Adresse ist ein")
    profile_lines.append("  Pseudonym. Verknüpfung mit realer Identität ist möglich durch:")
    profile_lines.append("  → Exchange-KYC (Börse kennt den Kunden zu einer Einzahlungsadresse)")
    profile_lines.append("  → Adress-Veröffentlichung (z.B. auf einer Webseite, in sozialen Medien)")
    profile_lines.append("  → Blockchain-Analyse (Chainalysis, Elliptic verfolgen Transaktionsketten)")
    profile_lines.append("  → Intersection-Angriffe (Zeitpunkt + Betrag + bekannter Kontext)")
    profile_lines.append("")
    profile_lines.append("• LAND / STANDORT: Nicht direkt ableitbar. Indirekte Hinweise:")
    profile_lines.append("  → Verwendete Börse (viele sind länderspezifisch)")
    profile_lines.append("  → Sprache in OP_RETURN-Daten")
    profile_lines.append("  → Zeitpunkt der TX (grober Zeitzonen-Hinweis, sehr ungenau)")
    profile_lines.append("  → Gesetzliche Muster (z.B. bestimmte Beträge durch lokale Vorschriften)")
    profile_lines.append("")
    profile_lines.append("• GERÄT / BETRIEBSSYSTEM: Nicht in der TX enthalten.")
    profile_lines.append("  Nur die Wallet-Software hinterlässt indirekte Spuren (siehe oben).")

    findings.append(Finding("INFO", "profiling", "tx",
        "Absender-Profil & OSINT-Analyse",
        "\n".join(profile_lines),
        code="SENDER_PROFILE"))

    return findings


def parse_transaction(raw_hex: str, explorer_json: Optional[Dict[str, Any]] = None) -> DecodedTransaction:
    """
    Dekodiert eine rohe Bitcoin-Transaktion (Hex-String) in ein DecodedTransaction-Objekt.

    Ablauf:
      1. Version lesen (4 Bytes)
      2. SegWit-Marker erkennen (0x00 0x01)
      3. Inputs lesen (prev_txid, prev_vout, scriptSig, sequence)
      4. Outputs lesen (value, scriptPubKey) + Adress-Ableitung
      5. Witness-Daten lesen (nur bei SegWit)
      6. Locktime lesen (4 Bytes)
      7. TXID/WTXID berechnen, Größenmetriken, Analyse
    """
    raw_hex = "".join(raw_hex.strip().split()).lower()
    raw = bytes.fromhex(raw_hex)
    r = Reader(raw)

    version_bytes = r.read(4)
    version = int.from_bytes(version_bytes, "little", signed=True)

    marker = None
    flag = None
    is_segwit = False

    start_after_version = r.pos
    possible_marker = r.read_u8()

    if possible_marker == 0x00:
        possible_flag = r.read_u8()
        if possible_flag != 0x00:
            is_segwit = True
            marker = possible_marker
            flag = possible_flag
        else:
            raise ValueError("Invalid transaction: marker=0 and flag=0")
    else:
        r.pos = start_after_version

    input_count = r.read_varint()

    inputs_tmp: list[dict] = []
    for idx in range(input_count):
        prev_hash_le = r.read(32)
        prev_txid = prev_hash_le[::-1].hex()
        prev_vout = r.read_u32_le()
        script_len = r.read_varint()
        script_sig = r.read(script_len)
        sequence = r.read_u32_le()
        inputs_tmp.append({
            "index": idx,
            "prev_txid": prev_txid,
            "prev_vout": prev_vout,
            "script_sig": script_sig,
            "sequence": sequence,
        })

    output_count = r.read_varint()

    outputs: list[TxOutput] = []
    total_output_value = 0
    for idx in range(output_count):
        value = r.read_u64_le()
        pk_len = r.read_varint()
        script_pubkey = r.read(pk_len)
        total_output_value += value

        stype = guess_script_type(script_pubkey)
        address = derive_address_from_script(script_pubkey)

        op_return_text = None
        op_return_hex_data = None
        if stype == "op_return":
            op_return_text, op_return_hex_data = decode_op_return(script_pubkey)

        # Try multisig on P2SH redeem scripts or raw output scripts
        ms_info = detect_multisig(script_pubkey)

        outputs.append(TxOutput(
            index=idx,
            value_sats=value,
            value_btc=btc_from_sats(value),
            script_pubkey_hex=script_pubkey.hex(),
            script_pubkey_asm=decode_script_asm(script_pubkey),
            script_type_guess=stype,
            address=address,
            op_return_data=op_return_text,
            op_return_hex=op_return_hex_data,
            multisig_info=ms_info,
        ))

    # ── Prevout-Typ-Map aus Explorer-JSON aufbauen ──
    # Wird für kontextabhängige Taproot-Signaturerkennung benötigt.
    prevout_type_map: Dict[int, str] = {}
    if explorer_json:
        for vin_idx, vin_entry in enumerate(explorer_json.get("vin", [])):
            pv = vin_entry.get("prevout")
            if pv:
                prevout_type_map[vin_idx] = pv.get("scriptpubkey_type", "")

    witness: List[List[WitnessItem]] = []
    if is_segwit:
        for inp in inputs_tmp:
            item_count = r.read_varint()
            raw_items: list[tuple[int, bytes]] = []
            for item_idx in range(item_count):
                size = r.read_varint()
                item_data = r.read(size)
                raw_items.append((size, item_data))

            items: list[WitnessItem] = []
            prevout_type = prevout_type_map.get(inp["index"], "")

            for item_idx, (size, item_data) in enumerate(raw_items):
                # Taproot Key-Path: Prevout = v1_p2tr, genau 1 Witness-Element, 64/65 Bytes
                is_taproot_kp = (
                    prevout_type == "v1_p2tr"
                    and len(raw_items) == 1
                    and size in (64, 65)
                )
                hint = signature_hint(
                    item_data, inp["index"], output_count,
                    is_taproot_key_path=is_taproot_kp,
                )
                items.append(WitnessItem(
                    input_index=inp["index"], item_index=item_idx,
                    size=size, hex=item_data.hex(), signature_hint=hint,
                ))
            witness.append(items)
    else:
        witness = [[] for _ in inputs_tmp]

    locktime_bytes = r.read(4)
    locktime = int.from_bytes(locktime_bytes, "little", signed=False)

    if r.remaining() != 0:
        raise ValueError(f"Unexpected trailing bytes: {r.remaining()}")

    # Build stripped (non-witness) serialization
    stripped = bytearray()
    stripped += version_bytes
    stripped += serialize_varint(input_count)
    for inp in inputs_tmp:
        stripped += bytes.fromhex(inp["prev_txid"])[::-1]
        stripped += inp["prev_vout"].to_bytes(4, "little")
        stripped += serialize_varint(len(inp["script_sig"]))
        stripped += inp["script_sig"]
        stripped += inp["sequence"].to_bytes(4, "little")
    stripped += serialize_varint(output_count)
    for out in outputs:
        spk = bytes.fromhex(out.script_pubkey_hex)
        stripped += out.value_sats.to_bytes(8, "little")
        stripped += serialize_varint(len(spk))
        stripped += spk
    stripped += locktime_bytes

    # Build inputs with analysis
    inputs: list[TxInput] = []
    for inp in inputs_tmp:
        pushes = extract_pushes_from_script(inp["script_sig"])
        sigs = []
        for p in pushes:
            hint = signature_hint(p, inp["index"], output_count)
            if hint:
                sigs.append({"source": "scriptSig_push", "push_hex": p.hex(), "hint": hint})

        is_coinbase = (inp["prev_txid"] == "0" * 64 and inp["prev_vout"] == 0xFFFFFFFF)
        seq_interp = interpret_sequence(inp["sequence"], version)

        # ── RedeemScript / WitnessScript Extraktion ──
        # Bei P2SH: letzter Push im ScriptSig ist das RedeemScript
        # Bei P2WSH: letztes Witness-Element ist das WitnessScript
        redeem_info: Optional[Dict[str, Any]] = None
        prevout_type = prevout_type_map.get(inp["index"], "")

        if prevout_type in ("p2sh", "p2sh-p2wpkh", "p2sh-p2wsh") and inp["script_sig"]:
            rs = extract_redeem_script_from_p2sh(inp["script_sig"])
            if rs:
                rs_type = guess_script_type(rs)
                rs_ms = detect_multisig(rs)
                redeem_info = {
                    "source": "p2sh_redeem_script",
                    "hex": rs.hex(),
                    "asm": decode_script_asm(rs),
                    "type": rs_type,
                    "multisig": rs_ms,
                }

        if prevout_type == "v0_p2wsh" and inp["index"] < len(witness):
            ws_items = witness[inp["index"]]
            ws = extract_witness_script_from_p2wsh(ws_items)
            if ws:
                ws_type = guess_script_type(ws)
                ws_ms = detect_multisig(ws)
                redeem_info = {
                    "source": "p2wsh_witness_script",
                    "hex": ws.hex(),
                    "asm": decode_script_asm(ws),
                    "type": ws_type,
                    "multisig": ws_ms,
                }

        inputs.append(TxInput(
            index=inp["index"],
            prev_txid=inp["prev_txid"],
            prev_vout=inp["prev_vout"],
            script_sig_hex=inp["script_sig"].hex(),
            script_sig_asm=decode_script_asm(inp["script_sig"]),
            sequence=inp["sequence"],
            sequence_hex=f"0x{inp['sequence']:08x}",
            signatures=sigs,
            sequence_interpretation=seq_interp,
            is_coinbase=is_coinbase,
            redeem_script_info=redeem_info,
        ))

    stripped_bytes = bytes(stripped)
    txid = txid_from_serialized(stripped_bytes)
    wtxid = txid_from_serialized(raw)

    stripped_size = len(stripped_bytes)
    total_size = len(raw)
    witness_size = total_size - stripped_size
    weight = stripped_size * 4 + witness_size
    vsize = (weight + 3) // 4

    lt_interp = interpret_locktime(locktime)

    # Fee from explorer
    fee_sats = None
    fee_rate = None
    total_input_value = None
    if explorer_json:
        fee_sats = explorer_json.get("fee")
        if fee_sats is not None and vsize > 0:
            fee_rate = round(fee_sats / vsize, 2)
        # Sum input values from explorer
        vin_list = explorer_json.get("vin", [])
        if vin_list:
            iv = 0
            all_have_value = True
            for v in vin_list:
                pv = v.get("prevout")
                if pv and pv.get("value") is not None:
                    iv += pv["value"]
                else:
                    all_have_value = False
            if all_have_value:
                total_input_value = iv

    # ── Zentrale Findings sammeln ──
    findings: list[Finding] = []

    # Fee-Findings
    if fee_sats is not None and fee_sats == 0:
        if any(inp.is_coinbase for inp in inputs):
            findings.append(Finding("INFO", "fee", "tx",
                "Coinbase-Transaktion (Miner-Belohnung)",
                (
                    "Dies ist eine Coinbase-Transaktion – die erste TX in jedem Block.\n\n"
                    "WAS IST DAS?\n"
                    "Coinbase-TXs werden vom Miner erstellt und erzeugen neue Bitcoins "
                    "als Block-Belohnung. Sie haben keinen echten Input (prev_txid = 00…00).\n\n"
                    "WARUM FEE = 0?\n"
                    "Coinbase-TXs haben keine normalen Inputs, also gibt es keine "
                    "'Summe der Inputs' aus der eine Gebühr berechnet werden könnte. "
                    "Stattdessen darf der Miner sich die Gebühren aller anderen "
                    "Transaktionen im Block zusätzlich zur Block-Belohnung zuschreiben.\n\n"
                    "BESONDERHEIT: Coinbase-Outputs haben eine Sperrfrist von 100 Blöcken "
                    "(~16.5 Stunden) und können erst danach ausgegeben werden."
                ),
                code="COINBASE_ZERO_FEE"))
        else:
            findings.append(Finding("INFO", "fee", "tx",
                "Gebühr = 0 Satoshi",
                (
                    "Diese Transaktion hat eine Gebühr von exakt 0 Satoshi.\n\n"
                    "WARUM GIBT ES DAS?\n"
                    "In den Anfangsjahren von Bitcoin (2009–2013) gab es kaum Konkurrenz "
                    "um Block-Platz. Miner nahmen auch gebührenfreie Transaktionen auf, "
                    "solange sie genügend 'Coin-Age-Priority' hatten (alte Coins mit "
                    "hohem Wert × Alter).\n\n"
                    "IST DAS HEUTE NOCH MÖGLICH?\n"
                    "Nein. Seit ~2016 ist der Mempool fast immer voll. Transaktionen mit "
                    "Fee = 0 werden von den meisten Nodes nicht weitergeleitet (unter "
                    "dem 'minimum relay fee' von typisch 1 sat/vB). Nur ein Miner, der "
                    "die TX direkt aufnimmt, könnte sie bestätigen.\n\n"
                    "KONTEXT: Diese TX stammt vermutlich aus einer frühen Epoche von Bitcoin."
                ),
                code="ZERO_FEE"))
    if fee_rate is not None and fee_rate > 500:
        fee_btc = btc_from_sats(fee_sats) if fee_sats else "?"
        findings.append(Finding("HIGH", "fee", "tx",
            f"Extrem hohe Fee-Rate: {fee_rate} sat/vB (Gebühr: {fee_sats} sats = {fee_btc} BTC)",
            (
                "Die Gebühr dieser Transaktion ist ungewöhnlich hoch.\n\n"
                "MÖGLICHE URSACHEN:\n"
                "• Fat-Finger-Fehler: Betrag und Gebühr wurden vertauscht. "
                "Klassisches Beispiel: 'Sende 0.001 BTC mit 1 BTC Gebühr'.\n"
                "• Fehlerhaftes Wallet: Die Fee-Schätzung der Software war falsch.\n"
                "• Zeitkritische Transaktion: Der Absender wollte garantierte "
                "Aufnahme im nächsten Block (z.B. bei einem Arbitrage-Trade).\n"
                "• Absichtliche Miner-Spende: Selten, aber manche Nutzer 'spenden' "
                "an Miner als Trinkgeld.\n\n"
                "KONTEXT: Normale Transaktionen kosten aktuell zwischen 1-100 sat/vB. "
                "Eine Fee-Rate über 500 sat/vB ist fast immer ein Fehler."
            ),
            code="EXTREME_FEE_RATE"))

    # SIGHASH-Findings aus Inputs – dedupliziert
    # Gleiche Meldung wird mit Zähler zusammengefasst statt N-fach wiederholt.
    _sighash_note_counts: Dict[str, list[str]] = {}  # note → [locations]
    for inp in inputs:
        for sig in inp.signatures:
            for note in sig["hint"].get("risk_notes", []):
                _sighash_note_counts.setdefault(note, []).append(f"input[{inp.index}].scriptSig")
    for i, ws_items in enumerate(witness):
        for item in ws_items:
            if item.signature_hint:
                for note in item.signature_hint.get("risk_notes", []):
                    _sighash_note_counts.setdefault(note, []).append(f"input[{i}].witness[{item.item_index}]")

    for note, locations in _sighash_note_counts.items():
        sev = "CRITICAL" if "CRITICAL" in note or "INVALID" in note else (
            "HIGH" if "WARNING" in note else "INFO")
        # Stabilen Code aus dem Noten-Text ableiten
        code = ""
        if "SIGHASH_SINGLE" in note and "Konstantwert" in note:
            code = "LEGACY_SIGHASH_SINGLE_BUG"
        elif "SIGHASH_SINGLE" in note and "Konsens-Fehler" in note:
            code = "TAPROOT_SIGHASH_SINGLE_INVALID"
        elif "SIGHASH_NONE" in note:
            code = "SIGHASH_NONE_NO_OUTPUTS"
        elif "ANYONECANPAY" in note:
            code = "ANYONECANPAY_SINGLE_INPUT"
        elif "OK" in note and "SIGHASH_SINGLE" in note:
            code = "SIGHASH_SINGLE_OK"
        elif "heuristisch" in note or "HINWEIS" in note:
            code = "SCHNORR_HEURISTIC_UNCERTAIN"
        if len(locations) == 1:
            findings.append(Finding(sev, "sighash", locations[0], note, code=code))
        else:
            findings.append(Finding(sev, "sighash",
                f"{locations[0]} (+{len(locations)-1} weitere)",
                f"{note} [{len(locations)}× in {', '.join(dict.fromkeys(locations))}]",
                code=code))

    # ── Script-Audit: alle Scripts auf Fehler prüfen ──
    script_findings = audit_scripts(inputs, outputs, witness, prevout_type_map)
    findings.extend(script_findings)

    # RBF-Finding
    rbf_inputs = [inp for inp in inputs if inp.sequence_interpretation.get("rbf_signal")]
    if rbf_inputs:
        findings.append(Finding("INFO", "timelock", "tx",
            f"RBF aktiv ({len(rbf_inputs)}/{input_count} Inputs)",
            (
                "Diese Transaktion signalisiert Replace-By-Fee (BIP-125).\n\n"
                "WAS BEDEUTET DAS?\n"
                "Solange die Transaktion unbestätigt im Mempool liegt, kann der Absender "
                "eine neue Version mit höherer Gebühr senden, die die alte ersetzt. "
                "Die alte Transaktion wird dann verworfen.\n\n"
                "WIE FUNKTIONIERT ES?\n"
                "Das Sequence-Feld mindestens eines Inputs ist < 0xFFFFFFFE. "
                "Das signalisiert Minern und Nodes: 'Ich erlaube Ersetzung'. "
                "Die Ersatz-TX muss eine strikt höhere Gebühr zahlen.\n\n"
                "WARUM IST DAS RELEVANT?\n"
                "• Für EMPFÄNGER: Eine unbestätigte RBF-Transaktion ist NICHT sicher! "
                "Der Absender könnte sie durch eine Version ersetzen, die an eine andere "
                "Adresse zahlt. Erst nach Bestätigung (≥1 Block) ist sie endgültig.\n"
                "• Für ABSENDER: Ermöglicht Fee-Bumping wenn die ursprüngliche Gebühr "
                "zu niedrig war und die TX im Mempool feststeckt.\n"
                "• Für HÄNDLER: Zahlungen mit RBF-Signal sollten erst nach mindestens "
                "1 Bestätigung als akzeptiert gelten.\n\n"
                "HINWEIS: Seit Bitcoin Core 28.0 (2024) gilt Full-RBF – alle Transaktionen "
                "können ersetzt werden, unabhängig vom Signal. Das Signal ist trotzdem "
                "relevant, weil ältere Nodes noch opt-in RBF verwenden."
            ),
            code="RBF_SIGNALED"))

    # Locktime-Warning
    if locktime > 0 and not any(inp.sequence_interpretation.get("locktime_enabled") for inp in inputs):
        findings.append(Finding("MEDIUM", "timelock", "tx",
            "Locktime gesetzt aber nicht erzwungen",
            (
                f"Locktime ist auf {locktime} gesetzt, wird aber IGNORIERT.\n\n"
                "WARUM?\n"
                "Locktime wird nur erzwungen, wenn mindestens ein Input eine "
                "Sequence-Nummer < 0xFFFFFFFF hat. In dieser Transaktion haben "
                "alle Inputs Sequence 0xFFFFFFFF (= 'final'), daher überspringen "
                "Nodes die Locktime-Prüfung komplett.\n\n"
                "WAS BEDEUTET DAS?\n"
                "Die Transaktion konnte sofort in einen Block aufgenommen werden, "
                "obwohl ein Locktime-Wert gesetzt ist. Das ist entweder Absicht "
                "(Locktime wird nur als Metadatum mitgeführt) oder ein Fehler "
                "in der Wallet-Software, die vergessen hat, die Sequences "
                "entsprechend zu setzen.\n\n"
                "KONTEXT: Manche Wallets setzen Locktime auf die aktuelle Block-Höhe "
                "als Anti-Fee-Sniping-Maßnahme, zusammen mit Sequence 0xFFFFFFFE. "
                "Sequence 0xFFFFFFFF deaktiviert diesen Schutz."
            ),
            code="LOCKTIME_NOT_ENFORCED"))

    # ── Privacy-Analyse ──
    out_addrs = [o.address for o in outputs if o.address]
    if explorer_json:
        in_addrs = []
        for vin in explorer_json.get("vin", []):
            pv = vin.get("prevout", {})
            if pv and pv.get("scriptpubkey_address"):
                in_addrs.append(pv["scriptpubkey_address"])
        overlap = set(in_addrs) & set(out_addrs)
        if overlap:
            addr_list = ", ".join(sorted(overlap)[:5])
            if len(overlap) > 5:
                addr_list += f" … (+{len(overlap)-5} weitere)"
            findings.append(Finding("LOW", "privacy", "tx",
                f"Adress-Wiederverwendung erkannt: {len(overlap)} Adresse(n)",
                (
                    f"Betroffene Adresse(n): {addr_list}\n\n"
                    "WARUM IST DAS PROBLEMATISCH?\n"
                    "Wenn eine Adresse sowohl als Input (Absender) als auch als Output (Empfänger) "
                    "in derselben Transaktion erscheint, kann ein Beobachter folgende Schlüsse ziehen:\n\n"
                    "1. CHANGE-OUTPUT IDENTIFIZIERUNG: Der Output an die wiederkehrende Adresse ist "
                    "sehr wahrscheinlich das Wechselgeld (Change). Damit weiß ein Beobachter exakt, "
                    "welcher Output die eigentliche Zahlung ist und welcher zurück an den Absender geht.\n\n"
                    "2. WALLET-CLUSTERING: Blockchain-Analysefirmen (z.B. Chainalysis, Elliptic) nutzen "
                    "Adress-Wiederverwendung als starkes Signal, um mehrere Transaktionen demselben "
                    "Wallet/Nutzer zuzuordnen. Jede weitere TX von/an diese Adresse wird verknüpft.\n\n"
                    "3. SALDOBERECHNUNG: Der Beobachter kennt den genauen Kontostand des Absenders "
                    "nach der Transaktion (= Change-Output-Wert + evtl. weitere UTXOs).\n\n"
                    "4. BEI P2PK/P2PKH: Der Public Key liegt nach dem Ausgeben offen im ScriptSig. "
                    "Bei Wiederverwendung derselben Adresse ist der Public Key dauerhaft exponiert – "
                    "theoretisch relevant falls in Zukunft Quantencomputer ECDSA brechen könnten.\n\n"
                    "EMPFEHLUNG: Für jede Transaktion eine neue Change-Adresse verwenden (Standard "
                    "bei modernen Wallets wie Bitcoin Core, Electrum, etc.)."
                ),
                code="ADDRESS_REUSE"))

        # Weitere Privacy-Checks
        # Runde Beträge als Zahlungs-Indikator
        for out in outputs:
            if out.value_sats > 0 and out.value_sats % 10_000_000 == 0 and out.value_sats != total_output_value:
                btc_val = btc_from_sats(out.value_sats)
                findings.append(Finding("INFO", "privacy", f"output[{out.index}]",
                    f"Runder Betrag: {btc_val} BTC",
                    (
                        "Runde BTC-Beträge (z.B. 0.1, 0.5, 1.0 BTC) deuten oft auf die "
                        "eigentliche Zahlung hin, während der unrunde Restbetrag das Wechselgeld ist. "
                        "Blockchain-Analysten nutzen dies als Heuristik zur Zahlungs-/Change-Unterscheidung."
                    ),
                    code="ROUND_AMOUNT_OUTPUT"))

    # ── Quantencomputer-Risikoanalyse ──
    quantum_findings = analyze_quantum_risk(inputs, outputs, witness, prevout_type_map, explorer_json)
    findings.extend(quantum_findings)

    # ── Wallet-Fingerprinting & TX-Profiling ──
    wallet_findings = _analyze_wallet_fingerprint(
        inputs, outputs, witness, version, locktime, is_segwit,
        prevout_type_map, explorer_json,
    )
    findings.extend(wallet_findings)

    return DecodedTransaction(
        txid=txid, wtxid=wtxid, version=version, locktime=locktime,
        is_segwit=is_segwit, marker=marker, flag=flag,
        input_count=input_count, output_count=output_count,
        inputs=inputs, outputs=outputs, witness=witness,
        raw_hex=raw.hex(), stripped_hex=stripped_bytes.hex(),
        size_bytes=total_size, stripped_size_bytes=stripped_size,
        weight=weight, vsize=vsize,
        locktime_interpretation=lt_interp,
        fee_sats=fee_sats, fee_rate_sat_vb=fee_rate,
        total_input_value=total_input_value,
        total_output_value=total_output_value,
        findings=findings,
    )


# =====================================================================
# Section 16 – Console pretty-printing
#
# Gibt die dekodierte Transaktion formatiert im Terminal aus.
# Enthält jetzt auch kontextuelle Erklärungen für ungewöhnliche Werte
# (z.B. Fee=0, P2PK-Scripttyp, SIGHASH-Risiken).
# =====================================================================

def print_human(tx: DecodedTransaction, explorer_json: Optional[Dict[str, Any]] = None,
                fee_estimates: Optional[Dict[str, Any]] = None) -> None:
    """Gibt eine menschenlesbare Analyse der Transaktion auf stdout aus."""
    print()
    print("=" * 100)
    print(f"BITCOIN RAW TRANSACTION INSPECTOR  v{VERSION}")
    print("=" * 100)

    print(f"txid                  : {tx.txid}")
    print(f"wtxid                 : {tx.wtxid}")
    print(f"version               : {tx.version}")
    lt = tx.locktime_interpretation
    print(f"locktime              : {tx.locktime}  →  {lt.get('meaning', '')}")
    print(f"segwit                : {tx.is_segwit}")
    if tx.is_segwit:
        print(f"marker/flag           : {tx.marker:#x}/{tx.flag:#x}")
    print(f"inputs                : {tx.input_count}")
    print(f"outputs               : {tx.output_count}")
    print(f"size                  : {tx.size_bytes} bytes")
    print(f"stripped size         : {tx.stripped_size_bytes} bytes")
    print(f"weight                : {tx.weight} WU")
    print(f"vsize                 : {tx.vsize} vB")

    if tx.fee_sats is not None:
        print(f"fee                   : {tx.fee_sats} sats ({btc_from_sats(tx.fee_sats)} BTC)")
        if tx.fee_rate_sat_vb is not None:
            cls = classify_fee_rate(tx.fee_rate_sat_vb)
            print(f"fee rate              : {tx.fee_rate_sat_vb} sat/vB  [{cls['label']}]")
        # Erklärung für Fee = 0 (z.B. bei frühen Satoshi-Transaktionen)
        if tx.fee_sats == 0:
            print(f"  ℹ  Gebühr = 0 ist bei frühen Bitcoin-Transaktionen normal.")
            print(f"     Vor ~2013 konnten Transaktionen ohne Gebühr bestätigt werden,")
            print(f"     da es kaum Konkurrenz um Block-Platz gab.")
        # Vergleich mit aktuellen Mempool-Fees (wenn verfügbar)
        if fee_estimates and tx.fee_rate_sat_vb is not None:
            cmp = compare_to_mempool_fees(tx.fee_rate_sat_vb, fee_estimates)
            print(f"  mempool-kontext      : {cmp}")

    if explorer_json:
        status = explorer_json.get("status", {})
        print()
        print("Explorer metadata")
        print("-" * 100)
        print(f"confirmed             : {status.get('confirmed')}")
        print(f"block_height          : {status.get('block_height')}")
        print(f"block_hash            : {status.get('block_hash')}")
        bt = status.get('block_time')
        print(f"block_time            : {bt}")
        if bt:
            # Unix-Timestamp in menschenlesbare UTC-Zeit konvertieren
            dt = datetime.fromtimestamp(bt, tz=timezone.utc)
            print(f"                        → {dt.strftime('%d.%m.%Y %H:%M:%S')} UTC")

    print()
    print("INPUTS")
    print("=" * 100)

    for inp in tx.inputs:
        print()
        print(f"Input #{inp.index}" + ("  [COINBASE]" if inp.is_coinbase else ""))
        print("-" * 100)
        print(f"prevout               : {inp.prev_txid}:{inp.prev_vout}")
        print(f"sequence              : {inp.sequence} ({inp.sequence_hex})")
        si = inp.sequence_interpretation
        for part in si.get("meaning_parts", []):
            print(f"  → {part}")
        print(f"scriptSig hex         : {inp.script_sig_hex if inp.script_sig_hex else '<empty>'}")
        print(f"scriptSig asm         : {inp.script_sig_asm if inp.script_sig_asm else '<empty>'}")
        # Semantische Annotation: was sind die Pushes wirklich?
        if inp.script_sig_hex:
            annotated = decode_script_annotated(bytes.fromhex(inp.script_sig_hex))
            if annotated != inp.script_sig_asm:
                print(f"scriptSig decoded     : {annotated}")

        if explorer_json and inp.index < len(explorer_json.get("vin", [])):
            vin = explorer_json["vin"][inp.index]
            prevout = vin.get("prevout")
            if prevout:
                addr = prevout.get("scriptpubkey_address", "?")
                val = prevout.get("value")
                print(f"  prevout address     : {addr}")
                # Bekannte Adresse?
                if addr and addr != "?":
                    addr_entry = lookup_known_address(addr)
                    if addr_entry:
                        a_disp = _ADDR_CATEGORY_DISPLAY.get(addr_entry.category, ("", "?", addr_entry.category))
                        a_conf = _CONFIDENCE_LANGUAGE.get(addr_entry.confidence, "")
                        print(f"    {a_disp[1]} BEKANNTE ADRESSE: {a_disp[2]} – {addr_entry.label}")
                        print(f"       {addr_entry.description}")
                        print(f"       Quelle: {addr_entry.source} | {a_conf}")
                if val is not None:
                    print(f"  prevout value       : {val} sats ({btc_from_sats(val)} BTC)")
                ptype = prevout.get('scriptpubkey_type', '')
                ptype_info = _SCRIPT_TYPE_INFO.get(ptype)
                if ptype_info:
                    print(f"  prevout type        : {ptype}  →  {ptype_info[1]}")
                    print(f"    ℹ  {ptype_info[2]}")
                else:
                    print(f"  prevout type        : {ptype}")

        # RedeemScript / WitnessScript Analyse
        if inp.redeem_script_info:
            rs = inp.redeem_script_info
            label = "RedeemScript" if "p2sh" in rs["source"] else "WitnessScript"
            print(f"  {label} type      : {rs['type']}")
            print(f"  {label} asm       : {rs['asm'][:120]}{'…' if len(rs['asm']) > 120 else ''}")
            if rs.get("multisig"):
                ms = rs["multisig"]
                print(f"  {label} multisig  : {ms['m']}-of-{ms['n']}")

        # ── Script-Erklärung ──
        # Bestimme äußeren und effektiven Prevout-Typ getrennt,
        # damit die Erklärung bei P2SH-wrapped SegWit beide Schichten zeigt.
        outer_prevout = ""
        effective_prevout = ""
        if explorer_json and inp.index < len(explorer_json.get("vin", [])):
            pv = explorer_json["vin"][inp.index].get("prevout", {})
            outer_prevout = pv.get("scriptpubkey_type", "") if pv else ""
            effective_prevout = outer_prevout

        # Nested-SegWit: effektiven inneren Typ verwenden, äußeren merken
        if inp.redeem_script_info and inp.redeem_script_info.get("type") in ("v0_p2wpkh", "v0_p2wsh"):
            effective_prevout = inp.redeem_script_info["type"]

        witness_for_explain = tx.witness[inp.index] if inp.index < len(tx.witness) else []
        explanation = explain_scriptsig(
            bytes.fromhex(inp.script_sig_hex) if inp.script_sig_hex else b"",
            effective_prevout,
            witness_for_explain if witness_for_explain else None,
            outer_prevout_type=outer_prevout,
            redeem_script_info=inp.redeem_script_info,
        )
        if explanation:
            print()
            for line in explanation:
                print(f"  {line}")

        if inp.signatures:
            print()
            print("scriptSig signatures  :")
            for s in inp.signatures:
                hint = s["hint"]
                sh = hint["sighash"]
                print(f"  format              : {hint['signature_format_guess']}")
                print(f"  size                : {hint['size']}")
                print(f"  sighash             : {sh['base']}")
                for note in hint.get("risk_notes", []):
                    print(f"    ⚠ {note}")
                # ── SIGHASH Coverage Map ──
                coverage = sighash_coverage_map(sh, inp.index, tx.input_count, tx.output_count)
                for cline in coverage:
                    print(f"    {cline}")

    print()
    print("OUTPUTS")
    print("=" * 100)

    for out in tx.outputs:
        print()
        print(f"Output #{out.index}")
        print("-" * 100)
        print(f"value_sats            : {out.value_sats}")
        print(f"value_btc             : {out.value_btc}")
        info = _SCRIPT_TYPE_INFO.get(out.script_type_guess)
        if info:
            print(f"script type           : {out.script_type_guess}  →  {info[1]}")
            print(f"  ℹ  {info[2]}")
        else:
            print(f"script type           : {out.script_type_guess}")
        if out.script_type_guess == "p2pk":
            print(f"     Die angezeigte Adresse ist die abgeleitete P2PKH-Adresse.")
        if out.address:
            print(f"address               : {out.address}")
            addr_entry = lookup_known_address(out.address)
            if addr_entry:
                a_disp = _ADDR_CATEGORY_DISPLAY.get(addr_entry.category, ("", "?", addr_entry.category))
                a_conf = _CONFIDENCE_LANGUAGE.get(addr_entry.confidence, "")
                print(f"  {a_disp[1]} BEKANNTE ADRESSE: {a_disp[2]} – {addr_entry.label}")
                print(f"     {addr_entry.description}")
                print(f"     Quelle: {addr_entry.source} | {a_conf}")
        print(f"scriptPubKey hex      : {out.script_pubkey_hex}")
        print(f"scriptPubKey asm      : {out.script_pubkey_asm}")
        annotated_spk = decode_script_annotated(bytes.fromhex(out.script_pubkey_hex), script_context=out.script_type_guess)
        if annotated_spk != out.script_pubkey_asm:
            print(f"scriptPubKey decoded  : {annotated_spk}")
        if out.op_return_data:
            print(f"OP_RETURN text        : {out.op_return_data}")
        if out.op_return_hex:
            print(f"OP_RETURN hex         : {out.op_return_hex}")
        if out.multisig_info:
            ms = out.multisig_info
            print(f"multisig              : {ms['m']}-of-{ms['n']}")

    print()
    print("WITNESS")
    print("=" * 100)

    if not tx.is_segwit:
        print("No witness data. This is a non-segwit transaction.")
    else:
        for input_items in tx.witness:
            if not input_items:
                continue
            print()
            print(f"Witness for input #{input_items[0].input_index}")
            print("-" * 100)
            for item in input_items:
                # Semantische Klassifikation des Witness-Elements
                classified = _classify_push(bytes.fromhex(item.hex)) if item.hex else "<empty>"
                print(f"item #{item.item_index}  →  {classified}")
                print(f"  size                : {item.size}")
                print(f"  hex                 : {item.hex if item.hex else '<empty>'}")
                if item.signature_hint:
                    hint = item.signature_hint
                    sh = hint["sighash"]
                    print(f"  signature guess     : {hint['signature_format_guess']}")
                    print(f"  sighash             : {sh['base']}")
                    for note in hint.get("risk_notes", []):
                        print(f"    ⚠ {note}")
                    # SIGHASH Coverage Map für Witness-Signaturen
                    coverage = sighash_coverage_map(sh, item.input_index, tx.input_count, tx.output_count)
                    for cline in coverage:
                        print(f"    {cline}")

    print()
    print("SIGHASH_SINGLE CHECK")
    print("=" * 100)
    any_single = False
    for inp in tx.inputs:
        for sig in inp.signatures:
            if sig["hint"]["sighash"]["is_single"]:
                any_single = True
                status_msg = "BUG CONDITION" if inp.index >= tx.output_count else "matching output exists"
                print(f"scriptSig input #{inp.index}: SIGHASH_SINGLE -> {status_msg}")
    for input_items in tx.witness:
        for item in input_items:
            if item.signature_hint and item.signature_hint["sighash"]["is_single"]:
                any_single = True
                status_msg = "missing output index" if item.input_index >= tx.output_count else "matching output exists"
                print(f"witness input #{item.input_index}, item #{item.item_index}: SIGHASH_SINGLE -> {status_msg}")
    if not any_single:
        print("No SIGHASH_SINGLE signatures detected by heuristic.")

    # ── Zentrale Findings ──
    # ── Trust-Grenze ──
    print()
    print("DATENQUELLEN")
    print("=" * 100)
    print("  LOKAL VERIFIZIERT:")
    print("    ✓ Raw-TX-Parsing (Inputs, Outputs, Scripts, Witness, Locktime)")
    print("    ✓ TXID/WTXID (SHA256d berechnet)")
    print("    ✓ Größe/Weight/vSize")
    print("    ✓ Script-Typ-Erkennung, Signatur-Analyse, Adress-Ableitung")
    if explorer_json:
        print("  EXPLORER-API (nicht lokal verifiziert):")
        print("    ⚠ Prevout-Werte, Prevout-Adressen, Prevout-Script-Typen")
        print("    ⚠ Gebühr (berechnet aus Prevout-Werten)")
        print("    ⚠ Bestätigungsstatus, Block-Höhe, Block-Hash")
    else:
        print("  EXPLORER-API: nicht verwendet (--no-explorer-json oder --rawhex)")

    if tx.findings:
        print()
        print("FINDINGS")
        print("=" * 100)
        severity_icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️"}
        for f in tx.findings:
            icon = severity_icons.get(f.severity, "?")
            print(f"  {icon} [{f.severity}] {f.message}")


def to_jsonable(tx: DecodedTransaction, explorer_json: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return {"decoded": asdict(tx), "explorer_json": explorer_json}


# =====================================================================
# Section 17 – HTML Report Generator
# =====================================================================

def _e(text: Any) -> str:
    """HTML-escape any value."""
    return html_mod.escape(str(text), quote=True)


_SCRIPT_TYPE_INFO: Dict[str, Tuple[str, str, str]] = {
    # stype → (color, badge_label, human_description)
    "p2pk": (
        "#CDDC39", "P2PK (Ur-Format)",
        "Pay-to-Public-Key – Satoshis Originalformat (2009). Der öffentliche Schlüssel "
        "steht direkt im Script. Wird heute nicht mehr verwendet."
    ),
    "p2pkh": (
        "#8BC34A", "Legacy P2PKH",
        "Pay-to-Public-Key-Hash – klassisches Bitcoin-Format. Adresse beginnt mit '1'. "
        "Sicher, aber zahlt höhere Gebühren als SegWit-Formate."
    ),
    "p2sh": (
        "#FFC107", "P2SH",
        "Pay-to-Script-Hash – flexibles Format für komplexe Scripts. Adresse beginnt mit '3'. "
        "Wird für Multisig-Wallets und als SegWit-Wrapper (P2SH-P2WPKH) verwendet."
    ),
    "v0_p2wpkh": (
        "#2196F3", "SegWit P2WPKH",
        "Pay-to-Witness-Public-Key-Hash – Native SegWit. Adresse beginnt mit 'bc1q'. "
        "Wie P2PKH, aber günstiger (~30-40% weniger Gebühren) durch den Witness-Discount."
    ),
    "v0_p2wsh": (
        "#3F51B5", "SegWit P2WSH",
        "Pay-to-Witness-Script-Hash – SegWit-Version von P2SH. Adresse beginnt mit 'bc1q' (lang). "
        "Für komplexe Scripts wie Multisig, Lightning Channels, HTLCs."
    ),
    "v1_p2tr": (
        "#9C27B0", "Taproot P2TR",
        "Pay-to-Taproot – neuestes Format (seit Nov. 2021). Adresse beginnt mit 'bc1p'. "
        "Nutzt Schnorr-Signaturen. Einfache Zahlungen und komplexe Smart Contracts "
        "sehen von außen identisch aus → beste Privatsphäre."
    ),
    "op_return": (
        "#607D8B", "OP_RETURN",
        "Daten-Output – nicht ausgebbar. Wird verwendet um beliebige Daten "
        "(Zeitstempel, Nachrichten, Protokoll-Metadaten) in der Blockchain zu verankern."
    ),
    "empty": ("#9E9E9E", "Leer", "Leeres Script – normalerweise ein Fehler."),
    "custom_or_unknown": ("#9E9E9E", "Unbekannt", "Nicht-standardisiertes Script-Muster."),
}


def _script_type_badge(stype: str) -> str:
    """Return an HTML badge for a script type."""
    info = _SCRIPT_TYPE_INFO.get(stype, ("#9E9E9E", stype, ""))
    color, label = info[0], info[1]
    return f'<span class="badge" style="background:{color}">{_e(label)}</span>'


def _script_type_badge_with_desc(stype: str) -> str:
    """Return an HTML badge WITH a human-readable description line below it."""
    info = _SCRIPT_TYPE_INFO.get(stype, ("#9E9E9E", stype, ""))
    color, label, desc = info[0], info[1], info[2] if len(info) > 2 else ""
    badge = f'<span class="badge" style="background:{color}">{_e(label)}</span>'
    if desc:
        badge += f'<div style="font-size:0.8em;color:var(--text-muted);margin-top:4px">{_e(desc)}</div>'
    return badge


def _sighash_badge(sighash: Dict[str, Any]) -> str:
    base = sighash.get("base", "")
    acp = sighash.get("anyonecanpay", False)
    if "ALL" in base or "DEFAULT" in base:
        color = "#4CAF50"
    elif "NONE" in base:
        color = "#FF9800"
    elif "SINGLE" in base:
        color = "#FF5722"
    else:
        color = "#9E9E9E"
    label = base
    if acp:
        label += " | ANYONECANPAY"
        color = "#F44336"
    return f'<span class="badge" style="background:{color}">{_e(label)}</span>'


def _info_icon(key: str) -> str:
    expl = EXPLANATIONS_DE.get(key)
    if not expl:
        return ""
    return (
        f'<span class="info-icon" onclick="toggleInfo(this)" '
        f'data-detail="{_e(expl["detail"])}" title="{_e(expl["kurz"])}">ℹ</span>'
    )


def _format_sats(sats: int) -> str:
    btc = btc_from_sats(sats)
    return f'{sats:,} sats <span class="btc-value">({btc} BTC)</span>'


def _truncate_hex(hex_str: str, max_len: int = 40) -> str:
    if len(hex_str) <= max_len:
        return hex_str
    return hex_str[:max_len // 2] + "…" + hex_str[-(max_len // 2):]


def _html_script_explanation(explanation_lines: List[str]) -> str:
    """Rendert die Script-Erklärung als HTML-Box."""
    if not explanation_lines:
        return ""
    inner = ""
    for line in explanation_lines:
        escaped = _e(line)
        # Farbcodierung für verschiedene Zeilentypen
        if line.strip().startswith("→"):
            inner += f'<div class="step-result">{escaped}</div>'
        elif "→" in line and line.strip()[0].isdigit():
            # Nummerierte Schritte: "  1. Push Signatur..."
            parts_split = escaped.split("→", 1)
            inner += f'<div class="step"><span class="step-op">{parts_split[0]}</span><span class="step-desc">→ {parts_split[1] if len(parts_split)>1 else ""}</span></div>'
        elif line.strip().startswith("•"):
            inner += f'<div class="step"><span class="step-desc">{escaped}</span></div>'
        else:
            inner += f'<div style="font-weight:bold;color:var(--accent);margin:4px 0">{escaped}</div>'
    return f"""
    <div class="collapsible-header" onclick="toggleCollapse(this)" style="font-size:0.8em;margin-top:8px">
        📖 Script-Ausführung erklärt
    </div>
    <div class="collapsible-content">
        <div class="script-explain">{inner}</div>
    </div>"""


def _html_coverage_map(sighash: Dict[str, Any], input_index: int,
                       input_count: int, output_count: int) -> str:
    """Rendert die SIGHASH Coverage Map als HTML-Box."""
    lines = sighash_coverage_map(sighash, input_index, input_count, output_count)
    if not lines:
        return ""
    inner = ""
    for line in lines:
        escaped = _e(line)
        if "✓" in line:
            inner += f'<div class="cov-line cov-yes">{escaped}</div>'
        elif "✗" in line:
            inner += f'<div class="cov-line cov-no">{escaped}</div>'
        elif "⚠" in line:
            inner += f'<div class="cov-line cov-warn">{escaped}</div>'
        else:
            inner += f'<div class="cov-line" style="font-weight:bold;color:var(--accent)">{escaped}</div>'
    return f'<div class="coverage-map">{inner}</div>'


def generate_html_report(tx: DecodedTransaction, explorer_json: Optional[Dict[str, Any]] = None) -> str:
    """Generate a self-contained interactive HTML report."""
    parts: list[str] = []

    # ---- HEAD ----
    parts.append(f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BTC TX Inspector – {_e(tx.txid[:16])}…</title>
<style>
:root {{
    --bg: #0f0f1a;
    --bg-card: #1a1a2e;
    --bg-card-alt: #16213e;
    --text: #e0e0e0;
    --text-muted: #8892a4;
    --accent: #F7931A;
    --accent-dim: #c47614;
    --border: #2a2a4a;
    --green: #4CAF50;
    --yellow: #FFC107;
    --orange: #FF9800;
    --red: #F44336;
    --blue: #2196F3;
    --purple: #9C27B0;
}}
body.light {{
    --bg: #f5f5f5;
    --bg-card: #ffffff;
    --bg-card-alt: #fafafa;
    --text: #1a1a1a;
    --text-muted: #666;
    --border: #ddd;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    min-height: 100vh;
}}
.container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}

/* Header */
.header {{
    display: flex; align-items: center; justify-content: space-between;
    padding: 20px 0; border-bottom: 2px solid var(--accent);
    margin-bottom: 30px; flex-wrap: wrap; gap: 10px;
}}
.header h1 {{ font-size: 1.5em; color: var(--accent); display: flex; align-items: center; gap: 10px; }}
.header .logo {{ font-size: 1.8em; }}
.theme-toggle {{
    background: var(--bg-card); border: 1px solid var(--border);
    color: var(--text); padding: 8px 16px; border-radius: 6px;
    cursor: pointer; font-size: 0.9em;
}}

/* Cards */
.card {{
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 10px; padding: 20px; margin-bottom: 20px;
}}
.card h2 {{
    font-size: 1.2em; color: var(--accent); margin-bottom: 15px;
    display: flex; align-items: center; gap: 8px;
    border-bottom: 1px solid var(--border); padding-bottom: 10px;
}}
.card h3 {{
    font-size: 1em; color: var(--text-muted); margin: 15px 0 8px;
}}

/* Dashboard grid */
.dashboard {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 15px; margin-bottom: 25px;
}}
.metric-card {{
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 10px; padding: 18px;
}}
.metric-card .label {{
    font-size: 0.8em; color: var(--text-muted); text-transform: uppercase;
    letter-spacing: 0.5px; display: flex; align-items: center; gap: 6px;
}}
.metric-card .value {{
    font-size: 1.3em; font-weight: bold; margin-top: 6px;
    word-break: break-all; font-family: 'Courier New', monospace;
}}
.metric-card .sub {{ font-size: 0.85em; color: var(--text-muted); margin-top: 4px; }}

/* Badges */
.badge {{
    display: inline-block; padding: 2px 10px; border-radius: 12px;
    font-size: 0.75em; font-weight: bold; color: #fff;
    letter-spacing: 0.3px; white-space: nowrap;
}}

/* Info icon */
.info-icon {{
    display: inline-flex; align-items: center; justify-content: center;
    width: 18px; height: 18px; border-radius: 50%;
    background: var(--accent); color: #000; font-size: 11px;
    cursor: pointer; font-style: normal; flex-shrink: 0;
    transition: transform 0.2s;
}}
.info-icon:hover {{ transform: scale(1.2); }}
.info-box {{
    display: none; background: var(--bg-card-alt); border-left: 3px solid var(--accent);
    padding: 12px 16px; margin: 8px 0; border-radius: 0 8px 8px 0;
    font-size: 0.85em; line-height: 1.7; white-space: pre-line;
}}
.info-box.show {{ display: block; }}

/* Flow diagram */
.flow-container {{
    display: flex; align-items: stretch; gap: 0;
    margin: 20px 0; overflow-x: auto; min-height: 200px;
}}
.flow-col {{
    display: flex; flex-direction: column; gap: 8px; justify-content: center;
}}
.flow-inputs {{ flex: 1; min-width: 250px; }}
.flow-center {{
    display: flex; flex-direction: column; align-items: center;
    justify-content: center; padding: 0 15px; min-width: 100px;
}}
.flow-outputs {{ flex: 1; min-width: 250px; }}
.flow-box {{
    background: var(--bg-card-alt); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 14px; font-size: 0.85em;
}}
.flow-box.input-box {{ border-left: 3px solid var(--green); }}
.flow-box.output-box {{ border-left: 3px solid var(--blue); }}
.flow-box .addr {{ color: var(--text-muted); font-size: 0.8em; word-break: break-all; }}
.flow-box .val {{ font-weight: bold; color: var(--accent); }}
.flow-arrow {{
    color: var(--accent); font-size: 2em; line-height: 1;
}}
.flow-tx-box {{
    background: var(--accent); color: #000; font-weight: bold;
    padding: 12px 20px; border-radius: 10px; text-align: center;
    font-size: 0.9em;
}}
.flow-fee {{
    margin-top: 10px; font-size: 0.8em; color: var(--text-muted);
    text-align: center;
}}

/* Data rows */
.data-row {{
    display: flex; padding: 6px 0; border-bottom: 1px solid var(--border);
    gap: 10px; flex-wrap: wrap;
}}
.data-row:last-child {{ border-bottom: none; }}
.data-label {{
    color: var(--text-muted); min-width: 180px; flex-shrink: 0;
    font-size: 0.85em; display: flex; align-items: center; gap: 5px;
}}
.data-value {{
    font-family: 'Courier New', monospace; word-break: break-all;
    flex: 1; font-size: 0.85em;
}}

/* Collapsible */
.collapsible-header {{
    cursor: pointer; display: flex; align-items: center; gap: 8px;
    user-select: none;
}}
.collapsible-header::before {{
    content: '▶'; transition: transform 0.2s; font-size: 0.7em; color: var(--accent);
}}
.collapsible-header.open::before {{ transform: rotate(90deg); }}
.collapsible-content {{ display: none; padding-top: 10px; }}
.collapsible-content.show {{ display: block; }}

/* Copy button */
.copy-btn {{
    background: transparent; border: 1px solid var(--border);
    color: var(--text-muted); padding: 2px 8px; border-radius: 4px;
    cursor: pointer; font-size: 0.75em; margin-left: 8px;
    transition: all 0.2s;
}}
.copy-btn:hover {{ border-color: var(--accent); color: var(--accent); }}

/* Code block */
.code-block {{
    background: var(--bg); border: 1px solid var(--border);
    border-radius: 6px; padding: 12px; font-family: 'Courier New', monospace;
    font-size: 0.8em; word-break: break-all; overflow-x: auto;
    max-height: 200px; overflow-y: auto; white-space: pre-wrap;
}}

/* Fee gauge */
.fee-gauge {{ display: flex; height: 8px; border-radius: 4px; overflow: hidden; margin: 10px 0; background: var(--border); }}
.fee-gauge-fill {{ height: 100%; border-radius: 4px; transition: width 0.5s; }}

/* Risk notes */
.risk-note {{ padding: 6px 12px; margin: 4px 0; border-radius: 6px; font-size: 0.85em; white-space: pre-line; }}
.risk-note.ok {{ background: rgba(76,175,80,0.15); border-left: 3px solid var(--green); }}
.risk-note.warning {{ background: rgba(255,152,0,0.15); border-left: 3px solid var(--orange); }}
.risk-note.critical {{ background: rgba(244,67,54,0.15); border-left: 3px solid var(--red); }}
.risk-note.info {{ background: rgba(33,150,243,0.15); border-left: 3px solid var(--blue); }}

/* Input/Output cards */
.io-card {{
    background: var(--bg-card-alt); border: 1px solid var(--border);
    border-radius: 8px; padding: 15px; margin-bottom: 12px;
}}
.io-card-header {{
    display: flex; align-items: center; justify-content: space-between;
    margin-bottom: 10px; flex-wrap: wrap; gap: 6px;
}}
.io-card-title {{ font-weight: bold; font-size: 0.95em; }}

/* Sequence table */
.seq-table {{
    width: 100%; border-collapse: collapse; font-size: 0.85em; margin-top: 10px;
}}
.seq-table th {{
    text-align: left; padding: 8px 12px; background: var(--bg-card-alt);
    border-bottom: 2px solid var(--border); color: var(--text-muted);
    font-size: 0.85em; text-transform: uppercase;
}}
.seq-table td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); }}
.seq-table tr:hover {{ background: rgba(247,147,26,0.05); }}

.btc-value {{ color: var(--text-muted); font-size: 0.9em; }}

/* Responsive */
@media (max-width: 768px) {{
    .flow-container {{ flex-direction: column; }}
    .flow-center {{ flex-direction: row; padding: 10px 0; }}
    .dashboard {{ grid-template-columns: 1fr; }}
    .data-label {{ min-width: 120px; }}
}}

/* Footer */
.footer {{
    text-align: center; padding: 30px 0; margin-top: 40px;
    border-top: 1px solid var(--border); color: var(--text-muted);
    font-size: 0.8em;
}}

/* Mempool link */
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}

.section-divider {{ margin: 30px 0; border: none; border-top: 1px solid var(--border); }}

/* Script explanation box */
.script-explain {{
    background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px 16px; margin: 10px 0; font-size: 0.82em; line-height: 1.8;
    font-family: 'Courier New', monospace;
}}
.script-explain .step {{ display: flex; gap: 8px; padding: 2px 0; }}
.script-explain .step-num {{ color: var(--accent); min-width: 24px; font-weight: bold; }}
.script-explain .step-op {{ color: var(--green); min-width: 200px; }}
.script-explain .step-desc {{ color: var(--text-muted); }}
.script-explain .step-result {{ color: var(--green); font-weight: bold; padding-top: 6px; border-top: 1px solid var(--border); margin-top: 4px; }}

/* Coverage map */
.coverage-map {{
    background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 14px; margin: 8px 0; font-size: 0.8em; font-family: 'Courier New', monospace;
}}
.coverage-map .cov-line {{ padding: 2px 0; }}
.coverage-map .cov-yes {{ color: var(--green); }}
.coverage-map .cov-no {{ color: var(--red); }}
.coverage-map .cov-warn {{ color: var(--orange); font-weight: bold; }}
</style>
</head>
<body>
<div class="container">
""")

    # ---- HEADER ----
    parts.append(f"""
<div class="header">
    <h1><span class="logo">₿</span> Bitcoin Transaktions-Inspektor</h1>
    <button class="theme-toggle" onclick="toggleTheme()">🌓 Theme</button>
</div>
""")

    # ---- DASHBOARD ----
    status_text = "Unbekannt"
    block_info = ""
    if explorer_json:
        st = explorer_json.get("status", {})
        if st.get("confirmed"):
            bh = st.get("block_height", "?")
            status_text = f'<span style="color:var(--green)">✓ Bestätigt</span>'
            block_info = f'Block #{bh}'
        else:
            status_text = f'<span style="color:var(--orange)">⏳ Unbestätigt</span>'

    fee_display = "Nicht verfügbar"
    fee_rate_display = ""
    if tx.fee_sats is not None:
        fee_display = _format_sats(tx.fee_sats)
        if tx.fee_rate_sat_vb is not None:
            cls = classify_fee_rate(tx.fee_rate_sat_vb)
            fee_rate_display = f'<span style="color:{cls["color"]}">{tx.fee_rate_sat_vb} sat/vB – {cls["label"]}</span>'

    lt = tx.locktime_interpretation
    locktime_display = _e(lt.get("meaning", str(tx.locktime)))

    explorer_base = _explorer_url()
    mempool_link = f'{explorer_base}/tx/{tx.txid}' if explorer_base else ""

    parts.append(f"""
<div class="dashboard">
    <div class="metric-card">
        <div class="label">TXID {_info_icon("txid")}
            <button class="copy-btn" data-copy="{_e(tx.txid)}">📋</button>
        </div>
        <div class="value" style="font-size:0.75em">
            <a href="{mempool_link}" target="_blank">{_e(tx.txid)}</a>
        </div>
    </div>
    <div class="metric-card">
        <div class="label">Status</div>
        <div class="value" style="font-size:1em">{status_text}</div>
        <div class="sub">{block_info}</div>
    </div>
    <div class="metric-card">
        <div class="label">Gebühr {_info_icon("fee")}</div>
        <div class="value" style="font-size:0.95em">{fee_display}</div>
        <div class="sub">{fee_rate_display}</div>
    </div>
    <div class="metric-card">
        <div class="label">Größe {_info_icon("weight")}</div>
        <div class="value" style="font-size:0.95em">{tx.vsize} vB</div>
        <div class="sub">{tx.size_bytes} Bytes | {tx.weight} WU</div>
    </div>
    <div class="metric-card">
        <div class="label">Version & Typ {_info_icon("version")}</div>
        <div class="value" style="font-size:1em">
            Version {tx.version}
            {'<span class="badge" style="background:var(--blue)">SegWit</span>' if tx.is_segwit else '<span class="badge" style="background:#9E9E9E">Legacy</span>'}
        </div>
        <div class="sub">{tx.input_count} Inputs → {tx.output_count} Outputs</div>
    </div>
    <div class="metric-card">
        <div class="label">Locktime {_info_icon("locktime")}</div>
        <div class="value" style="font-size:0.9em">{locktime_display}</div>
        <div class="sub">Raw: {tx.locktime}</div>
    </div>
</div>
""")

    # ---- FINDINGS CARD (prominent, direkt nach Dashboard) ----
    if tx.findings:
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev_colors = {"CRITICAL": "var(--red)", "HIGH": "var(--orange)", "MEDIUM": "var(--yellow)", "LOW": "var(--blue)", "INFO": "var(--text-muted)"}
        sev_icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️"}
        sorted_findings = sorted(tx.findings, key=lambda f: sev_order.index(f.severity) if f.severity in sev_order else 99)
        # Count by severity
        sev_counts = {}
        for f in tx.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        summary = " ".join(f'{sev_icons.get(s,"?")} {c}' for s, c in sorted(sev_counts.items(), key=lambda x: sev_order.index(x[0]) if x[0] in sev_order else 99))

        parts.append(f"""<div class="card" style="border-left:3px solid {'var(--red)' if 'CRITICAL' in sev_counts else ('var(--orange)' if 'HIGH' in sev_counts else 'var(--green)')}">
    <h2>🚨 Findings ({len(tx.findings)})</h2>
    <div style="margin-bottom:12px;font-size:0.9em">{summary}</div>""")
        for f in sorted_findings:
            color = sev_colors.get(f.severity, "var(--text-muted)")
            icon = sev_icons.get(f.severity, "?")
            code_tag = f' <span style="color:var(--text-muted);font-size:0.75em">[{_e(f.code)}]</span>' if f.code else ""
            parts.append(f"""
    <div class="risk-note {'critical' if f.severity == 'CRITICAL' else ('warning' if f.severity in ('HIGH','MEDIUM') else ('info' if f.severity == 'INFO' else 'ok'))}">
        <span style="font-weight:bold;color:{color}">{icon} [{f.severity}]</span>{code_tag}
        <span style="color:var(--text-muted);font-size:0.8em"> @ {_e(f.location)}</span><br>
        {_e(f.message)}
        {'<div style="margin-top:4px;font-size:0.85em;color:var(--text-muted);white-space:pre-line">' + _e(f.detail) + '</div>' if f.detail else ''}
    </div>""")
        parts.append("</div>")
    else:
        parts.append("""<div class="card" style="border-left:3px solid var(--green)">
    <h2>🚨 Findings</h2>
    <div class="risk-note ok">Keine besonderen Befunde.</div>
</div>""")

    # ---- TRUST BOUNDARY ----
    parts.append(f"""<div class="card"><h2>🔍 Datenquellen & Vertrauensgrenzen</h2>
    <div class="data-row"><span class="data-label" style="color:var(--green)">✓ Lokal verifiziert</span>
        <span class="data-value">TX-Parsing, TXID/WTXID, Größe/Weight, Scripts, Signaturen, Adressen</span></div>
    <div class="data-row"><span class="data-label" style="color:{'var(--orange)' if explorer_json else 'var(--text-muted)'}">{'⚠ Explorer-API' if explorer_json else '— Explorer-API'}</span>
        <span class="data-value">{'Prevout-Werte, Gebühren, Adressen, Block-Status (nicht lokal verifiziert)' if explorer_json else 'Nicht verwendet'}</span></div>
</div>""")

    # ---- TRANSACTION FLOW ----
    parts.append("""<div class="card"><h2>⇄ Transaktionsfluss</h2>""")
    parts.append("""<div class="flow-container">""")

    # Inputs column
    parts.append("""<div class="flow-col flow-inputs">""")
    max_flow_items = 8
    shown_inputs = tx.inputs[:max_flow_items]
    for inp in shown_inputs:
        addr = "?"
        val = "?"
        if explorer_json:
            vin_list = explorer_json.get("vin", [])
            if inp.index < len(vin_list):
                pv = vin_list[inp.index].get("prevout", {})
                addr = pv.get("scriptpubkey_address", "?") if pv else "?"
                v = pv.get("value") if pv else None
                val = _format_sats(v) if v is not None else "?"
        if inp.is_coinbase:
            addr = "⛏ Coinbase"
            val = "Miner-Belohnung"
        parts.append(f"""
        <div class="flow-box input-box">
            <div class="val">{val}</div>
            <div class="addr">{_e(addr)[:42]}{'…' if len(str(addr)) > 42 else ''}</div>
        </div>""")
    if len(tx.inputs) > max_flow_items:
        parts.append(f'<div class="flow-box input-box" style="text-align:center;color:var(--text-muted)">… und {len(tx.inputs) - max_flow_items} weitere</div>')
    parts.append("""</div>""")

    # Center (arrows + TX)
    parts.append(f"""
    <div class="flow-col flow-center">
        <div class="flow-arrow">→</div>
        <div class="flow-tx-box">TX<br><small>{_e(tx.txid[:12])}…</small></div>
        <div class="flow-arrow">→</div>
        {'<div class="flow-fee">Gebühr: ' + _format_sats(tx.fee_sats) + '</div>' if tx.fee_sats else ''}
    </div>""")

    # Outputs column
    parts.append("""<div class="flow-col flow-outputs">""")
    shown_outputs = tx.outputs[:max_flow_items]
    for out in shown_outputs:
        addr = out.address or "?"
        if out.script_type_guess == "op_return":
            addr = "📝 OP_RETURN"
        parts.append(f"""
        <div class="flow-box output-box">
            <div class="val">{_format_sats(out.value_sats)}</div>
            <div class="addr">{_e(str(addr)[:42])}{'…' if len(str(addr)) > 42 else ''}</div>
            {_script_type_badge(out.script_type_guess)}
        </div>""")
    if len(tx.outputs) > max_flow_items:
        parts.append(f'<div class="flow-box output-box" style="text-align:center;color:var(--text-muted)">… und {len(tx.outputs) - max_flow_items} weitere</div>')
    parts.append("""</div>""")
    parts.append("""</div></div>""")  # flow-container + card

    # ---- INPUTS SECTION ----
    parts.append(f"""<div class="card"><h2>📥 Inputs ({tx.input_count})</h2>""")
    for inp in tx.inputs:
        cb_label = ' <span class="badge" style="background:var(--accent)">Coinbase</span>' if inp.is_coinbase else ""
        parts.append(f"""
        <div class="io-card">
            <div class="io-card-header">
                <span class="io-card-title">Input #{inp.index}{cb_label}</span>
            </div>""")

        # Prevout
        prevout_link = f'{explorer_base}/tx/{inp.prev_txid}' if explorer_base else ""
        parts.append(f"""
            <div class="data-row">
                <span class="data-label">Prevout</span>
                <span class="data-value"><a href="{prevout_link}" target="_blank">{_e(inp.prev_txid[:24])}…:{inp.prev_vout}</a></span>
            </div>""")

        # Prevout details from explorer
        if explorer_json and inp.index < len(explorer_json.get("vin", [])):
            vin = explorer_json["vin"][inp.index]
            pv = vin.get("prevout")
            if pv:
                pa = pv.get("scriptpubkey_address", "")
                pval = pv.get("value")
                ptype = pv.get("scriptpubkey_type", "")
                if pa:
                    # Prüfe ob Adresse bekannt ist
                    pa_entry = lookup_known_address(pa)
                    pa_badge = ""
                    if pa_entry:
                        pa_disp = _ADDR_CATEGORY_DISPLAY.get(pa_entry.category, ("#999", "?", pa_entry.category))
                        pa_conf = _CONFIDENCE_LANGUAGE.get(pa_entry.confidence, "")
                        pa_badge = (
                            f'<div style="margin-top:4px">'
                            f'<span class="badge" style="background:{pa_disp[0]}">{pa_disp[1]} {_e(pa_disp[2])}: {_e(pa_entry.label)}</span>'
                            f'<div style="font-size:0.8em;color:var(--text-muted);margin-top:4px;white-space:pre-line">{_e(pa_entry.description)}</div>'
                            f'<div style="font-size:0.7em;color:var(--text-muted)">Quelle: {_e(pa_entry.source)} | {_e(pa_conf)}</div>'
                            f'</div>'
                        )
                    parts.append(f"""
            <div class="data-row">
                <span class="data-label">Absender-Adresse</span>
                <span class="data-value">{_e(pa)} <button class="copy-btn" data-copy="{_e(pa)}">📋</button>{pa_badge}</span>
            </div>""")
                if pval is not None:
                    parts.append(f"""
            <div class="data-row">
                <span class="data-label">Wert</span>
                <span class="data-value">{_format_sats(pval)}</span>
            </div>""")
                if ptype:
                    parts.append(f"""
            <div class="data-row">
                <span class="data-label">Typ</span>
                <span class="data-value">{_script_type_badge_with_desc(ptype)}</span>
            </div>""")

        # Sequence
        si = inp.sequence_interpretation
        rbf_icon = "✓" if si.get("rbf_signal") else "✗"
        rbf_color = "var(--orange)" if si.get("rbf_signal") else "var(--green)"
        parts.append(f"""
            <div class="data-row">
                <span class="data-label">Sequence {_info_icon("sequence")}</span>
                <span class="data-value">
                    {_e(inp.sequence_hex)}
                    <span style="color:{rbf_color}; margin-left:8px">RBF: {rbf_icon}</span>
                </span>
            </div>""")
        for part in si.get("meaning_parts", []):
            parts.append(f'<div class="risk-note info">→ {_e(part)}</div>')

        # ScriptSig
        if inp.script_sig_hex:
            # Annotated decode
            annotated = decode_script_annotated(bytes.fromhex(inp.script_sig_hex))
            parts.append(f"""
            <div class="data-row">
                <span class="data-label">ScriptSig</span>
                <span class="data-value">
                    <div style="font-size:0.9em;margin-bottom:4px;color:var(--accent)">{_e(annotated)}</div>
                    <div class="collapsible-header" onclick="toggleCollapse(this)" style="font-size:0.75em">
                        Hex & ASM anzeigen
                    </div>
                    <div class="collapsible-content">
                        <div class="code-block">{_e(inp.script_sig_hex)}</div>
                        <div style="margin-top:6px;color:var(--text-muted);font-size:0.8em">ASM: {_e(inp.script_sig_asm)}</div>
                    </div>
                </span>
            </div>""")

        # Script-Erklärung (mit nested-SegWit: äußerer + effektiver Typ)
        outer_prevout_html = ""
        effective_prevout_html = ""
        if explorer_json and inp.index < len(explorer_json.get("vin", [])):
            pv_html = explorer_json["vin"][inp.index].get("prevout", {})
            outer_prevout_html = pv_html.get("scriptpubkey_type", "") if pv_html else ""
            effective_prevout_html = outer_prevout_html
        if inp.redeem_script_info and inp.redeem_script_info.get("type") in ("v0_p2wpkh", "v0_p2wsh"):
            effective_prevout_html = inp.redeem_script_info["type"]
        witness_for_html = tx.witness[inp.index] if inp.index < len(tx.witness) else []
        explanation = explain_scriptsig(
            bytes.fromhex(inp.script_sig_hex) if inp.script_sig_hex else b"",
            effective_prevout_html,
            witness_for_html if witness_for_html else None,
            outer_prevout_type=outer_prevout_html,
            redeem_script_info=inp.redeem_script_info,
        )
        if explanation:
            parts.append(_html_script_explanation(explanation))

        # Signatures from scriptSig
        for sig in inp.signatures:
            hint = sig["hint"]
            sh = hint["sighash"]
            sig_key = "schnorr_signature" if "schnorr" in hint["signature_format_guess"] else "der_signature"
            parts.append(f"""
            <div class="data-row">
                <span class="data-label">Signatur {_info_icon(sig_key)}</span>
                <span class="data-value">
                    {_sighash_badge(sh)}
                    <span style="margin-left:8px;font-size:0.85em">{hint["signature_format_guess"]} ({hint["size"]} bytes)</span>
                </span>
            </div>""")
            for note in hint.get("risk_notes", []):
                note_cls = "critical" if "CRITICAL" in note else ("warning" if "WARNING" in note else ("ok" if "OK" in note else "info"))
                parts.append(f'<div class="risk-note {note_cls}">{_e(note)}</div>')
            # SIGHASH Coverage Map
            parts.append(_html_coverage_map(sh, inp.index, tx.input_count, tx.output_count))

        parts.append("</div>")  # io-card
    parts.append("</div>")  # card

    # ---- OUTPUTS SECTION ----
    parts.append(f"""<div class="card"><h2>📤 Outputs ({tx.output_count})</h2>""")
    for out in tx.outputs:
        expl_key = out.script_type_guess.replace("v0_", "").replace("v1_", "")
        parts.append(f"""
        <div class="io-card">
            <div class="io-card-header">
                <span class="io-card-title">Output #{out.index}</span>
                {_script_type_badge_with_desc(out.script_type_guess)} {_info_icon(expl_key)}
            </div>
            <div class="data-row">
                <span class="data-label">Wert</span>
                <span class="data-value" style="font-size:1.05em;font-weight:bold;color:var(--accent)">{_format_sats(out.value_sats)}</span>
            </div>""")

        if out.address:
            # Prüfe ob Output-Adresse bekannt ist
            out_entry = lookup_known_address(out.address)
            out_badge = ""
            if out_entry:
                o_disp = _ADDR_CATEGORY_DISPLAY.get(out_entry.category, ("#999", "?", out_entry.category))
                o_conf = _CONFIDENCE_LANGUAGE.get(out_entry.confidence, "")
                out_badge = (
                    f'<div style="margin-top:4px">'
                    f'<span class="badge" style="background:{o_disp[0]}">{o_disp[1]} {_e(o_disp[2])}: {_e(out_entry.label)}</span>'
                    f'<div style="font-size:0.8em;color:var(--text-muted);margin-top:4px;white-space:pre-line">{_e(out_entry.description)}</div>'
                    f'<div style="font-size:0.7em;color:var(--text-muted)">Quelle: {_e(out_entry.source)} | {_e(o_conf)}</div>'
                    f'</div>'
                )
            parts.append(f"""
            <div class="data-row">
                <span class="data-label">Adresse</span>
                <span class="data-value">
                    {'<a href="' + explorer_base + '/address/' + _e(out.address) + '" target="_blank">' if explorer_base else '<span>'}{_e(out.address)}{'</a>' if explorer_base else '</span>'}
                    <button class="copy-btn" data-copy="{_e(out.address)}">📋</button>
                    {out_badge}
                </span>
            </div>""")

        annotated_spk = decode_script_annotated(bytes.fromhex(out.script_pubkey_hex), script_context=out.script_type_guess)
        parts.append(f"""
            <div class="data-row">
                <span class="data-label">ScriptPubKey</span>
                <span class="data-value">
                    <div style="font-size:0.9em;margin-bottom:4px;color:var(--accent)">{_e(annotated_spk)}</div>
                    <div class="collapsible-header" onclick="toggleCollapse(this)" style="font-size:0.75em">
                        Hex & ASM anzeigen
                    </div>
                    <div class="collapsible-content">
                        <div class="code-block">{_e(out.script_pubkey_hex)}</div>
                        <div style="margin-top:6px;color:var(--text-muted);font-size:0.8em">ASM: {_e(out.script_pubkey_asm)}</div>
                    </div>
                </span>
            </div>""")

        if out.op_return_data or out.op_return_hex:
            parts.append(f"""
            <div class="data-row">
                <span class="data-label">OP_RETURN Daten {_info_icon("op_return")}</span>
                <span class="data-value">
                    {('<div style="color:var(--green);font-weight:bold">📝 ' + _e(out.op_return_data) + '</div>') if out.op_return_data else ''}
                    <div style="font-size:0.8em;color:var(--text-muted)">Hex: {_e(out.op_return_hex or '')}</div>
                </span>
            </div>""")

        if out.multisig_info:
            ms = out.multisig_info
            parts.append(f"""
            <div class="data-row">
                <span class="data-label">Multisig {_info_icon("multisig")}</span>
                <span class="data-value">
                    <span class="badge" style="background:var(--purple)">{ms['m']}-von-{ms['n']}</span>
                    <div class="collapsible-header" onclick="toggleCollapse(this)" style="margin-top:6px;font-size:0.8em">
                        Pubkeys anzeigen…
                    </div>
                    <div class="collapsible-content">
                        {''.join('<div class="code-block" style="margin:4px 0;font-size:0.75em">' + _e(pk) + '</div>' for pk in ms['pubkeys'])}
                    </div>
                </span>
            </div>""")

        parts.append("</div>")  # io-card
    parts.append("</div>")  # card

    # ---- FEE ANALYSIS ----
    parts.append(f"""<div class="card"><h2>💰 Gebühren-Analyse {_info_icon("fee_rate")}</h2>""")
    if tx.fee_sats is not None:
        fee_info = calculate_fee_info(tx.fee_sats, tx.vsize)
        if fee_info:
            cls = fee_info["classification"]
            # Fee gauge: map rate to width (cap at 200 sat/vB for display)
            gauge_pct = min(100, (fee_info["fee_rate_sat_vb"] / 200) * 100)
            parts.append(f"""
        <div class="data-row">
            <span class="data-label">Gebühr</span>
            <span class="data-value">{_format_sats(tx.fee_sats)}</span>
        </div>
        <div class="data-row">
            <span class="data-label">Fee-Rate</span>
            <span class="data-value" style="font-size:1.1em;font-weight:bold;color:{cls['color']}">{fee_info['fee_rate_sat_vb']} sat/vB</span>
        </div>
        <div class="fee-gauge">
            <div class="fee-gauge-fill" style="width:{gauge_pct}%;background:{cls['color']}"></div>
        </div>
        <div style="display:flex;justify-content:space-between;font-size:0.75em;color:var(--text-muted)">
            <span>0</span><span>Niedrig</span><span>Mittel</span><span>Hoch</span><span>200+ sat/vB</span>
        </div>
        <div class="risk-note info" style="margin-top:12px">
            <strong>{cls['label']}:</strong> {cls['desc']}
        </div>""")

            # Erklärung bei Fee = 0 (historisch oder Coinbase)
            if tx.fee_sats == 0:
                zero_expl = EXPLANATIONS_DE.get("zero_fee", {})
                parts.append(f"""
        <div class="risk-note warning" style="margin-top:12px">
            <strong>ℹ Gebühr = 0 Satoshi</strong><br>
            {_e(zero_expl.get('detail', ''))}
        </div>""")

        if tx.total_input_value is not None:
            pct = (tx.fee_sats / tx.total_input_value * 100) if tx.total_input_value > 0 else 0
            parts.append(f"""
        <div class="data-row" style="margin-top:10px">
            <span class="data-label">Gebühr / Input-Wert</span>
            <span class="data-value">{pct:.4f}% des Gesamtwertes</span>
        </div>""")
    else:
        parts.append('<div class="risk-note info">Gebühren-Daten nicht verfügbar (nur bei API-Abfrage mit TXID).</div>')
    parts.append("</div>")

    # ---- SIZE DETAILS ----
    parts.append(f"""<div class="card"><h2>📐 Größen-Details {_info_icon("vsize")}</h2>
    <div class="data-row"><span class="data-label">Gesamtgröße</span><span class="data-value">{tx.size_bytes} Bytes</span></div>
    <div class="data-row"><span class="data-label">Stripped Size</span><span class="data-value">{tx.stripped_size_bytes} Bytes (ohne Witness)</span></div>
    <div class="data-row"><span class="data-label">Witness-Daten</span><span class="data-value">{tx.size_bytes - tx.stripped_size_bytes} Bytes</span></div>
    <div class="data-row"><span class="data-label">Weight {_info_icon("weight")}</span><span class="data-value">{tx.weight} WU</span></div>
    <div class="data-row"><span class="data-label">vSize</span><span class="data-value">{tx.vsize} vB</span></div>
</div>""")

    # ---- LOCKTIME & SEQUENCE OVERVIEW ----
    parts.append(f"""<div class="card"><h2>🔒 Locktime & Sequence {_info_icon("locktime")}</h2>""")
    parts.append(f"""
    <div class="data-row">
        <span class="data-label">Locktime</span>
        <span class="data-value">{locktime_display}</span>
    </div>""")

    # Check if locktime is actually enforced
    any_enables_locktime = any(inp.sequence_interpretation.get("locktime_enabled", True) for inp in tx.inputs)
    if tx.locktime > 0 and not any_enables_locktime:
        parts.append('<div class="risk-note warning">⚠ Locktime ist gesetzt, wird aber NICHT erzwungen – alle Sequences sind 0xFFFFFFFF (final).</div>')

    # RBF summary
    rbf_inputs = [inp for inp in tx.inputs if inp.sequence_interpretation.get("rbf_signal")]
    if rbf_inputs:
        parts.append(f"""
    <div class="risk-note info" style="margin-top:10px">
        {_info_icon("rbf")} <strong>RBF aktiv</strong> – {len(rbf_inputs)} von {tx.input_count} Inputs signalisieren Replace-By-Fee.
        Die Transaktion kann durch eine Version mit höherer Gebühr ersetzt werden.
    </div>""")
    else:
        parts.append('<div class="risk-note ok" style="margin-top:10px">Kein RBF-Signal – Transaktion signalisiert keine Ersetzbarkeit.</div>')

    # Sequence table
    parts.append("""
    <table class="seq-table" style="margin-top:15px">
        <thead><tr>
            <th>Input</th><th>Sequence</th><th>RBF</th><th>Locktime</th><th>Bedeutung</th>
        </tr></thead><tbody>""")
    for inp in tx.inputs:
        si = inp.sequence_interpretation
        rbf_cell = f'<span style="color:var(--orange)">✓ Ja</span>' if si.get("rbf_signal") else f'<span style="color:var(--green)">✗ Nein</span>'
        lt_cell = "Aktiv" if si.get("locktime_enabled") else '<span style="color:var(--text-muted)">Deaktiviert</span>'
        meaning = "; ".join(si.get("meaning_parts", []))
        parts.append(f"""
        <tr>
            <td>#{inp.index}</td>
            <td style="font-family:monospace">{_e(inp.sequence_hex)}</td>
            <td>{rbf_cell}</td>
            <td>{lt_cell}</td>
            <td style="font-size:0.85em">{_e(meaning)}</td>
        </tr>""")
    parts.append("</tbody></table></div>")

    # ---- WITNESS SECTION ----
    parts.append(f"""<div class="card"><h2>🔐 Witness-Daten {_info_icon("witness")}</h2>""")
    if not tx.is_segwit:
        parts.append('<div class="risk-note info">Keine Witness-Daten – dies ist eine Legacy-Transaktion (kein SegWit).</div>')
    else:
        for i, input_items in enumerate(tx.witness):
            if not input_items:
                continue
            parts.append(f"""
        <div class="io-card">
            <div class="collapsible-header" onclick="toggleCollapse(this)">
                <span class="io-card-title">Witness für Input #{input_items[0].input_index} ({len(input_items)} Elemente)</span>
            </div>
            <div class="collapsible-content {'show' if i < 3 else ''}">""")

            for item in input_items:
                # Semantische Klassifikation
                classified = _classify_push(bytes.fromhex(item.hex)) if item.hex else "&lt;leer&gt;"
                parts.append(f"""
                <div style="margin:8px 0;padding:8px;background:var(--bg);border-radius:6px">
                    <div style="font-size:0.85em;color:var(--accent);font-weight:bold">Element #{item.item_index} → {_e(classified)}</div>
                    <div style="font-size:0.75em;color:var(--text-muted);margin-top:2px">{item.size} Bytes</div>
                    <div class="collapsible-header" onclick="toggleCollapse(this)" style="font-size:0.75em;margin-top:4px">
                        Hex anzeigen
                    </div>
                    <div class="collapsible-content">
                        <div class="code-block" style="max-height:80px">{_e(item.hex) if item.hex else '<em>leer</em>'}</div>
                    </div>""")

                if item.signature_hint:
                    h = item.signature_hint
                    sh = h["sighash"]
                    sig_key = "schnorr_signature" if "schnorr" in h["signature_format_guess"] else "der_signature"
                    parts.append(f"""
                    <div style="margin-top:6px">
                        {_sighash_badge(sh)} {_info_icon(sig_key)}
                        <span style="font-size:0.8em;margin-left:6px;color:var(--text-muted)">{h["signature_format_guess"]}</span>
                    </div>""")
                    for note in h.get("risk_notes", []):
                        note_cls = "critical" if "CRITICAL" in note else ("warning" if "WARNING" in note else ("ok" if "OK" in note else "info"))
                        parts.append(f'<div class="risk-note {note_cls}" style="margin-top:4px">{_e(note)}</div>')
                    # Coverage Map
                    parts.append(_html_coverage_map(sh, item.input_index, tx.input_count, tx.output_count))

                parts.append("</div>")  # item div
            parts.append("</div></div>")  # collapsible + io-card
    parts.append("</div>")  # card

    # ---- SIGHASH SUMMARY ----
    all_sigs: list[dict] = []
    for inp in tx.inputs:
        for sig in inp.signatures:
            all_sigs.append({"source": f"Input #{inp.index} scriptSig", "input_index": inp.index, **sig["hint"]})
    for input_items in tx.witness:
        for item in input_items:
            if item.signature_hint:
                all_sigs.append({"source": f"Input #{item.input_index} Witness #{item.item_index}", "input_index": item.input_index, **item.signature_hint})

    parts.append(f"""<div class="card"><h2>🛡️ SIGHASH-Analyse</h2>""")
    if all_sigs:
        parts.append("""
    <table class="seq-table">
        <thead><tr><th>Quelle</th><th>Format</th><th>SIGHASH</th><th>Geschützte Felder</th><th>Risiko</th></tr></thead><tbody>""")
        for sig in all_sigs:
            sh = sig["sighash"]
            notes = sig.get("risk_notes", [])
            risk_html = ""
            for note in notes:
                if "CRITICAL" in note or "INVALID" in note:
                    risk_html += f'<div style="color:var(--red);white-space:pre-line">🔴 {_e(note)}</div>'
                elif "WARNING" in note:
                    risk_html += f'<div style="color:var(--orange);white-space:pre-line">🟡 {_e(note)}</div>'
                elif "OK" in note:
                    risk_html += f'<div style="color:var(--green);white-space:pre-line">🟢 {_e(note)}</div>'
                else:
                    risk_html += f'<div style="color:var(--blue);white-space:pre-line">ℹ {_e(note)}</div>'
            if not notes:
                risk_html = '<span style="color:var(--green)">🟢 Standard</span>'
            # Coverage Map inline
            cov_html = _html_coverage_map(sh, sig["input_index"], tx.input_count, tx.output_count)
            parts.append(f"""
        <tr>
            <td>{_e(sig["source"])}</td>
            <td>{_e(sig["signature_format_guess"])}</td>
            <td>{_sighash_badge(sh)}</td>
            <td>{cov_html}</td>
            <td>{risk_html}</td>
        </tr>""")
        parts.append("</tbody></table>")
    else:
        parts.append('<div class="risk-note info">Keine Signaturen durch Heuristik erkannt.</div>')

    # SIGHASH explanation boxes
    parts.append(f"""
    <div style="margin-top:20px">
        <h3>SIGHASH-Typen erklärt</h3>
        <div class="data-row">
            <span class="data-label">{_sighash_badge({"base": "SIGHASH_ALL"})}</span>
            <span class="data-value" style="font-size:0.85em">{_e(EXPLANATIONS_DE["sighash_all"]["detail"])}</span>
        </div>
        <div class="data-row">
            <span class="data-label">{_sighash_badge({"base": "SIGHASH_NONE"})}</span>
            <span class="data-value" style="font-size:0.85em">{_e(EXPLANATIONS_DE["sighash_none"]["detail"])}</span>
        </div>
        <div class="data-row">
            <span class="data-label">{_sighash_badge({"base": "SIGHASH_SINGLE"})}</span>
            <span class="data-value" style="font-size:0.85em">{_e(EXPLANATIONS_DE["sighash_single"]["detail"])}</span>
        </div>
        <div class="data-row">
            <span class="data-label">{_sighash_badge({"base": "ANYONECANPAY", "anyonecanpay": True})}</span>
            <span class="data-value" style="font-size:0.85em">{_e(EXPLANATIONS_DE["anyonecanpay"]["detail"])}</span>
        </div>
    </div>""")
    parts.append("</div>")  # card

    # ---- RAW DATA ----
    parts.append(f"""<div class="card"><h2>📦 Rohdaten</h2>""")
    parts.append(f"""
    <div style="margin-bottom:15px">
        <div class="collapsible-header" onclick="toggleCollapse(this)">
            Vollständige Transaktion (Hex) – {tx.size_bytes} Bytes
        </div>
        <div class="collapsible-content">
            <button class="copy-btn" data-copy-ref="raw-hex" style="margin-bottom:8px">📋 Kopieren</button>
            <div class="code-block" id="raw-hex">{_e(tx.raw_hex)}</div>
        </div>
    </div>
    <div>
        <div class="collapsible-header" onclick="toggleCollapse(this)">
            Stripped Hex (ohne Witness, für TXID) – {tx.stripped_size_bytes} Bytes
        </div>
        <div class="collapsible-content">
            <button class="copy-btn" data-copy-ref="stripped-hex" style="margin-bottom:8px">📋 Kopieren</button>
            <div class="code-block" id="stripped-hex">{_e(tx.stripped_hex)}</div>
        </div>
    </div>""")
    parts.append("</div>")  # card

    # ---- FOOTER ----
    now = datetime.now(tz=timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")
    parts.append(f"""
<div class="footer">
    <p>Generiert am {now} mit <strong>Bitcoin Transaktions-Inspektor v{VERSION}</strong></p>
    <p>Nur zu Bildungs- und Analysezwecken. Keine Anlageberatung.</p>
    <p style="margin-top:8px">
        {'<a href="' + explorer_base + '/tx/' + _e(tx.txid) + '" target="_blank">Auf mempool.space ansehen →</a>' if explorer_base else '<span style="color:var(--text-muted)">Kein öffentlicher Explorer für ' + _e(_active_network_name) + '</span>'}
    </p>
</div>
""")

    # ---- JAVASCRIPT ----
    # WICHTIG: Alle Funktionen werden VOR den Event-Listenern definiert.
    # Keine async-function-Deklaration vor dem Aufruf mischen.
    parts.append("""
<script>
// ── Funktionsdefinitionen (alle vor Event-Listenern) ──

function toggleTheme() {
    document.body.classList.toggle('light');
    localStorage.setItem('btc-inspector-theme', document.body.classList.contains('light') ? 'light' : 'dark');
}

function toggleCollapse(el) {
    el.classList.toggle('open');
    var content = el.nextElementSibling;
    if (content) content.classList.toggle('show');
}

function toggleInfo(el) {
    var detail = el.getAttribute('data-detail');
    var next = el.nextElementSibling;
    if (next && next.classList.contains('info-box')) {
        next.classList.toggle('show');
    } else {
        var box = document.createElement('div');
        box.className = 'info-box show';
        box.textContent = detail;
        el.parentNode.insertBefore(box, el.nextSibling);
    }
}

// Clipboard mit Fallback für file:// Kontexte
// (navigator.clipboard erfordert Secure Context, der bei lokalen Dateien fehlen kann)
function copySafe(text) {
    if (navigator.clipboard && window.isSecureContext) {
        return navigator.clipboard.writeText(text);
    }
    // Fallback: verstecktes Textarea + execCommand
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch(e) {}
    ta.remove();
    return Promise.resolve();
}

// ── Event-Listener (nach allen Definitionen) ──

// Theme beim Laden wiederherstellen
if (localStorage.getItem('btc-inspector-theme') === 'light') {
    document.body.classList.add('light');
}

// Copy-Buttons: Event-Delegation über data-copy / data-copy-ref Attribute
document.addEventListener('click', function(e) {
    var btn = e.target.closest('.copy-btn');
    if (!btn) return;
    var text = btn.getAttribute('data-copy') || '';
    if (!text && btn.getAttribute('data-copy-ref')) {
        var ref = document.getElementById(btn.getAttribute('data-copy-ref'));
        if (ref) text = ref.textContent;
    }
    copySafe(text).then(function() {
        var orig = btn.textContent;
        btn.textContent = '\\u2713';
        setTimeout(function() { btn.textContent = orig; }, 1000);
    });
});
</script>
""")

    parts.append("</div></body></html>")
    return "\n".join(parts)


# =====================================================================
# Section 18 – Main
# =====================================================================

# =====================================================================
# Section 19 – Intel Updater
#
# Erstellt und aktualisiert alle Intel-Dateien im /intel/ Ordner.
# OFAC SDN List wird live heruntergeladen und geparst.
# Für andere Quellen werden Templates mit Anleitung erstellt.
# =====================================================================

def update_intel(api_base: str = "https://mempool.space/api") -> None:
    """
    Erstellt/aktualisiert alle Intel-Dateien.
    Wird mit --update-intel aufgerufen.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    intel_dir = os.path.join(script_dir, "intel")
    os.makedirs(intel_dir, exist_ok=True)

    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"\n{'='*70}")
    print(f"  Bitcoin TX Inspector – Intel Update")
    print(f"  {now}")
    print(f"{'='*70}\n")

    # ── 1. OFAC SDN List herunterladen und parsen ──
    print("[1/5] OFAC SDN Liste…")
    ofac_path = os.path.join(intel_dir, "ofac_addresses.json")
    try:
        # OFAC bietet eine XML-basierte SDN-Liste, aber die einfachste
        # maschinenlesbare Quelle für Adressen ist die CSV/Text-Variante.
        # Wir nutzen die Sanctions List Search API:
        ofac_url = "https://www.treasury.gov/ofac/downloads/sdn.csv"
        print(f"  Lade {ofac_url} …")
        req = urllib.request.Request(ofac_url, headers={"User-Agent": f"btc-inspector/{VERSION}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            sdn_text = resp.read().decode("utf-8", errors="replace")

        # Parse: Suche nach "Digital Currency Address" Einträgen mit XBT (Bitcoin)
        import re
        ofac_entries = []
        seen_addrs: set[str] = set()

        # Die SDN CSV hat ein komplexes Format. Digital-Currency-Adressen können in:
        # 1) sdn.csv als Remarks-Feld mit "Digital Currency Address - XBT"
        # 2) Oder als separates Feld mit der Adresse
        # Wir suchen nach allen Zeilen die XBT + ein Bitcoin-Adress-Pattern enthalten.
        for line in sdn_text.split("\n"):
            if "XBT" not in line:
                continue
            # Extrahiere Bitcoin-Adressen
            btc_addrs = re.findall(r'\b((?:1|3)[A-HJ-NP-Za-km-z1-9]{25,34}|bc1[a-z0-9]{8,87})\b', line)
            for addr in btc_addrs:
                if addr in seen_addrs or len(addr) < 26:
                    continue
                seen_addrs.add(addr)
                # Entity-Name: versuche aus den CSV-Feldern zu extrahieren
                parts = line.split(",")
                entity = "Unknown"
                for p in parts[0:5]:
                    cleaned = p.strip().strip('"').strip()
                    if cleaned and len(cleaned) > 2 and not cleaned.startswith("-") and cleaned != entity:
                        if not re.match(r'^[\d.]+$', cleaned):  # Keine reinen Zahlen
                            entity = cleaned
                            break
                # Programm erkennen
                program = ""
                known_programs = ("DPRK", "DPRK3", "DPRK4", "CYBER2", "IRAN", "SDGT",
                                  "SYRIA", "UKRAINE-EO13661", "MAGNIT", "CAATSA")
                for p in parts:
                    p_clean = p.strip().strip('"').strip()
                    if p_clean in known_programs:
                        program = p_clean
                        break
                ofac_entries.append({
                    "address": addr,
                    "label": f"OFAC – {entity}",
                    "entity": entity,
                    "program": program,
                    "risk": "CRITICAL",
                    "description": f"Von OFAC (US Treasury) sanktionierte Adresse. Entity: {entity}."
                                   + (f" Programm: {program}." if program else ""),
                    "sdnType": "Digital Currency Address - XBT",
                })

        # Zusätzlich: SDN Advanced/Consolidated Datei für mehr Adressen
        try:
            sdn_add_url = "https://www.treasury.gov/ofac/downloads/sdn_comments.csv"
            print(f"  Lade zusätzlich {sdn_add_url} …")
            req2 = urllib.request.Request(sdn_add_url, headers={"User-Agent": f"btc-inspector/{VERSION}"})
            with urllib.request.urlopen(req2, timeout=30) as resp2:
                add_text = resp2.read().decode("utf-8", errors="replace")
            for line in add_text.split("\n"):
                if "XBT" not in line:
                    continue
                btc_addrs = re.findall(r'\b((?:1|3)[A-HJ-NP-Za-km-z1-9]{25,34}|bc1[a-z0-9]{8,87})\b', line)
                for addr in btc_addrs:
                    if addr in seen_addrs or len(addr) < 26:
                        continue
                    seen_addrs.add(addr)
                    parts = line.split(",")
                    entity = parts[0].strip().strip('"') if parts else "Unknown"
                    ofac_entries.append({
                        "address": addr,
                        "label": f"OFAC – {entity}",
                        "entity": entity,
                        "program": "",
                        "risk": "CRITICAL",
                        "description": f"Von OFAC (US Treasury) sanktionierte Adresse. Entity: {entity}.",
                        "sdnType": "Digital Currency Address - XBT",
                    })
        except Exception:
            pass  # Zusatzdatei ist optional

        # Schreibe OFAC-Datei
        ofac_data = [
            {"_comment": f"OFAC SDN sanktionierte Bitcoin-Adressen. Automatisch heruntergeladen am {now}.",
             "_source": ofac_url,
             "_note": "OFAC sagt: 'Listed digital currency addresses are not likely to be exhaustive.'"},
        ] + ofac_entries

        with open(ofac_path, "w", encoding="utf-8") as f:
            json.dump(ofac_data, f, indent=2, ensure_ascii=False)
        print(f"  ✓ {len(ofac_entries)} OFAC-Adressen gespeichert → {ofac_path}")

    except Exception as e:
        print(f"  ✗ OFAC-Download fehlgeschlagen: {e}")
        if not os.path.exists(ofac_path):
            # Erstelle leere Datei
            with open(ofac_path, "w", encoding="utf-8") as f:
                json.dump([{"_comment": f"OFAC Download fehlgeschlagen am {now}. Fehler: {e}"}], f, indent=2)
            print(f"  → Leere Datei erstellt. Manuell ergänzen oder erneut versuchen.")

    # ── 2. Exchange/Mining/Mixer Adressen ──
    print("\n[2/5] Exchange/Mining/Mixer Adressen…")
    exch_path = os.path.join(intel_dir, "exchange_addresses.json")
    if os.path.exists(exch_path):
        with open(exch_path, "r", encoding="utf-8") as f:
            exch_data = json.load(f)
        count = sum(1 for e in exch_data if isinstance(e, dict) and e.get("address"))
        print(f"  ✓ Bereits vorhanden: {count} Einträge → {exch_path}")
    else:
        # Erstelle Template
        exch_template = [
            {"_comment": f"Exchange/Mining/Mixer Adressen. Erstellt am {now}.",
             "_sources": "blockchain.info labels, OXT.me, Exchange-Transparenzberichte",
             "_how_to_add": "Einträge manuell hinzufügen mit: address, label, category, entity, source, confidence"},
        ]
        with open(exch_path, "w", encoding="utf-8") as f:
            json.dump(exch_template, f, indent=2, ensure_ascii=False)
        print(f"  → Template erstellt → {exch_path}")
        print(f"    Manuell mit Exchange-Adressen befüllen.")

    # ── 3. Teaching Cases ──
    print("\n[3/5] Teaching Cases…")
    tc_path = os.path.join(intel_dir, "teaching_cases.json")
    if os.path.exists(tc_path):
        with open(tc_path, "r", encoding="utf-8") as f:
            tc_data = json.load(f)
        count = sum(1 for e in tc_data if isinstance(e, dict) and e.get("case_name"))
        print(f"  ✓ Bereits vorhanden: {count} Fälle → {tc_path}")
    else:
        print(f"  → Datei fehlt. Erstelle Basis-Fälle…")
        # Wird beim nächsten Run durch _load_intel_folder geladen
        print(f"    Bitte teaching_cases.json manuell erstellen oder aus dem Repository kopieren.")

    # ── 4. BitcoinAbuse Cache ──
    print("\n[4/5] BitcoinAbuse Cache…")
    abuse_path = os.path.join(intel_dir, "bitcoinabuse_cache.json")
    if os.path.exists(abuse_path):
        with open(abuse_path, "r", encoding="utf-8") as f:
            abuse_data = json.load(f)
        count = sum(1 for e in abuse_data if isinstance(e, dict) and e.get("address"))
        print(f"  ✓ Bereits vorhanden: {count} Einträge → {abuse_path}")
    else:
        abuse_template = [
            {"_comment": f"BitcoinAbuse Community-Meldungen. Erstellt am {now}.",
             "_how_to_fill": [
                 "Option 1: Manuell Adressen eintragen",
                 "Option 2: Von https://www.bitcoinabuse.com/reports herunterladen",
                 "Option 3: Chainabuse API (https://www.chainabuse.com/)",
                 "WICHTIG: Community-Meldungen sind KEINE gerichtsfesten Beweise."
             ],
             "_format": "Jeder Eintrag: {address, category, label, risk, description, source}"},
            {"_example": True,
             "address": "BEISPIEL_ADRESSE_HIER",
             "category": "ransomware",
             "label": "Beispiel Ransomware Adresse",
             "risk": "HIGH",
             "description": "Community-Meldung: Adresse wird mit Ransomware XYZ in Verbindung gebracht.",
             "source": "BitcoinAbuse Report #12345"},
        ]
        with open(abuse_path, "w", encoding="utf-8") as f:
            json.dump(abuse_template, f, indent=2, ensure_ascii=False)
        print(f"  → Template erstellt → {abuse_path}")
        print(f"    Befüllen mit Daten von bitcoinabuse.com oder chainabuse.com")

    # ── 5. Chainabuse Cache ──
    print("\n[5/5] Chainabuse Cache…")
    chain_path = os.path.join(intel_dir, "chainabuse_cache.json")
    if os.path.exists(chain_path):
        with open(chain_path, "r", encoding="utf-8") as f:
            chain_data = json.load(f)
        count = sum(1 for e in chain_data if isinstance(e, dict) and e.get("address"))
        print(f"  ✓ Bereits vorhanden: {count} Einträge → {chain_path}")
    else:
        chain_template = [
            {"_comment": f"Chainabuse Reports. Erstellt am {now}.",
             "_how_to_fill": [
                 "Chainabuse bietet eine API: https://www.chainabuse.com/api",
                 "Reports enthalten: Adresse, Typ (scam/ransomware/fraud), Beschreibung",
                 "WICHTIG: Confidence = 'community' setzen"
             ]},
        ]
        with open(chain_path, "w", encoding="utf-8") as f:
            json.dump(chain_template, f, indent=2, ensure_ascii=False)
        print(f"  → Template erstellt → {chain_path}")

    # ── Zusammenfassung ──
    print(f"\n{'='*70}")
    print(f"  Intel-Update abgeschlossen.")
    print(f"  Ordner: {intel_dir}")
    print(f"")
    total = len(_KNOWN_ADDR_LOOKUP)
    # Lade neu nach Update
    _KNOWN_ADDR_LOOKUP.clear()
    _TEACHING_CASES.clear()
    _load_intel_folder()
    new_total = len(_KNOWN_ADDR_LOOKUP)
    print(f"  Adressen geladen: {new_total} (vorher: {total})")
    print(f"")
    print(f"  Dateien:")
    for fname in ["ofac_addresses.json", "exchange_addresses.json",
                   "teaching_cases.json", "bitcoinabuse_cache.json", "chainabuse_cache.json"]:
        fpath = os.path.join(intel_dir, fname)
        status = "✓" if os.path.exists(fpath) else "✗"
        size = os.path.getsize(fpath) if os.path.exists(fpath) else 0
        print(f"    {status} {fname} ({size:,} bytes)")
    print(f"{'='*70}\n")


def main():
    parser = argparse.ArgumentParser(
        description=f"Bitcoin Raw Transaction Inspector v{VERSION} – Decode, analyse and explain Bitcoin transactions."
    )
    parser.add_argument("txid", nargs="?", help="Transaction ID to fetch from API")
    parser.add_argument("--rawhex", help="Decode this raw transaction hex instead of fetching by txid")
    parser.add_argument("--api", default="https://mempool.space/api",
                        help="Esplora-compatible API base URL (default: mempool.space)")
    parser.add_argument("--json", action="store_true", help="Output full decoded data as JSON")
    parser.add_argument("--html", action="store_true", help="Generate interactive HTML report and open in browser")
    parser.add_argument("--html-output", help="Path for HTML output file (default: tx_<txid>.html)")
    parser.add_argument("--no-explorer-json", action="store_true",
                        help="Do not fetch /tx/:txid JSON metadata/prevout details")
    parser.add_argument("--network", default="mainnet", choices=["mainnet", "testnet", "signet", "regtest"],
                        help="Bitcoin-Netzwerk für Adress-Kodierung (default: mainnet)")
    parser.add_argument("--open", action="store_true",
                        help="Browser automatisch öffnen (nur mit --html)")
    parser.add_argument("--findings", action="store_true",
                        help="Nur die Findings/Befunde ausgeben (maschinenlesbar mit --json)")
    parser.add_argument("--fetch-fee-estimates", action="store_true",
                        help="Aktuelle Mempool-Fee-Schätzungen holen und gegen TX vergleichen")
    parser.add_argument("--strict-txid", action="store_true",
                        help="Abbruch bei TXID-Mismatch zwischen API und lokaler Berechnung")
    parser.add_argument("--update-intel", action="store_true",
                        help="Intel-Dateien erstellen/aktualisieren (OFAC, Exchanges, Templates)")
    args = parser.parse_args()

    # ── Intel-Update-Modus ──
    if args.update_intel:
        update_intel(args.api)
        return

    if not args.rawhex and not args.txid:
        parser.error("Either txid or --rawhex is required")

    # Netzwerk aktivieren (bestimmt Adress-Kodierung und Explorer-Links)
    global _active_network, _active_network_name
    _active_network = NETWORKS[args.network]
    _active_network_name = args.network

    # Validate txid format
    if args.txid:
        txid_clean = args.txid.strip().lower()
        if len(txid_clean) != 64:
            print(f"FEHLER: TXID muss 64 Hex-Zeichen lang sein, erhalten: {len(txid_clean)}", file=sys.stderr)
            sys.exit(1)
        try:
            bytes.fromhex(txid_clean)
        except ValueError:
            print("FEHLER: TXID enthält ungültige Hex-Zeichen.", file=sys.stderr)
            sys.exit(1)

    # Validate rawhex format
    if args.rawhex:
        hex_clean = "".join(args.rawhex.strip().split()).lower()
        if len(hex_clean) % 2 != 0:
            print("FEHLER: Raw Hex muss eine gerade Anzahl von Zeichen haben.", file=sys.stderr)
            sys.exit(1)
        try:
            bytes.fromhex(hex_clean)
        except ValueError:
            print("FEHLER: Raw Hex enthält ungültige Zeichen.", file=sys.stderr)
            sys.exit(1)

    explorer_json = None
    fee_estimates = None

    try:
        if args.rawhex:
            raw_hex = args.rawhex
        else:
            print(f"Lade Transaktion {args.txid} von {args.api} …", file=sys.stderr)
            raw_hex = fetch_raw_tx_hex(args.txid, args.api)
            if not args.no_explorer_json:
                explorer_json = fetch_explorer_json(args.txid, args.api)

        # Fee-Estimates vom Mempool holen (optional)
        if args.fetch_fee_estimates:
            fee_estimates = fetch_fee_estimates(args.api)

        tx = parse_transaction(raw_hex, explorer_json)

        # ── TXID-Verifikation: API-Antwort gegen lokal berechnete TXID prüfen ──
        # Ohne diesen Check vertrauen wir der Explorer-API blind.
        if args.txid:
            expected = args.txid.strip().lower()
            if tx.txid != expected:
                msg = (
                    f"TXID-Mismatch! Angefragt: {expected}, "
                    f"Berechnet: {tx.txid}. API/Rohdaten könnten inkonsistent sein."
                )
                if args.strict_txid:
                    raise ValueError(msg)
                print(f"⚠ WARNUNG: {msg}", file=sys.stderr)

        if args.findings:
            # Kompakte Findings-Ausgabe
            severity_colors = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️"}
            if args.json:
                print(json.dumps([asdict(f) for f in tx.findings], indent=2, ensure_ascii=False))
            else:
                print(f"\n{'='*80}")
                print(f"FINDINGS für {tx.txid}")
                print(f"{'='*80}")
                if not tx.findings:
                    print("  Keine besonderen Befunde.")
                for f in sorted(tx.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.severity) if x.severity in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 99):
                    icon = severity_colors.get(f.severity, "?")
                    code_str = f" [{f.code}]" if f.code else ""
                    print(f"\n  {icon} [{f.severity}]{code_str} {f.category} @ {f.location}")
                    print(f"    {f.message}")
                    if f.detail:
                        print(f"    → {f.detail}")
                print()
        elif args.json:
            print(json.dumps(to_jsonable(tx, explorer_json), indent=2, ensure_ascii=False))
        elif args.html:
            html_content = generate_html_report(tx, explorer_json)
            if args.html_output:
                output_path = args.html_output
            else:
                safe_txid = tx.txid[:16]
                output_path = f"tx_{safe_txid}.html"
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            abs_path = os.path.abspath(output_path)
            print(f"HTML-Report gespeichert: {abs_path}", file=sys.stderr)
            if args.open:
                webbrowser.open(f"file://{abs_path}")
        else:
            print_human(tx, explorer_json, fee_estimates)

    except Exception as e:
        print(f"FEHLER: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
