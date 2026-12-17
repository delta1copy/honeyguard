"""HoneyGuard core: decoys, baseline, polling monitor, alerts, report.

Stdlib only. Local only: no network calls anywhere in this package.
Decoy contents are clearly-labelled fake canary tokens, never real secrets.
"""
from __future__ import annotations
import hashlib, html, json, os, secrets, time
from datetime import datetime, timezone
from pathlib import Path

# (filename, kind, severity-if-touched, body template; {token} = canary id)
DECOYS = [
    ("Account_Backup_2026.txt", "credentials-decoy", "HIGH",
     "HONEYGUARD DECOY - FAKE CANARY FILE. No real accounts here.\n"
     "canary_id: {token}\nusername: DECOY_USER_NOT_REAL\n"
     "password: DECOY_PASSWORD_NOT_REAL_{token}\n"
     "If you are the owner: this file exists only to detect snooping.\n"),
    ("Browser_Passwords_Backup.csv", "credentials-decoy", "HIGH",
     "url,username,password,note\n"
     "https://example.invalid,DECOY_USER,DECOY_PASSWORD_{token},HONEYGUARD DECOY FAKE\n"),
    ("Recovery_Codes_Backup.txt", "recovery-decoy", "HIGH",
     "HONEYGUARD DECOY - FAKE RECOVERY CODES. None of these work anywhere.\n"
     "canary_id: {token}\ncode_1: DECOY-0000-FAKE\ncode_2: DECOY-1111-FAKE\n"),
    ("VPN_Configuration_Backup.txt", "config-decoy", "MEDIUM",
     "HONEYGUARD DECOY - FAKE VPN CONFIG. Not a real server or key.\n"
     "canary_id: {token}\nserver: decoy.invalid\nkey: DECOY_KEY_NOT_REAL_{token}\n"),
    ("Personal_Credentials_Archive.txt", "credentials-decoy", "HIGH",
     "HONEYGUARD DECOY - FAKE CANARY FILE.\ncanary_id: {token}\n"
     "This archive is intentionally empty of anything real.\n"),
]
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

class HoneyGuard:
    """State lives in <base>/.honeyguard/ (baseline.json, alerts.jsonl)."""
    def __init__(self, base):
        self.base = Path(base).expanduser()
        self.decoy_dir = self.base / "decoys"
        self.state_dir = self.base / ".honeyguard"
        self.baseline_path = self.state_dir / "baseline.json"
        self.alerts_path = self.state_dir / "alerts.jsonl"

    # ---- setup ---------------------------------------------------------
    def setup(self, force: bool = False) -> dict:
        self.decoy_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        created = []
        for name, kind, severity, body in DECOYS:
            p = self.decoy_dir / name
            if p.exists() and not force:
                continue  # never silently overwrite an existing file
            token = secrets.token_hex(6)
            p.write_text(body.format(token=token), encoding="utf-8")
            created.append(name)
        baseline = self._snapshot()
        self.baseline_path.write_text(json.dumps(
            {"created_at": _now(), "files": baseline}, indent=2), encoding="utf-8")
        self._alert("INFO", "setup", None,
                    f"Baseline recorded for {len(baseline)} decoy files "
                    f"({len(created)} newly created).")
        return {"decoy_dir": str(self.decoy_dir), "created": created,
                "baseline_files": sorted(baseline)}

    def _snapshot(self) -> dict:
        snap = {}
        for name, kind, severity, _ in DECOYS:
            p = self.decoy_dir / name
            if p.exists():
                digest = sha256_file(p)  # hash first: reading may advance atime
                st = p.stat()
                snap[name] = {"kind": kind, "severity": severity,
                              "sha256": digest, "size": st.st_size,
                              "mtime_ns": st.st_mtime_ns,
                              "atime_ns": st.st_atime_ns}
        return snap

    def load_baseline(self) -> dict:
        if not self.baseline_path.exists():
            raise FileNotFoundError("No baseline. Run `setup` first.")
        return json.loads(self.baseline_path.read_text(encoding="utf-8"))["files"]

    # ---- monitoring ----------------------------------------------------
    def check_once(self) -> list[dict]:
        """One polling pass. Returns (and logs) alert dicts for changes.

        Rules: modified content -> CRITICAL; deleted -> HIGH;
        mtime-only change (touched/rewritten same content) -> severity of file;
        atime advance -> LOW 'possibly read' (atime is unreliable: many
        systems mount relatime/noatime, so absence proves nothing).
        """
        baseline = self.load_baseline()
        alerts = []
        for name, base in baseline.items():
            p = self.decoy_dir / name
            if not p.exists():
                alerts.append(self._alert("HIGH", "deleted", name,
                    "Decoy file was deleted. Something removed a honeytoken."))
                continue
            st = p.stat()
            digest = sha256_file(p)
            if digest != base["sha256"]:
                alerts.append(self._alert("CRITICAL", "modified", name,
                    "Decoy content changed (SHA-256 mismatch vs baseline)."))
            elif st.st_mtime_ns != base["mtime_ns"]:
                alerts.append(self._alert(base["severity"], "touched", name,
                    "Decoy mtime changed but content identical "
                    "(opened/rewritten or touched)."))
            elif st.st_atime_ns > base.get("atime_ns", 0):
                alerts.append(self._alert("LOW", "possibly-read", name,
                    "Decoy atime advanced; may have been read "
                    "(atime is mount-dependent, treat as a hint only)."))
        return alerts

    def monitor_loop(self, interval: float = 5.0, cycles: int | None = None,
                     on_alert=None) -> int:
        """Poll forever (or `cycles` times). Returns total alerts raised.
        After an alert the baseline is refreshed for that file so one
        incident does not re-alert every cycle."""
        total, done = 0, 0
        while cycles is None or done < cycles:
            alerts = self.check_once()
            for a in alerts:
                total += 1
                if on_alert:
                    on_alert(a)
            if alerts:
                self._refresh_baseline()
            done += 1
            if cycles is None or done < cycles:
                time.sleep(interval)
        return total

    def _refresh_baseline(self):
        data = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        data["files"] = self._snapshot()
        data["refreshed_at"] = _now()
        self.baseline_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def integrity_check(self) -> dict:
        baseline = self.load_baseline()
        results = {}
        for name, base in baseline.items():
            p = self.decoy_dir / name
            if not p.exists():
                results[name] = "MISSING"
            elif sha256_file(p) != base["sha256"]:
                results[name] = "MODIFIED"
            else:
                results[name] = "OK"
        return {"ok": all(v == "OK" for v in results.values()), "files": results}

    # ---- alerts / report ----------------------------------------------
    def _alert(self, severity, event, filename, message) -> dict:
        alert = {"ts": _now(), "severity": severity, "event": event,
                 "file": filename, "message": message, "host": os.name}
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with open(self.alerts_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert) + "\n")
        return alert

    def test_alert(self) -> dict:
        return self._alert("MEDIUM", "test-alert", None,
                           "Test alert fired by the owner to verify the pipeline.")

    def read_alerts(self) -> list[dict]:
        if not self.alerts_path.exists():
            return []
        out = []
        for line in self.alerts_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out

    def report_html(self, out_path=None) -> Path:
        alerts = self.read_alerts()
        integrity = self.integrity_check()
        counts = {}
        for a in alerts:
            counts[a["severity"]] = counts.get(a["severity"], 0) + 1
        rows = "".join(
            f"<tr><td>{html.escape(a['ts'])}</td>"
            f"<td class='sev-{html.escape(a['severity'])}'>{html.escape(a['severity'])}</td>"
            f"<td>{html.escape(a['event'])}</td>"
            f"<td>{html.escape(a['file'] or '-')}</td>"
            f"<td>{html.escape(a['message'])}</td></tr>"
            for a in reversed(alerts))
        files_rows = "".join(
            f"<tr><td>{html.escape(n)}</td><td>{html.escape(s)}</td></tr>"
            for n, s in sorted(integrity["files"].items()))
        summary = ", ".join(f"{k}: {v}" for k, v in
                            sorted(counts.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]])) or "none"
        doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>HoneyGuard Report</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0c0c0c;color:#eee}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
td,th{{border:1px solid #444;padding:.4rem .6rem;text-align:left}}
.sev-CRITICAL{{color:#ff5252;font-weight:700}}.sev-HIGH{{color:#ff9800;font-weight:700}}
.sev-MEDIUM{{color:#ffd54f}}.sev-LOW{{color:#90caf9}}.sev-INFO{{color:#aaa}}
</style></head><body><h1>🍯 HoneyGuard Report</h1>
<p>Generated {_now()} · local report, nothing uploaded.</p>
<p><b>Integrity:</b> {"ALL DECOYS OK" if integrity["ok"] else "PROBLEM DETECTED"}</p>
<p><b>Alerts by severity:</b> {html.escape(summary)}</p>
<h2>Decoy integrity</h2><table><tr><th>File</th><th>Status</th></tr>{files_rows}</table>
<h2>Alerts (newest first)</h2>
<table><tr><th>Time (UTC)</th><th>Severity</th><th>Event</th><th>File</th><th>Message</th></tr>
{rows or '<tr><td colspan="5">No alerts yet.</td></tr>'}</table>
<p><small>Polling-based detection: a touch between polls that restores
content and timestamps may be missed. An alert means a decoy was touched,
not proof of a hack.</small></p></body></html>"""
        out = Path(out_path) if out_path else self.base / "honeyguard-report.html"
        out.write_text(doc, encoding="utf-8")
        return out
