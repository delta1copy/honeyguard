# 🍯 HoneyGuard — Personal Laptop Honeytoken Security

**Designed by Charan.** A local-first decoy-file (honeytoken) monitor for your
own laptop: plant fake "password backup" files that no legitimate program
should ever touch, watch them, and get an alert log + report the moment
something does. Python standard library only — runs on Linux and Windows,
nothing to install.

> ⚠️ An alert means *"something touched a fake file"*. It does **not** by
> itself prove your computer was hacked — it is a signal to investigate
> (it could be you, a backup tool, or an antivirus scan).

## How it works

```
setup ──► decoys/ (5 fake canary files, clearly labelled DECOY)
      └─► .honeyguard/baseline.json  (SHA-256 + size + mtime + atime per file)
monitor (polling) ──► compare each decoy vs baseline ──► .honeyguard/alerts.jsonl
report ──► honeyguard-report.html  (integrity + alerts dashboard, local file)
```

Decoy contents are **clearly fake canary tokens** (`DECOY_PASSWORD_NOT_REAL_…`,
`example.invalid`, …). No real credentials are created, stored, or needed.

## Detection rules

| Event | Signal | Severity |
|---|---|---|
| Content changed | SHA-256 ≠ baseline | **CRITICAL** |
| Decoy deleted | file missing | **HIGH** |
| Touched / rewritten, same content | mtime changed, hash same | file's severity (HIGH/MEDIUM) |
| Possibly read | atime advanced | LOW (hint only — see limits) |
| Setup / test alert | owner action | INFO / MEDIUM |

After an alert in loop mode the baseline refreshes, so one incident alerts
once instead of every cycle.

## Run it (demo, 2 minutes)

```bash
cd honeyguard
python -m honeyguard setup                 # create decoys + baseline
python -m honeyguard integrity             # verify hashes: all OK
python -m honeyguard test-alert            # fire a test alert
python -m honeyguard monitor --interval 2  # leave running…
# in another terminal, simulate an intruder:
echo "pwned" >> honeyguard-data/decoys/Account_Backup_2026.txt
# → CRITICAL "modified" alert appears in the monitor + alerts.jsonl
python -m honeyguard check                 # one-shot check (exit 2 on HIGH/CRITICAL)
python -m honeyguard report                # → honeyguard-data/honeyguard-report.html
```

Use `--dir <folder>` to choose where decoys/state live (default
`./honeyguard-data`). On Windows use `python` or `py` the same way.

## Tests

```bash
python -m unittest discover -s tests -v
```

11 tests, all in temp directories (never touches real user files), including
simulated decoy modification (→ CRITICAL), touch, deletion, integrity,
JSONL alert log, bounded monitor loop, and HTML report generation.

## Privacy

- **Local only.** Zero network calls in the codebase — no uploads, no cloud,
  no telemetry. Alerts and reports are files on your own disk.
- No real passwords anywhere; decoys are labelled fake canaries.
- It never blocks, quarantines, or deletes anything. Detection only.

## Honest limits

- **Polling, not kernel-level.** It checks every N seconds; a touch between
  polls that restores content *and* timestamps can be missed. Real EDR/audit
  tooling (Windows Event 4663, Linux auditd/fanotify) sees every open — this
  demo trades that depth for zero-install portability.
- **atime is unreliable.** Many systems mount `relatime`/`noatime`, so a pure
  read may leave no trace. "Possibly read" is a hint, never proof; no alert
  does not prove nobody looked.
- **An admin/root attacker can bypass it** — kill the monitor, edit the
  baseline, or delete the logs. Honeytokens catch snooping and commodity
  malware, not a determined privileged adversary.
- Legit tools (backup, sync, AV scans, indexers) can touch decoys and cause
  false positives. Tune placement: keep decoys out of synced/backed-up folders.

## Demo / viva talking points

1. **Concept:** honeytokens turn "did someone snoop?" into a near-zero
   false-positive signal — nobody legitimate opens a fake password file.
2. **Integrity:** SHA-256 baseline = tamper-evidence; any edit is CRITICAL.
3. **Severity model:** modified > deleted > touched > possibly-read.
4. **Architecture:** setup → baseline → polling monitor → JSONL alerts →
   HTML report; stdlib-only, cross-platform, local-first privacy.
5. **Limits (say them first):** polling gap, atime unreliability, admin
   bypass — and the upgrade path (OS audit events / fanotify / EDR).
6. **Live demo:** run monitor, edit a decoy in another terminal, show the
   CRITICAL alert + report page.
