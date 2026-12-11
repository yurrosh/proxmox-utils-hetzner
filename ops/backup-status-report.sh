#!/bin/bash
# backup-status-report.sh — Daily backup status HTML email for upfsn1
# Runs daily at 06:00 UTC via /etc/cron.d/backup-status-report
# Usage: backup-status-report.sh [--dry-run]
#
# Sends HTML email via sendmail -t (MIME headers built inline).
# Requires smtputf8_enable = no in /etc/postfix/main.cf (Brevo compat).
# Recipient: MAILTO=... in /opt/upstaff-ops/etc/backup-report.conf (server only, not in git).

set -euo pipefail

CONF="/opt/upstaff-ops/etc/backup-report.conf"
# shellcheck source=/dev/null
[[ -r "$CONF" ]] && . "$CONF"
MAILTO="${MAILTO:-root}"
DRY_RUN=false
BACKUP_DIR="/rpool/backups/dump"
NODE="upfsn1"

[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=true

DATE_LABEL=$(date '+%a %Y-%m-%d')
TIME_LABEL=$(date '+%H:%M UTC')
NOW_EPOCH=$(date +%s)
OVERALL_OK=true
WORST="OK"
ISSUES=()

# Records a non-OK result: FAIL outranks WARN in the subject line.
flag() {
    OVERALL_OK=false
    ISSUES+=("$2")
    [[ "$1" == "FAIL" ]] && WORST="FAIL"
    [[ "$1" == "WARN" && "$WORST" == "OK" ]] && WORST="WARN"
    return 0
}

# Status of the newest finished vzdump task for a guest: OK, an error text, or none.
last_task_status() {
    pvesh get "/nodes/${NODE}/tasks" --typefilter vzdump --vmid "$1" --limit 1 --output-format json 2>/dev/null \
        | python3 -c 'import sys, json
tasks = json.load(sys.stdin)
print(tasks[0].get("status", "running") if tasks else "none")' 2>/dev/null \
        || echo "unknown"
}

# ── HTML badge helper ─────────────────────────────────────────────────────────
badge() {
    case "$1" in
        OK)   echo '<span style="background:#d1e7dd;color:#0f5132;padding:1px 9px;border-radius:3px;font-size:11px;font-weight:700;">OK</span>' ;;
        WARN) echo '<span style="background:#fff3cd;color:#664d03;padding:1px 9px;border-radius:3px;font-size:11px;font-weight:700;">WARN</span>' ;;
        FAIL) echo '<span style="background:#f8d7da;color:#842029;padding:1px 9px;border-radius:3px;font-size:11px;font-weight:700;">FAIL</span>' ;;
    esac
}

# ── Guest definitions ─────────────────────────────────────────────────────────
declare -A GUEST_NAME=([101]="prod-main" [103]="upstats" [200]="caddy-edge")
declare -A GUEST_TYPE=([101]="qemu"      [103]="qemu"    [200]="lxc")
declare -A GUEST_EXT=( [101]="vma.zst"   [103]="vma.zst" [200]="tar.zst")
declare -A GUEST_DS
GUEST_DS[101]="rpool/data/vm-101-disk-0 rpool/data/vm-101-disk-2"
GUEST_DS[103]="rpool/data/vm-103-disk-0 rpool/data/vm-103-disk-1"
GUEST_DS[200]="rpool/data/subvol-200-disk-0"
declare -A SNAP_MAX_AGE=([101]=$((7*3600)) [103]=$((25*3600)) [200]=$((25*3600)))
# Daily job: 26 h. Weekly jobs: 8 days, so one missed Sunday fails on Monday at the latest.
declare -A DUMP_MAX_AGE=([101]=$((26*3600)) [103]=$((8*86400)) [200]=$((8*86400)))

# ── Collect snapshot data ─────────────────────────────────────────────────────
declare -A SNAP_COUNT SNAP_SPACE SNAP_NEWEST SNAP_STATUS

for vmid in 101 103 200; do
    total=0; bytes=0; newest=0
    for ds in ${GUEST_DS[$vmid]}; do
        while IFS=$'\t' read -r _n u c; do
            total=$((total + 1)); bytes=$((bytes + u))
            (( c > newest )) && newest=$c
        done < <(zfs list -t snapshot -o name,used,creation -Hp -r "$ds" 2>/dev/null || true)
    done
    SNAP_COUNT[$vmid]=$total
    SNAP_SPACE[$vmid]=$(awk "BEGIN {printf \"%.1f GiB\", $bytes/1073741824}")
    if (( total == 0 )); then
        SNAP_NEWEST[$vmid]="none"; SNAP_STATUS[$vmid]="FAIL"; flag FAIL "${vmid} snapshots"
    else
        SNAP_NEWEST[$vmid]=$(date -d "@$newest" '+%b %-d %H:%M')
        age=$((NOW_EPOCH - newest))
        if (( age > SNAP_MAX_AGE[$vmid] )); then
            SNAP_STATUS[$vmid]="WARN"; flag WARN "${vmid} snapshots"
        else
            SNAP_STATUS[$vmid]="OK"
        fi
    fi
done

# ── Collect vzdump data ───────────────────────────────────────────────────────
declare -A DUMP_DATE DUMP_SIZE DUMP_DUR DUMP_STATUS

for vmid in 101 103 200; do
    type="${GUEST_TYPE[$vmid]}"; ext="${GUEST_EXT[$vmid]}"
    # shellcheck disable=SC2012  # vzdump archive names are plain ASCII
    latest=$(ls -t "$BACKUP_DIR"/vzdump-"${type}"-"${vmid}"-*."${ext}" 2>/dev/null | head -1 || true)
    if [[ -z "$latest" ]]; then
        DUMP_DATE[$vmid]="none"; DUMP_SIZE[$vmid]="&mdash;"; DUMP_DUR[$vmid]="&mdash;"
        DUMP_STATUS[$vmid]="FAIL"; flag FAIL "${vmid} vzdump: no archive"; continue
    fi
    fsz=$(stat --printf='%s' "$latest")
    DUMP_SIZE[$vmid]=$(awk "BEGIN { if ($fsz>=1073741824) printf \"%.1f GB\", $fsz/1073741824; else printf \"%.0f MB\", $fsz/1048576 }")
    DUMP_DATE[$vmid]=$(date -d "$(stat --printf='%y' "$latest" | cut -d. -f1)" '+%b %-d')
    log="${latest%."${ext}"}.log"
    if [[ -f "$log" ]]; then
        fin=$(grep "Finished Backup of VM $vmid" "$log" 2>/dev/null | tail -1 || true)
        if [[ -n "$fin" ]]; then
            dur=$(echo "$fin" | grep -oP '\(\K[0-9:]+(?=\))' || echo "?")
            DUMP_DUR[$vmid]="$dur"; DUMP_STATUS[$vmid]="OK"
        else
            DUMP_DUR[$vmid]="?"; DUMP_STATUS[$vmid]="FAIL"; flag FAIL "${vmid} vzdump: unfinished archive"
        fi
    else
        DUMP_DUR[$vmid]="?"; DUMP_STATUS[$vmid]="WARN"; flag WARN "${vmid} vzdump: no log"
    fi

    # A failed run leaves no archive, so the newest archive alone can look healthy for weeks.
    age=$((NOW_EPOCH - $(stat --printf='%Y' "$latest")))
    if (( age > DUMP_MAX_AGE[$vmid] )); then
        DUMP_DATE[$vmid]+="<br><span style='color:#842029;'>$((age / 86400)) d old</span>"
        DUMP_STATUS[$vmid]="FAIL"; flag FAIL "${vmid} vzdump: $((age / 86400)) d old"
    fi
    last=$(last_task_status "$vmid")
    if [[ "$last" != "OK" ]]; then
        DUMP_DATE[$vmid]+="<br><span style='color:#842029;'>last run: ${last}</span>"
        DUMP_STATUS[$vmid]="FAIL"; flag FAIL "${vmid} vzdump: last run ${last}"
    fi
done

# ── Collect offsite PBS data (Tier 3) ─────────────────────────────────────────
# FSN guests on uphel1 (storage pbs-hel) and uphel1 guests in the local datastore "hel".
# Output: one TSV line per guest: label, newest epoch (0 = none), verify state, or "ERR<TAB>text".
OFFSITE_MAX_AGE=$((8*86400))
OFFSITE_EXCLUDE="102 9000 9901"  # 9901: pbs-restore-test.sh scratch VM
OFFSITE_TSV=$(OFFSITE_EXCLUDE="$OFFSITE_EXCLUDE" NODE="$NODE" python3 - <<'PY' 2>&1 || true
import datetime, json, os, re, subprocess

node = os.environ["NODE"]
exclude = set(os.environ["OFFSITE_EXCLUDE"].split())

def pvesh(path, *args):
    out = subprocess.run(["pvesh", "get", path, *args, "--output-format", "json"],
                         capture_output=True, text=True, timeout=120)
    if out.returncode:
        raise RuntimeError(out.stderr.strip().splitlines()[-1] if out.stderr.strip() else path)
    return json.loads(out.stdout)

try:
    guests = sorted((str(g["vmid"]), g.get("name", "")) for g in pvesh("/cluster/resources", "--type", "vm")
                    if g.get("node") == node and not g.get("template") and str(g["vmid"]) not in exclude)
    newest = {}
    for b in pvesh(f"/nodes/{node}/storage/pbs-hel/content", "--content", "backup"):
        vmid = str(b.get("vmid"))
        if b["ctime"] > newest.get(vmid, {"ctime": 0})["ctime"]:
            newest[vmid] = b
    for vmid, name in guests:
        b = newest.get(vmid, {})
        state = (b.get("verification") or {}).get("state", "unverified")
        print(f"{vmid} {name} &rarr; HEL\t{b.get('ctime', 0)}\t{state}")
except Exception as e:
    print(f"ERR\tpbs-hel: {e}")

root = os.environ.get("HEL_DATASTORE", "/rpool/pbs/hel")
stamp = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
try:
    if not os.path.isdir(os.path.join(root, ".chunks")):
        raise RuntimeError(f"{root} is not a PBS datastore (not mounted?)")
    groups = 0
    for kind in ("vm", "ct"):
        base = os.path.join(root, kind)
        for vmid in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            if vmid in exclude:
                continue
            groups += 1
            group = os.path.join(base, vmid)
            # The manifest is written last, so a running or aborted backup has none.
            snaps = sorted(s for s in os.listdir(group)
                           if stamp.match(s) and os.path.exists(os.path.join(group, s, "index.json.blob")))
            epoch = 0
            if snaps:
                epoch = int(datetime.datetime.strptime(snaps[-1], "%Y-%m-%dT%H:%M:%SZ")
                            .replace(tzinfo=datetime.timezone.utc).timestamp())
            print(f"HEL-{vmid} {kind} &rarr; FSN\t{epoch}\t-")
    if groups == 0:
        raise RuntimeError("no backup groups")
except Exception as e:
    print(f"ERR\tdatastore hel: {e}")
print("END")
PY
)

OFFSITE_ROWS=""
OFFSITE_END=false
while IFS=$'\t' read -r label epoch vstate; do
    [[ -z "$label" ]] && continue
    if [[ "$label" == "END" ]]; then OFFSITE_END=true; continue; fi
    if [[ "$label" == "ERR" ]]; then
        flag FAIL "offsite: ${epoch}"
        OFFSITE_ROWS+="<tr><td colspan='4' style='padding:7px 12px;color:#842029;'>${epoch}</td></tr>"
        continue
    fi
    status="OK"; latest="none"
    if (( epoch == 0 )); then
        status="FAIL"; flag FAIL "offsite ${label%% *}: no copy"
    else
        latest=$(date -d "@$epoch" '+%b %-d %H:%M')
        age=$((NOW_EPOCH - epoch))
        if (( age > OFFSITE_MAX_AGE )); then
            latest+="<br><span style='color:#842029;'>$((age / 86400)) d old</span>"
            status="FAIL"; flag FAIL "offsite ${label%% *}: $((age / 86400)) d old"
        fi
    fi
    if [[ "$vstate" == "failed" ]]; then
        status="FAIL"; flag FAIL "offsite ${label%% *}: verify failed"
    fi
    OFFSITE_ROWS+="<tr style='border-bottom:1px solid #f2f2f2;'>
      <td style='padding:7px 12px;'>${label}</td>
      <td style='padding:7px 12px;text-align:right;color:#555;font-family:monospace;font-size:12px;'>${latest}</td>
      <td style='padding:7px 12px;text-align:right;color:#666;'>${vstate}</td>
      <td style='padding:7px 12px;text-align:center;'>$(badge "$status")</td>
    </tr>"
done <<< "$OFFSITE_TSV"
if [[ "$OFFSITE_END" != true ]]; then
    flag FAIL "offsite: check did not complete"
    OFFSITE_ROWS+="<tr><td colspan='4' style='padding:7px 12px;color:#842029;'>Offsite check did not complete</td></tr>"
fi

# ── Storage data ──────────────────────────────────────────────────────────────
# A failed zfs call must not stop the mail, so every pipeline here tolerates failure.
POOL_USED=$(zfs list  -o used  -Hp rpool         2>/dev/null | awk '{printf "%.0f GB", $1/1073741824}' || true)
POOL_AVAIL=$(zfs list -o avail -Hp rpool         2>/dev/null | awk '{printf "%.1f TB", $1/1099511627776}' || true)
BKUP_USED=$(zfs list  -o used  -Hp rpool/backups 2>/dev/null | awk '{printf "%.0f GB", $1/1073741824}' || true)
SNAP_TOTAL=$(zfs list -t snapshot -o used -Hp -r rpool/data 2>/dev/null \
    | awk '{s+=$1} END {printf "%.1f GiB", s/1073741824}' || true)
POOL_HEALTH=$(zpool status -x 2>/dev/null || echo "unknown")

TH="padding:5px 12px;font-size:11px;font-weight:700;color:#555;border-bottom:2px solid #1a1a2e;white-space:nowrap;"
SEC="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#aaa;padding:14px 12px 5px;"

# ── Build table rows ──────────────────────────────────────────────────────────
SNAP_ROWS=""
for vmid in 101 103 200; do
    SNAP_ROWS+="<tr style='border-bottom:1px solid #f2f2f2;'>
      <td style='padding:7px 12px;'><b>$vmid</b>&nbsp;<span style='color:#999;font-size:12px;'>${GUEST_NAME[$vmid]}</span></td>
      <td style='padding:7px 12px;text-align:right;'>${SNAP_COUNT[$vmid]}</td>
      <td style='padding:7px 12px;text-align:right;color:#666;'>${SNAP_SPACE[$vmid]}</td>
      <td style='padding:7px 12px;text-align:right;color:#555;font-family:monospace;font-size:12px;'>${SNAP_NEWEST[$vmid]}</td>
      <td style='padding:7px 12px;text-align:center;'>$(badge "${SNAP_STATUS[$vmid]}")</td>
    </tr>"
done

DUMP_ROWS=""
for vmid in 101 103 200; do
    DUMP_ROWS+="<tr style='border-bottom:1px solid #f2f2f2;'>
      <td style='padding:7px 12px;'><b>$vmid</b>&nbsp;<span style='color:#999;font-size:12px;'>${GUEST_NAME[$vmid]}</span></td>
      <td style='padding:7px 12px;text-align:right;color:#555;font-family:monospace;font-size:12px;'>${DUMP_DATE[$vmid]}</td>
      <td style='padding:7px 12px;text-align:right;color:#666;'>${DUMP_SIZE[$vmid]}</td>
      <td style='padding:7px 12px;text-align:right;color:#555;font-family:monospace;font-size:12px;'>${DUMP_DUR[$vmid]}</td>
      <td style='padding:7px 12px;text-align:center;'>$(badge "${DUMP_STATUS[$vmid]}")</td>
    </tr>"
done

# ── Overall banner ────────────────────────────────────────────────────────────
if [[ "$OVERALL_OK" == true ]]; then
    BG="#d1e7dd"; FG="#0f5132"; BTEXT="All backups OK"
else
    BG="#f8d7da"; FG="#842029"; BTEXT="${WORST}: ${ISSUES[0]}"
    for issue in "${ISSUES[@]:1}"; do BTEXT+=" &bull; ${issue}"; done
fi
SUBJECT="[${NODE}] Backup ${WORST} $(date +%Y-%m-%d)"
(( ${#ISSUES[@]} > 0 )) && SUBJECT+=" - ${ISSUES[0]}"

# ── Assemble HTML ─────────────────────────────────────────────────────────────
HTML="<!DOCTYPE html><html><head><meta charset='utf-8'></head>
<body style='margin:0;padding:16px;background:#ebebeb;font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Arial,sans-serif;'>
<div style='max-width:520px;margin:0 auto;background:#fff;border-radius:6px;overflow:hidden;border:1px solid #d0d0d0;font-size:13px;line-height:1.4;'>

  <div style='background:#1a1a2e;color:#fff;padding:14px 16px;'>
    <div style='font-size:15px;font-weight:700;'>upfsn1 &mdash; Backup Status</div>
    <div style='font-size:11px;color:#9ba4b5;margin-top:2px;'>$DATE_LABEL &bull; $TIME_LABEL</div>
  </div>

  <div style='background:$BG;color:$FG;padding:8px 16px;font-size:12px;font-weight:700;border-bottom:1px solid rgba(0,0,0,0.05);'>
    $BTEXT
  </div>

  <div style='$SEC'>Tier 1 &mdash; ZFS Snapshots</div>
  <table style='width:100%;border-collapse:collapse;'>
    <thead><tr style='background:#fafafa;'>
      <th style='text-align:left;$TH'>Guest</th>
      <th style='text-align:right;$TH'>Snaps</th>
      <th style='text-align:right;$TH'>Space</th>
      <th style='text-align:right;$TH'>Latest</th>
      <th style='text-align:center;$TH'>Status</th>
    </tr></thead>
    <tbody>$SNAP_ROWS</tbody>
  </table>

  <div style='$SEC'>Tier 2 &mdash; vzdump Backups</div>
  <table style='width:100%;border-collapse:collapse;'>
    <thead><tr style='background:#fafafa;'>
      <th style='text-align:left;$TH'>Guest</th>
      <th style='text-align:right;$TH'>Backup Date</th>
      <th style='text-align:right;$TH'>Size</th>
      <th style='text-align:right;$TH'>Duration</th>
      <th style='text-align:center;$TH'>Status</th>
    </tr></thead>
    <tbody>$DUMP_ROWS</tbody>
  </table>

  <div style='$SEC'>Tier 3 &mdash; Offsite PBS (weekly, max 8 d)</div>
  <table style='width:100%;border-collapse:collapse;'>
    <thead><tr style='background:#fafafa;'>
      <th style='text-align:left;$TH'>Guest</th>
      <th style='text-align:right;$TH'>Latest</th>
      <th style='text-align:right;$TH'>Verify</th>
      <th style='text-align:center;$TH'>Status</th>
    </tr></thead>
    <tbody>$OFFSITE_ROWS</tbody>
  </table>

  <div style='padding:10px 16px;border-top:1px solid #eee;font-size:12px;color:#666;background:#fafafa;'>
    <b>rpool:</b> $POOL_USED / $POOL_AVAIL avail &nbsp;&nbsp;
    <b>backups:</b> $BKUP_USED &nbsp;&nbsp;
    <b>snapshots:</b> $SNAP_TOTAL &nbsp;&nbsp;
    <b>health:</b> $POOL_HEALTH
  </div>

  <div style='padding:8px 16px 12px;font-size:11px;color:#bbb;border-top:1px solid #f0f0f0;'>
    <code>pve-snap.sh &lt;vmid&gt; --rollback &lt;snap&gt;</code> &bull;
    <code>qmrestore / pct restore</code> &bull;
    <code>pbs-restore-test.sh VMID</code> &bull;
    <code>/opt/upstaff-ops/RESTORE.md</code>
  </div>

</div></body></html>"

# ── Send or print ─────────────────────────────────────────────────────────────
if [[ "$DRY_RUN" == true ]]; then
    echo "$HTML"
else
    {
        printf 'From: Backup Monitor <root@%s.upstaff.org>\r\n' "$NODE"
        printf 'To: %s\r\n' "$MAILTO"
        printf 'Subject: %s\r\n' "$SUBJECT"
        printf 'MIME-Version: 1.0\r\n'
        printf 'Content-Type: text/html; charset=utf-8\r\n'
        printf '\r\n'
        echo "$HTML"
    } | sendmail -t
    echo "Report sent to $MAILTO"
fi
