#!/usr/bin/env bash
# Test-restore the newest offsite PBS copy of a QEMU guest on this host, prove it boots, then destroy it.
#
# Usage: pbs-restore-test.sh [--apply] VMID
#   Without --apply: show what would run (dry run).
#   With --apply:    restore to scratch VMID 9901 with every NIC link_down=1, 8 GiB RAM, 4 cores,
#                    boot, wait for the guest agent, report, then stop and destroy 9901.
# Exit codes: 0 passed (or dry run OK), 1 test failed, 2 refused (bad args, 9901 exists, low RAM, no backup).
# Run by hand only, never from cron. Design: plans/2026-12-11-pbs-mutual-backup-design.md

set -euo pipefail

readonly SCRATCH=9901
readonly TARGET_STORAGE=local-zfs
readonly MEM_MB=8192
readonly MARGIN_MB=8192
readonly CORES=4
readonly AGENT_TIMEOUT=600
NODE=$(hostname)
readonly NODE

refuse() { echo "REFUSED: $*" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; exit 1; }
log() { echo "[$(date -u +%H:%M:%S)] $*"; }

APPLY=0
if [[ ${1:-} == --apply ]]; then APPLY=1; shift; fi
[[ $# -eq 1 && $1 =~ ^[0-9]+$ ]] || refuse "usage: $0 [--apply] VMID"
VMID=$1

STORE=$(pvesm status --content backup 2>/dev/null | awk '$1 ~ /^pbs-local-/ && $3 == "active" {print $1; exit}')
[[ -n $STORE ]] || refuse "no active pbs-local-* storage on ${NODE}"

NEWEST=$(pvesh get "/nodes/${NODE}/storage/${STORE}/content" --content backup --vmid "$VMID" --output-format json \
    | python3 -c '
import sys, json, datetime
items = json.load(sys.stdin)
qemu = sorted((i for i in items if i.get("subtype") == "qemu"), key=lambda i: i["ctime"])
if not qemu:
    sys.exit("lxc" if items else "none")
b = qemu[-1]
when = datetime.datetime.fromtimestamp(b["ctime"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
print(b["volid"], when.replace(" ", "_"), (b.get("verification") or {}).get("state", "unverified"))
' 2>&1) || {
    case $NEWEST in
        lxc) refuse "${VMID} is a container; check it with File Restore in the PVE UI" ;;
        *) refuse "no backup of ${VMID} on ${STORE}" ;;
    esac
}
read -r VOLID WHEN VERIFY <<<"$NEWEST"

qm status "$SCRATCH" >/dev/null 2>&1 && refuse "scratch VMID ${SCRATCH} already exists; remove it by hand first"

AVAIL_MB=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo)
NEED_MB=$((MEM_MB + MARGIN_MB))

echo "Host:        ${NODE}"
echo "Source:      ${VOLID}"
echo "Taken:       ${WHEN//_/ } (verify state: ${VERIFY})"
echo "Scratch:     VMID ${SCRATCH} on ${TARGET_STORAGE}, ${MEM_MB} MiB, ${CORES} cores, all NICs link_down=1"
echo "Free RAM:    ${AVAIL_MB} MiB (needs ${NEED_MB} MiB)"

if (( APPLY == 0 )); then
    echo
    echo "Dry run. With --apply this runs:"
    echo "  qmrestore ${VOLID} ${SCRATCH} --storage ${TARGET_STORAGE} --unique 1"
    echo "  qm set ${SCRATCH} --netN <same>,link_down=1 (every NIC) --memory ${MEM_MB} --balloon 0 --cores ${CORES} --onboot 0 --delete startup"
    echo "  qm start ${SCRATCH}; wait up to ${AGENT_TIMEOUT}s for 'qm agent ${SCRATCH} ping'; print OS and filesystems"
    echo "  qm stop ${SCRATCH}; qm destroy ${SCRATCH} --purge"
    exit 0
fi

(( AVAIL_MB >= NEED_MB )) || refuse "only ${AVAIL_MB} MiB RAM available, need ${NEED_MB} MiB"

cleanup() {
    local rc=$?
    # Must reach qm destroy even if stdout is gone (SSH dropped): no errexit in here.
    set +e
    if qm status "$SCRATCH" >/dev/null 2>&1; then
        log "Cleaning up scratch VM ${SCRATCH}"
        qm stop "$SCRATCH" --skiplock 1 >/dev/null 2>&1
        # Restored configs keep the source's protection flag (VM 103 has it), which blocks destroy.
        # 9901 was proven absent before this trap was set, so skiplock is safe.
        qm set "$SCRATCH" --skiplock 1 --protection 0 >/dev/null 2>&1
        qm destroy "$SCRATCH" --skiplock 1 --purge 1 --destroy-unreferenced-disks 1 >/dev/null 2>&1 \
            || echo "WARNING: could not destroy ${SCRATCH}; remove it by hand" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT

log "Restoring ${VOLID} to ${SCRATCH}"
qmrestore "$VOLID" "$SCRATCH" --storage "$TARGET_STORAGE" --unique 1 >/dev/null || fail "qmrestore failed"

# Read the config into a variable first: a failed `qm config` must stop the run, not look like "no NICs".
CONF=$(qm config "$SCRATCH") || fail "cannot read the config of ${SCRATCH}"
NIC_ARGS=()
while IFS= read -r line; do
    [[ -z $line ]] && continue
    key=${line%%:*}
    val=${line#*: }
    val=$(sed -E 's/,?link_down=[01]//' <<<"$val")
    NIC_ARGS+=("--${key}" "${val},link_down=1")
done <<<"$(grep -E '^net[0-9]+: ' <<<"$CONF" || true)"

qm set "$SCRATCH" "${NIC_ARGS[@]}" --memory "$MEM_MB" --balloon 0 --cores "$CORES" --onboot 0 --protection 0 >/dev/null
qm set "$SCRATCH" --delete startup >/dev/null 2>&1 || true

CONF=$(qm config "$SCRATCH") || fail "cannot read the config of ${SCRATCH}"
NICS=$(grep -E '^net[0-9]+: ' <<<"$CONF" || true)
if [[ -n $(grep -v 'link_down=1' <<<"$NICS" || true) ]]; then
    fail "a NIC on ${SCRATCH} is not link_down=1; not starting"
fi
log "Isolated: $(grep -c . <<<"$NICS") NIC(s) link_down=1"

log "Starting ${SCRATCH}"
qm start "$SCRATCH" >/dev/null || fail "qm start failed"

deadline=$((SECONDS + AGENT_TIMEOUT))
until qm agent "$SCRATCH" ping >/dev/null 2>&1; do
    (( SECONDS < deadline )) || fail "guest agent did not answer within ${AGENT_TIMEOUT}s"
    sleep 10
done
log "Guest agent answered after boot"

qm guest cmd "$SCRATCH" get-osinfo | python3 -c '
import sys, json
o = json.load(sys.stdin)
print("OS:         ", o.get("pretty-name", o.get("name", "?")), "kernel", o.get("kernel-release", "?"))'
qm guest cmd "$SCRATCH" get-fsinfo | python3 -c '
import sys, json
for f in json.load(sys.stdin):
    if f.get("type") in ("ext4", "xfs", "btrfs") and f.get("total-bytes"):
        mp, fstype = f["mountpoint"], f["type"]
        used, total = f["used-bytes"] / 2**30, f["total-bytes"] / 2**30
        print(f"FS:          {mp:<20} {fstype:<5} {used:7.1f} / {total:7.1f} GiB")' \
    || echo "FS:          (guest filesystem info unavailable)"

echo "PASS: ${VOLID} restored and booted on ${NODE}"
