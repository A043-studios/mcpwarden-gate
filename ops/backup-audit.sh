#!/bin/sh
# backup-audit.sh – back up an mcpwarden-gate audit log and verify the hash chain.
#
# Usage:
#   backup-audit.sh [OPTIONS] <log-path> <backup-dir>
#
# Arguments:
#   <log-path>    Audit log to back up: a file (*.jsonl) or a directory log.
#   <backup-dir>  Destination directory for backups.  Created if it does not exist.
#
# Options:
#   -k N          Keep the N most recent backups (default: 7; 0 keeps all).
#   -n            Dry run: show what would be done without doing it.
#   -q            Quiet: suppress informational output.
#   -h            Show this help.
#
# What it does:
#   1. Copies <log-path> into <backup-dir> with a timestamp suffix.
#   2. Runs `mcpwarden-gate evidence --verify-log` on the copy to check the hash chain.
#   3. Rotates old backups in <backup-dir>, keeping the K most recent (by name, not mtime).
#
# Exit codes:
#   0  Success.
#   1  Error (copy failed, verification failed, or rotation failed).
#
# Limits and caveats (also in docs/threat-model.md):
#   * Without external anchoring (Paket D2) the hash chain proves the log has not been
#     modified SINCE the last backup, not that it was never modified. Back up frequently
#     and store the backup off-host.
#   * This script copies the log as-is; it does not truncate or clean it.
#   * The script does not hold a lock on the log while copying. A very long write by the
#     gateway during the copy may produce a backup with a partial last line; verification
#     will fail for that backup. This is rare and harmless: the next run will succeed.
#   * Requires: cp, mkdir, ls, sort, tail, wc, head (POSIX); mcpwarden-gate on PATH.

set -eu

KEEP=7
DRY_RUN=0
QUIET=0
MCPWARDEN=${MCPWARDEN_GATE:-mcpwarden-gate}

_info() { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
_die()  { printf 'backup-audit: %s\n' "$*" >&2; exit 1; }
_run()  {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

while getopts 'k:nqh' opt; do
    case "$opt" in
        k) KEEP="$OPTARG" ;;
        n) DRY_RUN=1 ;;
        q) QUIET=1 ;;
        h) sed -n '2,/^[^#]/p' "$0" | head -n -1; exit 0 ;;
        *) _die "unknown option -$OPTARG; use -h for help" ;;
    esac
done
shift $((OPTIND - 1))

[ "$#" -eq 2 ] || _die "expected <log-path> <backup-dir>; use -h for help"
LOG="$1"
DEST="$2"

[ -e "$LOG" ] || _die "audit log does not exist: $LOG"

# Determine whether this is a file or a directory log.
if [ -f "$LOG" ]; then
    LOG_TYPE=file
elif [ -d "$LOG" ]; then
    LOG_TYPE=dir
else
    _die "not a file or directory: $LOG"
fi

# Timestamp: YYYYMMDDTHHmmssZ (UTC, only digits and T/Z so the name sorts correctly).
TS=$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null) || TS=$(date -u '+%Y%m%d_%H%M%S')
LOG_BASE=$(basename "$LOG")

# Strip a trailing / from directory names for a cleaner backup name.
LOG_BASE=$(printf '%s' "$LOG_BASE" | sed 's|/*$||')

BACKUP_NAME="${LOG_BASE}.${TS}"
BACKUP_PATH="${DEST}/${BACKUP_NAME}"

_info "backup-audit: log       = $LOG ($LOG_TYPE)"
_info "backup-audit: backup    = $BACKUP_PATH"
_info "backup-audit: keep      = $KEEP"

# 1. Create the backup directory.
_run mkdir -p "$DEST"

# 2. Copy.
if [ "$LOG_TYPE" = "file" ]; then
    _run cp -- "$LOG" "$BACKUP_PATH"
else
    _run cp -r -- "$LOG" "$BACKUP_PATH"
fi

_info "backup-audit: copy done"

# 3. Verify the hash chain on the copy.
_info "backup-audit: verifying hash chain …"
if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s evidence --verify-log %s\n' "$MCPWARDEN" "$BACKUP_PATH"
else
    if ! "$MCPWARDEN" evidence --verify-log "$BACKUP_PATH"; then
        _die "hash-chain verification FAILED on backup: $BACKUP_PATH"
    fi
    _info "backup-audit: verification OK"
fi

# 4. Rotate: remove old backups beyond KEEP.
# Backups for this log start with the same base name, e.g. "audit.jsonl.20260101T…".
# We sort by name (which sorts by timestamp because the format is ISO-8601-like),
# newest last, then drop everything after the first KEEP from the tail.
if [ "$KEEP" -gt 0 ]; then
    # List all entries in DEST that start with LOG_BASE. (ls -1 is POSIX)
    COUNT=$(ls -1 -- "$DEST" 2>/dev/null | grep -c "^${LOG_BASE}\." || true)
    REMOVE=$(( COUNT - KEEP ))
    if [ "$REMOVE" -gt 0 ]; then
        _info "backup-audit: rotating $REMOVE old backup(s) (keeping $KEEP)"
        ls -1 -- "$DEST" | grep "^${LOG_BASE}\." | sort | head -n "$REMOVE" | while IFS= read -r old; do
            _info "backup-audit: removing $DEST/$old"
            _run rm -rf -- "${DEST}/${old}"
        done
    fi
fi

_info "backup-audit: done."
