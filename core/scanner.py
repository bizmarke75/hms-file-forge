"""HMS File Forge — 3-Stage High-Speed Duplicate Scanner Engine.

Stages:
    1. Directory walk with exact folder-name and full-path exclusions (skipping excluded trees completely).
    2. Byte-size grouping + 3-point 64 KB sample SHA-256 (head, middle, tail + size).
    3. Optional full-file SHA-256 confirmation on sample-hash collisions for 100% certainty.

Includes isolated `--selftest` driver using `tempfile.TemporaryDirectory()`.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("hms_file_forge.scanner")

AUDIO_EXTS: Set[str] = {".wav", ".mp3", ".flac", ".m4a", ".ogg", ".aac", ".aiff", ".wma"}
MEDIA_EXTS: Set[str] = AUDIO_EXTS | {
    ".mp4", ".mkv", ".mov", ".avi", ".webm", ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp",
}
ARCHIVE_EXTS: Set[str] = {".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".iso", ".chd"}

EXCLUSION_PRESETS: Dict[str, List[str]] = {
    "emulation_vault": [
        "Thayers Quest DVD",
        "ActionMax",
        "Atmosfear - The Third Dimension",
        "Discworld Noir - ISO",
        "Fright.Fear.Land.upped.For.ArcadePunks.com",
        "MAME (bios-devices)",
        "MAME CHDs (merged)",
        "MAME EXTRAs",
        "Mame Roms - Split",
        "Nebula 2.25b",
        "NESICA GAMES",
        "PS3 Stuff",
        "PSP Stuff",
        "PSX Games",
        "Rom Sets",
        "Teknoparrot",
    ],
    "dev_noise": [
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "build",
        "dist",
        "_internal",
        ".pytest_cache",
        ".mypy_cache",
    ],
}


@dataclass
class FileEntry:
    """Metadata record for a single scanned file."""

    path: str
    root: str
    rel: str
    dir_path: str
    name: str
    ext: str
    size: int
    mtime: float
    mtime_iso: str
    sample_hash: str = ""
    sha256: str = ""
    keep: bool = False


@dataclass
class DuplicateGroup:
    """A verified group of byte-identical duplicate files."""

    group_id: str
    hash_type: str  # "sha256" | "sample"
    digest: str
    file_size: int
    wasted_bytes: int
    files: List[FileEntry] = field(default_factory=list)


@dataclass
class ScanConfig:
    """Configuration options controlling a duplicate scan."""

    roots: List[str]
    exclude_dirs: List[str] = field(default_factory=list)
    profile: str = "all"  # "all" | "audio" | "media" | "archives" | "custom"
    custom_exts: List[str] = field(default_factory=list)
    min_size_bytes: int = 1
    full_sha256: bool = True
    preferred_keep_root: str = ""


@dataclass
class ScanProgress:
    """Live progress snapshot reported to the UI during scanning."""

    stage: str = "idle"  # idle | walking | sample_hash | full_hash | complete | cancelled | error
    percent: float = 0.0
    files_walked: int = 0
    bytes_walked: int = 0
    candidates_found: int = 0
    hashed_count: int = 0
    hashed_total: int = 0
    current_path: str = ""
    elapsed_sec: float = 0.0
    message: str = ""


def human_size(num: int) -> str:
    """Format byte counts into concise human-readable strings."""
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def get_windows_drives() -> List[dict]:
    """Return disk usage telemetry for all mounted drive letters on Windows (or root on POSIX)."""
    drives: List[dict] = []
    if os.name == "nt":
        import string

        for letter in string.ascii_uppercase:
            root = f"{letter}:\\"
            if os.path.exists(root):
                try:
                    usage = shutil.disk_usage(root)
                    drives.append({
                        "drive": f"{letter}:",
                        "root": root,
                        "total_bytes": usage.total,
                        "used_bytes": usage.used,
                        "free_bytes": usage.free,
                        "used_pct": round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0,
                        "total_human": human_size(usage.total),
                        "free_human": human_size(usage.free),
                    })
                except OSError:
                    continue
    else:
        usage = shutil.disk_usage("/")
        drives.append({
            "drive": "/",
            "root": "/",
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "used_pct": round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0,
            "total_human": human_size(usage.total),
            "free_human": human_size(usage.free),
        })
    return drives


def sample_hash_file(path: Path, sample_bytes: int = 65536) -> str:
    """Compute a fast 3-point SHA-256 fingerprint (head, middle, tail + file size).

    Parameters:
        path: Existing file path to fingerprint.
        sample_bytes: Slice size read from each of the 3 positions.

    Returns:
        Hex SHA-256 digest of the sampled slices and size.
    """
    size = path.stat().st_size
    h = hashlib.sha256()
    h.update(str(size).encode("ascii"))
    with path.open("rb") as f:
        h.update(f.read(sample_bytes))
        if size > sample_bytes * 2:
            f.seek(size // 2)
            h.update(f.read(sample_bytes))
        if size > sample_bytes:
            f.seek(max(0, size - sample_bytes))
            h.update(f.read(sample_bytes))
    return h.hexdigest()


def full_sha256_file(
    path: Path,
    chunk_size: int = 4 * 1024 * 1024,
    cancel_event: Optional[threading.Event] = None,
) -> str:
    """Compute the full-file SHA-256 hex digest with optional cancellation support."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("Scan cancelled during full SHA-256 hashing")
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _normalize_exclusions(exclude_dirs: Sequence[str]) -> Tuple[Set[str], Set[str]]:
    """Split exclusions into exact folder-name matches and normalized full-path prefixes."""
    name_exclusions: Set[str] = set()
    path_exclusions: Set[str] = set()
    for raw in exclude_dirs:
        cleaned = raw.strip().strip('"').strip("'").rstrip("\\/")
        if not cleaned:
            continue
        if "\\" in cleaned or "/" in cleaned or ":" in cleaned:
            try:
                path_exclusions.add(os.path.normcase(os.path.abspath(cleaned)))
            except OSError:
                path_exclusions.add(os.path.normcase(cleaned))
        else:
            name_exclusions.add(cleaned.lower())
    return name_exclusions, path_exclusions


def _is_dir_excluded(dir_path: Path, name_exclusions: Set[str], path_exclusions: Set[str]) -> bool:
    """Return True if dir_path matches an excluded folder name or excluded path prefix."""
    if dir_path.name.lower() in name_exclusions:
        return True
    norm = os.path.normcase(os.path.abspath(str(dir_path)))
    for excl in path_exclusions:
        if norm == excl or norm.startswith(excl + os.sep):
            return True
    return False


def _allowed_extensions(config: ScanConfig) -> Optional[Set[str]]:
    """Return set of allowed lowercase extensions for config.profile, or None for all files."""
    if config.profile == "all":
        return None
    if config.profile == "audio":
        return AUDIO_EXTS
    if config.profile == "media":
        return MEDIA_EXTS
    if config.profile == "archives":
        return ARCHIVE_EXTS
    if config.profile == "custom":
        exts = set()
        for raw in config.custom_exts:
            e = raw.strip().lower()
            if e:
                exts.add(e if e.startswith(".") else f".{e}")
        return exts or None
    return None


def _select_keep_winner(files: List[FileEntry], preferred_keep_root: str = "") -> None:
    """Mark exactly one file in the group as keep=True (latest mtime, preferred root tie-break)."""
    pref_norm = os.path.normcase(os.path.abspath(preferred_keep_root)) if preferred_keep_root.strip() else ""

    def score(entry: FileEntry) -> Tuple[int, float, int, str]:
        in_pref = 1 if (pref_norm and os.path.normcase(os.path.abspath(entry.path)).startswith(pref_norm)) else 0
        # Prefer newest timestamp first (within 2s tolerance treat as tie and prefer preferred root, then shorter path)
        rounded_mtime = round(entry.mtime / 2.0) * 2.0
        return (1 if in_pref else 0, rounded_mtime, -len(entry.path), entry.path.lower())

    # If user didn't specify a preferred root, sort strictly by newest mtime first
    if not pref_norm:
        winner = max(files, key=lambda e: (e.mtime, -len(e.path), e.path.lower()))
    else:
        # Newest wins if strictly newer by > 2s; otherwise preferred_keep_root wins
        newest_mtime = max(e.mtime for e in files)
        near_newest = [e for e in files if newest_mtime - e.mtime <= 2.0]
        winner = max(near_newest, key=score)

    for entry in files:
        entry.keep = entry.path == winner.path


def run_duplicate_scan(
    config: ScanConfig,
    progress_cb: Optional[Callable[[ScanProgress], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> dict:
    """Execute a 3-stage duplicate scan across config.roots while skipping excluded directories.

    Parameters:
        config: ScanConfig describing target roots, exclusions, profile, and hashing mode.
        progress_cb: Optional callback invoked periodically with ScanProgress updates.
        cancel_event: Optional threading.Event to abort a running scan cleanly.

    Returns:
        Dictionary with scan summary, duplicate groups, zero-byte files, and skipped/error logs.
    """
    t0 = time.time()
    prog = ScanProgress(stage="walking", message="Indexing directories...")

    def emit(force: bool = False) -> None:
        prog.elapsed_sec = round(time.time() - t0, 2)
        if progress_cb is not None:
            progress_cb(prog)

    name_excls, path_excls = _normalize_exclusions(config.exclude_dirs)
    allowed_exts = _allowed_extensions(config)
    valid_roots: List[Path] = []
    missing_roots: List[str] = []

    for r in config.roots:
        cleaned = r.strip().strip('"').strip("'")
        if not cleaned:
            continue
        p = Path(cleaned)
        if p.exists() and p.is_dir():
            valid_roots.append(p)
        else:
            missing_roots.append(cleaned)

    if not valid_roots:
        raise FileNotFoundError(f"No valid scan directories found. Missing: {missing_roots}")

    all_files: List[FileEntry] = []
    zero_byte_files: List[FileEntry] = []
    excluded_dirs_skipped: List[str] = []
    access_errors: List[str] = []
    seen_paths: Set[str] = set()

    emit(force=True)
    last_emit = time.time()

    # Stage 1: Walk directory trees with strict exclusion pruning
    for root in valid_roots:
        for dirpath, dirnames, filenames in os.walk(root):
            if cancel_event is not None and cancel_event.is_set():
                prog.stage = "cancelled"
                prog.message = "Scan cancelled by user."
                emit(force=True)
                return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}

            dp = Path(dirpath)
            kept_dirs: List[str] = []
            for dname in dirnames:
                sub = dp / dname
                if _is_dir_excluded(sub, name_excls, path_excls):
                    excluded_dirs_skipped.append(str(sub))
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in filenames:
                fp = dp / fname
                norm_key = os.path.normcase(os.path.abspath(str(fp)))
                if norm_key in seen_paths:
                    continue
                seen_paths.add(norm_key)

                ext = fp.suffix.lower()
                if allowed_exts is not None and ext not in allowed_exts:
                    continue

                try:
                    st = fp.stat()
                except OSError as exc:
                    access_errors.append(f"{fp}: {exc}")
                    continue

                entry = FileEntry(
                    path=str(fp),
                    root=str(root),
                    rel=str(fp.relative_to(root)),
                    dir_path=str(dp),
                    name=fname,
                    ext=ext,
                    size=st.st_size,
                    mtime=st.st_mtime,
                    mtime_iso=datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                )
                prog.files_walked += 1
                prog.bytes_walked += st.st_size
                prog.current_path = str(fp)

                if st.st_size == 0:
                    zero_byte_files.append(entry)
                elif st.st_size >= max(1, config.min_size_bytes):
                    all_files.append(entry)

                now = time.time()
                if now - last_emit >= 0.15:
                    prog.percent = 20.0
                    prog.message = f"Indexed {prog.files_walked:,} files ({human_size(prog.bytes_walked)})..."
                    emit()
                    last_emit = now

    # Stage 2: Exact size grouping -> 3-point sample SHA-256
    by_size: Dict[int, List[FileEntry]] = defaultdict(list)
    for entry in all_files:
        by_size[entry.size].append(entry)

    size_candidates = [items for items in by_size.values() if len(items) > 1]
    sample_targets = [e for items in size_candidates for e in items]

    prog.stage = "sample_hash"
    prog.candidates_found = len(sample_targets)
    prog.hashed_total = len(sample_targets)
    prog.hashed_count = 0
    prog.percent = 25.0
    prog.message = f"Fingerprinting {len(sample_targets):,} size-matched candidates..."
    emit(force=True)

    by_sample: Dict[Tuple[int, str], List[FileEntry]] = defaultdict(list)
    for idx, entry in enumerate(sample_targets, 1):
        if cancel_event is not None and cancel_event.is_set():
            prog.stage = "cancelled"
            prog.message = "Scan cancelled during fingerprinting."
            emit(force=True)
            return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
        try:
            sh = sample_hash_file(Path(entry.path))
            entry.sample_hash = sh
            by_sample[(entry.size, sh)].append(entry)
        except OSError as exc:
            access_errors.append(f"{entry.path}: {exc}")
        prog.hashed_count = idx
        prog.current_path = entry.path
        now = time.time()
        if now - last_emit >= 0.15 or idx == len(sample_targets):
            frac = idx / max(1, len(sample_targets))
            prog.percent = round(25.0 + frac * (35.0 if config.full_sha256 else 70.0), 1)
            prog.message = f"Sample-hashed {idx:,}/{len(sample_targets):,} candidates..."
            emit()
            last_emit = now

    sample_groups = [items for items in by_sample.values() if len(items) > 1]

    # Stage 3: Full SHA-256 confirmation (if enabled)
    final_groups: List[DuplicateGroup] = []
    if config.full_sha256 and sample_groups:
        full_targets = [e for items in sample_groups for e in items]
        prog.stage = "full_hash"
        prog.hashed_total = len(full_targets)
        prog.hashed_count = 0
        prog.percent = 60.0
        prog.message = f"Running full SHA-256 verification on {len(full_targets):,} files..."
        emit(force=True)

        by_full: Dict[str, List[FileEntry]] = defaultdict(list)
        for idx, entry in enumerate(full_targets, 1):
            if cancel_event is not None and cancel_event.is_set():
                prog.stage = "cancelled"
                prog.message = "Scan cancelled during full SHA-256 verification."
                emit(force=True)
                return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
            try:
                digest = full_sha256_file(Path(entry.path), cancel_event=cancel_event)
                entry.sha256 = digest
                by_full[digest].append(entry)
            except InterruptedError:
                prog.stage = "cancelled"
                prog.message = "Scan cancelled by user."
                emit(force=True)
                return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
            except OSError as exc:
                access_errors.append(f"{entry.path}: {exc}")
            prog.hashed_count = idx
            prog.current_path = entry.path
            now = time.time()
            if now - last_emit >= 0.15 or idx == len(full_targets):
                frac = idx / max(1, len(full_targets))
                prog.percent = round(60.0 + frac * 38.0, 1)
                prog.message = f"Verified SHA-256 {idx:,}/{len(full_targets):,} files..."
                emit()
                last_emit = now

        for digest, items in by_full.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda e: (-e.mtime, e.path.lower()))
            _select_keep_winner(items, config.preferred_keep_root)
            fsize = items[0].size
            final_groups.append(
                DuplicateGroup(
                    group_id=f"sha256_{digest[:14]}",
                    hash_type="sha256",
                    digest=digest,
                    file_size=fsize,
                    wasted_bytes=fsize * (len(items) - 1),
                    files=items,
                )
            )
    else:
        for items in sample_groups:
            items.sort(key=lambda e: (-e.mtime, e.path.lower()))
            _select_keep_winner(items, config.preferred_keep_root)
            fsize = items[0].size
            digest = items[0].sample_hash
            final_groups.append(
                DuplicateGroup(
                    group_id=f"sample_{digest[:14]}",
                    hash_type="sample",
                    digest=digest,
                    file_size=fsize,
                    wasted_bytes=fsize * (len(items) - 1),
                    files=items,
                )
            )

    # Sort duplicate groups by largest reclaimable space first
    final_groups.sort(key=lambda g: (-g.wasted_bytes, -g.file_size))
    total_wasted = sum(g.wasted_bytes for g in final_groups)
    total_dup_files = sum(len(g.files) - 1 for g in final_groups)

    prog.stage = "complete"
    prog.percent = 100.0
    prog.message = (
        f"Found {len(final_groups):,} duplicate groups ({total_dup_files:,} redundant files, "
        f"{human_size(total_wasted)} reclaimable) in {time.time() - t0:.1f}s."
    )
    emit(force=True)

    return {
        "cancelled": False,
        "scanned_at": datetime.now().isoformat(),
        "elapsed_sec": round(time.time() - t0, 2),
        "config": asdict(config),
        "summary": {
            "files_walked": prog.files_walked,
            "bytes_walked": prog.bytes_walked,
            "bytes_walked_human": human_size(prog.bytes_walked),
            "duplicate_groups": len(final_groups),
            "redundant_files": total_dup_files,
            "reclaimable_bytes": total_wasted,
            "reclaimable_human": human_size(total_wasted),
            "zero_byte_count": len(zero_byte_files),
            "excluded_dirs_skipped": len(excluded_dirs_skipped),
            "access_errors_count": len(access_errors),
            "missing_roots": missing_roots,
        },
        "groups": [asdict(g) for g in final_groups],
        "zero_byte_files": [asdict(z) for z in zero_byte_files],
        "excluded_dirs_skipped": sorted(excluded_dirs_skipped)[:500],
        "access_errors": access_errors[:200],
    }


def run_selftest() -> bool:
    """Run isolated self-tests verifying exclusions, 3-stage hashing, zero-byte detection, and keep-latest."""
    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "music").mkdir()
            (root / "backup").mkdir()
            (root / "MAME CHDs (merged)").mkdir()

            payload_a = b"RIFF" + os.urandom(8192)
            payload_b = b"RIFF" + os.urandom(8192)

            old_file = root / "backup" / "track_old.wav"
            new_file = root / "music" / "track_latest.wav"
            unique_file = root / "music" / "unique.wav"
            excluded_dup = root / "MAME CHDs (merged)" / "track_excluded.wav"
            zero_file = root / "music" / "empty.wav"

            old_file.write_bytes(payload_a)
            new_file.write_bytes(payload_a)
            unique_file.write_bytes(payload_b)
            excluded_dup.write_bytes(payload_a)
            zero_file.write_bytes(b"")

            old_ts = time.time() - 7200
            new_ts = time.time() - 10
            os.utime(old_file, (old_ts, old_ts))
            os.utime(new_file, (new_ts, new_ts))

            cfg = ScanConfig(
                roots=[str(root)],
                exclude_dirs=["MAME CHDs (merged)"],
                profile="audio",
                full_sha256=True,
            )
            report = run_duplicate_scan(cfg)

            assert not report["cancelled"], "Scan should not be cancelled"
            assert report["summary"]["excluded_dirs_skipped"] == 1, "Excluded dir not skipped"
            assert report["summary"]["duplicate_groups"] == 1, f"Expected 1 dup group, got {report['summary']}"
            assert report["summary"]["zero_byte_count"] == 1, "Zero-byte file not detected"

            grp = report["groups"][0]
            assert len(grp["files"]) == 2, "Excluded file leaked into duplicate group"
            kept = [f for f in grp["files"] if f["keep"]]
            assert len(kept) == 1 and kept[0]["name"] == "track_latest.wav", "Latest file was not chosen as KEEP"
            assert grp["hash_type"] == "sha256" and len(grp["digest"]) == 64

            # Verify cancellation works cleanly
            ev = threading.Event()
            ev.set()
            cancelled_rep = run_duplicate_scan(cfg, cancel_event=ev)
            assert cancelled_rep["cancelled"] is True

        print("scanner.py SELFTEST PASSED: all assertions succeeded.")
        return True
    except Exception as exc:
        print(f"scanner.py SELFTEST FAILED: {exc}", file=sys.stderr)
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HMS File Forge — Scanner Engine")
    parser.add_argument("--selftest", action="store_true", help="Run localized module self-tests")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(0 if run_selftest() else 1)
    parser.print_help()
