"""HMS File Forge — 3-Stage High-Speed Duplicate Scanner Engine.

Stages:
    1. Directory walk with exact folder-name/full-path exclusions, automatic
       `_HMS_QUARANTINE_*` pruning, symlink skipping, and NTFS hardlink dedup.
    2. Byte-size grouping + parallel 3-point 64 KB sample SHA-256 (with SQLite cache).
    3. Optional parallel full-file SHA-256 confirmation on sample-hash collisions.

Includes isolated `--selftest` driver using `tempfile.TemporaryDirectory()`.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

try:
    from core.hash_cache import HashCache
except ImportError:
    from hash_cache import HashCache  # type: ignore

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
    mtime_ns: int = 0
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
    selected: bool = True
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
    keep_strategy: str = "latest"  # "latest" | "shortest_path" | "preferred_root"
    use_cache: bool = True
    cache_db_path: str = ""
    max_workers: int = 4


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
    """Compute a fast 3-point SHA-256 fingerprint (head, middle, tail + file size)."""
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
    """Return True if dir_path matches a quarantine dir, excluded folder name, or excluded path prefix."""
    lname = dir_path.name.lower()
    if lname.startswith("_hms_quarantine_"):
        return True
    if lname in name_exclusions:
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


def _select_keep_winner(
    files: List[FileEntry],
    preferred_keep_root: str = "",
    strategy: str = "latest",
) -> None:
    """Mark exactly one file in the group as keep=True according to strategy and preferred root.

    Strategies:
        - `latest`: newest mtime wins; within 2s tie prefers `preferred_keep_root`, then shortest path.
        - `shortest_path`: shortest path wins; tie-breaks on preferred root then newest mtime.
        - `preferred_root`: any file inside `preferred_keep_root` wins first (newest among them),
          falling back to newest overall if none match.
    """
    pref_norm = os.path.normcase(os.path.abspath(preferred_keep_root)) if preferred_keep_root.strip() else ""

    def _in_pref(entry: FileEntry) -> int:
        if not pref_norm:
            return 0
        norm = os.path.normcase(os.path.abspath(entry.path))
        return 1 if (norm == pref_norm or norm.startswith(pref_norm + os.sep)) else 0

    if strategy == "shortest_path":
        winner = max(files, key=lambda e: (-len(e.path), _in_pref(e), e.mtime, e.path.lower()))
    elif strategy == "preferred_root" and pref_norm:
        in_pref_files = [e for e in files if _in_pref(e)]
        pool = in_pref_files if in_pref_files else files
        winner = max(pool, key=lambda e: (e.mtime, -len(e.path), e.path.lower()))
    else:
        if not pref_norm:
            winner = max(files, key=lambda e: (e.mtime, -len(e.path), e.path.lower()))
        else:
            newest_mtime = max(e.mtime for e in files)
            near_newest = [e for e in files if newest_mtime - e.mtime <= 2.0]
            winner = max(
                near_newest,
                key=lambda e: (_in_pref(e), round(e.mtime / 2.0) * 2.0, -len(e.path), e.path.lower()),
            )

    for entry in files:
        entry.keep = entry.path == winner.path


_VERSION_SUFFIX_RE = re.compile(
    r"(?:\s*[\(\[]\s*(?:copy|\d+)\s*[\)\]]|\s*[-_ ]+\s*(?:copy|v\d+|rev\d+|final|master|mix\d*|draft\d*))+$",
    re.IGNORECASE,
)


def _normalize_family_stem(filename: str) -> str:
    """Normalize a filename stem by removing common version/copy suffixes for family triage."""
    stem = Path(filename).stem.strip()
    cleaned = _VERSION_SUFFIX_RE.sub("", stem).strip(" _-.")
    cleaned = re.sub(r"\s+", " ", cleaned).lower()
    return cleaned if len(cleaned) >= 3 else ""


def _compute_duplicate_folders(all_files: List[FileEntry], groups: List[DuplicateGroup]) -> List[dict]:
    """Identify directories where 100% of files are redundant duplicates with KEEP copies elsewhere."""
    dir_total_files: Dict[str, int] = defaultdict(int)
    for f in all_files:
        dir_total_files[f.dir_path] += 1

    dir_dupe_files: Dict[str, List[Tuple[FileEntry, str, str]]] = defaultdict(list)
    for grp in groups:
        keepers = [f for f in grp.files if f.keep]
        if not keepers:
            continue
        keeper_dir = keepers[0].dir_path
        for f in grp.files:
            if not f.keep and os.path.normcase(f.dir_path) != os.path.normcase(keeper_dir):
                dir_dupe_files[f.dir_path].append((f, keeper_dir, grp.group_id))

    redundant_folders: List[dict] = []
    for dpath, items in dir_dupe_files.items():
        total_in_dir = dir_total_files.get(dpath, 0)
        if total_in_dir <= 0 or len(items) < total_in_dir:
            continue
        reclaim = sum(it[0].size for it in items)
        counterparts = sorted({it[1] for it in items})
        gids = sorted({it[2] for it in items})
        redundant_folders.append({
            "folder_path": dpath,
            "file_count": len(items),
            "reclaimable_bytes": reclaim,
            "reclaimable_human": human_size(reclaim),
            "counterpart_dirs": counterparts[:5],
            "group_ids": gids,
        })

    redundant_folders.sort(key=lambda x: (-x["reclaimable_bytes"], -x["file_count"], x["folder_path"].lower()))
    return redundant_folders[:250]


def _compute_version_families(all_files: List[FileEntry], groups: List[DuplicateGroup]) -> List[dict]:
    """Group non-identical files sharing a normalized stem (e.g. .wav vs .mp3 or versioned copies)."""
    exact_group_by_path: Dict[str, str] = {}
    for grp in groups:
        for f in grp.files:
            exact_group_by_path[f.path] = grp.group_id

    by_stem: Dict[str, List[FileEntry]] = defaultdict(list)
    for f in all_files:
        key = _normalize_family_stem(f.name)
        if key:
            by_stem[key].append(f)

    families: List[dict] = []
    for stem_key, items in by_stem.items():
        if len(items) < 2:
            continue
        # Skip if all files in this stem are already exact duplicates in the same group
        gids = {exact_group_by_path.get(f.path, f"unique:{f.path}") for f in items}
        if len(gids) < 2:
            continue
        exts = sorted({f.ext or "(none)" for f in items})
        # Only surface meaningful version/format families (multi-format OR suffix/size variants)
        names_lower = {f.name.lower() for f in items}
        sizes = {f.size for f in items}
        if len(exts) == 1 and len(names_lower) == 1 and len(sizes) == 1:
            continue
        reason = "format_variants" if len(exts) > 1 else "version_variants"
        items_sorted = sorted(items, key=lambda e: (-e.size, -e.mtime, e.path.lower()))
        total_b = sum(e.size for e in items_sorted)
        families.append({
            "family_key": stem_key,
            "reason": reason,
            "extensions": exts,
            "file_count": len(items_sorted),
            "total_bytes": total_b,
            "total_human": human_size(total_b),
            "files": [
                {
                    "path": e.path,
                    "name": e.name,
                    "ext": e.ext,
                    "size": e.size,
                    "size_human": human_size(e.size),
                    "mtime_iso": e.mtime_iso,
                }
                for e in items_sorted[:20]
            ],
        })

    families.sort(key=lambda x: (-x["total_bytes"], -x["file_count"]))
    return families[:200]


def run_duplicate_scan(
    config: ScanConfig,
    progress_cb: Optional[Callable[[ScanProgress], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> dict:
    """Execute a 3-stage duplicate scan across config.roots while skipping excluded directories."""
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
    seen_inodes: Set[Tuple[int, int]] = set()
    hardlinks_skipped = 0
    symlinks_skipped = 0
    sample_cache_hits = 0
    full_cache_hits = 0

    cache: Optional[HashCache] = None
    if config.use_cache:
        try:
            db_p = Path(config.cache_db_path) if config.cache_db_path.strip() else None
            cache = HashCache(db_p)
        except Exception as exc:
            logger.warning("SQLite hash cache unavailable, continuing without cache: %s", exc)
            cache = None

    workers = max(1, min(16, int(config.max_workers or 4)))

    try:
        emit(force=True)
        last_emit = time.time()

        # Stage 1: Walk directory trees with strict exclusion pruning + symlink/hardlink safety
        for root in valid_roots:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                if cancel_event is not None and cancel_event.is_set():
                    prog.stage = "cancelled"
                    prog.message = "Scan cancelled by user."
                    emit(force=True)
                    return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}

                dp = Path(dirpath)
                kept_dirs: List[str] = []
                for dname in dirnames:
                    sub = dp / dname
                    try:
                        if sub.is_symlink():
                            symlinks_skipped += 1
                            continue
                    except OSError:
                        continue
                    if _is_dir_excluded(sub, name_excls, path_excls):
                        excluded_dirs_skipped.append(str(sub))
                    else:
                        kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in filenames:
                    fp = dp / fname
                    try:
                        if fp.is_symlink():
                            symlinks_skipped += 1
                            continue
                    except OSError:
                        continue

                    norm_key = os.path.normcase(os.path.abspath(str(fp)))
                    if norm_key in seen_paths:
                        continue
                    seen_paths.add(norm_key)

                    ext = fp.suffix.lower()
                    if allowed_exts is not None and ext not in allowed_exts:
                        continue

                    try:
                        st = os.lstat(fp)
                    except OSError as exc:
                        access_errors.append(f"{fp}: {exc}")
                        continue

                    # Deduplicate NTFS/POSIX hardlinks pointing to the exact same underlying file inode
                    if st.st_nlink > 1 and st.st_ino != 0:
                        inode_key = (st.st_dev, st.st_ino)
                        if inode_key in seen_inodes:
                            hardlinks_skipped += 1
                            continue
                        seen_inodes.add(inode_key)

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
                        mtime_ns=st.st_mtime_ns,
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

        # Stage 2: Exact size grouping -> parallel 3-point sample SHA-256 (with SQLite cache)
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
        prog.message = f"Fingerprinting {len(sample_targets):,} size-matched candidates ({workers} workers)..."
        emit(force=True)

        by_sample: Dict[Tuple[int, str], List[FileEntry]] = defaultdict(list)
        to_sample: List[FileEntry] = []
        done_sample = 0

        for entry in sample_targets:
            if cache is not None:
                c_sample, c_full = cache.get(entry.path, entry.size, entry.mtime_ns)
                if c_sample:
                    entry.sample_hash = c_sample
                    if c_full:
                        entry.sha256 = c_full
                    by_sample[(entry.size, c_sample)].append(entry)
                    sample_cache_hits += 1
                    done_sample += 1
                    continue
            to_sample.append(entry)

        if to_sample:
            new_sample_records: List[Tuple[str, int, int, str, str]] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {pool.submit(sample_hash_file, Path(e.path)): e for e in to_sample}
                for fut in as_completed(future_map):
                    if cancel_event is not None and cancel_event.is_set():
                        pool.shutdown(wait=False, cancel_futures=True)
                        prog.stage = "cancelled"
                        prog.message = "Scan cancelled during fingerprinting."
                        emit(force=True)
                        return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
                    entry = future_map[fut]
                    try:
                        sh = fut.result()
                        entry.sample_hash = sh
                        by_sample[(entry.size, sh)].append(entry)
                        new_sample_records.append((entry.path, entry.size, entry.mtime_ns, sh, ""))
                    except OSError as exc:
                        access_errors.append(f"{entry.path}: {exc}")
                    done_sample += 1
                    prog.hashed_count = done_sample
                    prog.current_path = entry.path
                    now = time.time()
                    if now - last_emit >= 0.15 or done_sample == len(sample_targets):
                        frac = done_sample / max(1, len(sample_targets))
                        prog.percent = round(25.0 + frac * (35.0 if config.full_sha256 else 70.0), 1)
                        prog.message = f"Sample-hashed {done_sample:,}/{len(sample_targets):,} candidates (cache hits: {sample_cache_hits:,})..."
                        emit()
                        last_emit = now
            if cache is not None and new_sample_records:
                cache.put_many(new_sample_records)
        elif sample_targets:
            prog.hashed_count = done_sample
            prog.percent = 60.0 if config.full_sha256 else 95.0
            prog.message = f"Sample fingerprints served from cache ({sample_cache_hits:,}/{len(sample_targets):,})."
            emit(force=True)

        sample_groups = [items for items in by_sample.values() if len(items) > 1]

        # Stage 3: Parallel Full SHA-256 confirmation (with SQLite cache)
        final_groups: List[DuplicateGroup] = []
        if config.full_sha256 and sample_groups:
            full_targets = [e for items in sample_groups for e in items]
            prog.stage = "full_hash"
            prog.hashed_total = len(full_targets)
            prog.hashed_count = 0
            prog.percent = 60.0
            prog.message = f"Running full SHA-256 verification on {len(full_targets):,} files ({workers} workers)..."
            emit(force=True)

            by_full: Dict[str, List[FileEntry]] = defaultdict(list)
            to_full: List[FileEntry] = []
            done_full = 0

            for entry in full_targets:
                if entry.sha256:
                    by_full[entry.sha256].append(entry)
                    full_cache_hits += 1
                    done_full += 1
                    continue
                if cache is not None:
                    _cs, c_full = cache.get(entry.path, entry.size, entry.mtime_ns)
                    if c_full:
                        entry.sha256 = c_full
                        by_full[c_full].append(entry)
                        full_cache_hits += 1
                        done_full += 1
                        continue
                to_full.append(entry)

            if to_full:
                new_full_records: List[Tuple[str, int, int, str, str]] = []
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    future_map = {
                        pool.submit(full_sha256_file, Path(e.path), 4 * 1024 * 1024, cancel_event): e
                        for e in to_full
                    }
                    for fut in as_completed(future_map):
                        if cancel_event is not None and cancel_event.is_set():
                            pool.shutdown(wait=False, cancel_futures=True)
                            prog.stage = "cancelled"
                            prog.message = "Scan cancelled during full SHA-256 verification."
                            emit(force=True)
                            return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
                        entry = future_map[fut]
                        try:
                            digest = fut.result()
                            entry.sha256 = digest
                            by_full[digest].append(entry)
                            new_full_records.append((entry.path, entry.size, entry.mtime_ns, entry.sample_hash, digest))
                        except InterruptedError:
                            pool.shutdown(wait=False, cancel_futures=True)
                            prog.stage = "cancelled"
                            prog.message = "Scan cancelled by user."
                            emit(force=True)
                            return {"cancelled": True, "summary": {}, "groups": [], "zero_byte_files": []}
                        except OSError as exc:
                            access_errors.append(f"{entry.path}: {exc}")
                        done_full += 1
                        prog.hashed_count = done_full
                        prog.current_path = entry.path
                        now = time.time()
                        if now - last_emit >= 0.15 or done_full == len(full_targets):
                            frac = done_full / max(1, len(full_targets))
                            prog.percent = round(60.0 + frac * 38.0, 1)
                            prog.message = f"Verified SHA-256 {done_full:,}/{len(full_targets):,} files (cache hits: {full_cache_hits:,})..."
                            emit()
                            last_emit = now
                if cache is not None and new_full_records:
                    cache.put_many(new_full_records)
            elif full_targets:
                prog.hashed_count = done_full
                prog.percent = 98.0
                prog.message = f"Full SHA-256 verified from cache ({full_cache_hits:,}/{len(full_targets):,})."
                emit(force=True)

            for digest, items in by_full.items():
                if len(items) < 2:
                    continue
                items.sort(key=lambda e: (-e.mtime, e.path.lower()))
                _select_keep_winner(items, config.preferred_keep_root, strategy=config.keep_strategy)
                fsize = items[0].size
                final_groups.append(
                    DuplicateGroup(
                        group_id=f"sha256_{digest[:14]}",
                        hash_type="sha256",
                        digest=digest,
                        file_size=fsize,
                        wasted_bytes=fsize * (len(items) - 1),
                        selected=True,
                        files=items,
                    )
                )
        else:
            for items in sample_groups:
                items.sort(key=lambda e: (-e.mtime, e.path.lower()))
                _select_keep_winner(items, config.preferred_keep_root, strategy=config.keep_strategy)
                fsize = items[0].size
                digest = items[0].sample_hash
                final_groups.append(
                    DuplicateGroup(
                        group_id=f"sample_{digest[:14]}",
                        hash_type="sample",
                        digest=digest,
                        file_size=fsize,
                        wasted_bytes=fsize * (len(items) - 1),
                        selected=True,
                        files=items,
                    )
                )

        # Sort duplicate groups by largest reclaimable space first
        final_groups.sort(key=lambda g: (-g.wasted_bytes, -g.file_size))
        total_wasted = sum(g.wasted_bytes for g in final_groups)
        total_dup_files = sum(len(g.files) - 1 for g in final_groups)
        duplicate_folders = _compute_duplicate_folders(all_files, final_groups)
        version_families = _compute_version_families(all_files, final_groups)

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
                "duplicate_folders_count": len(duplicate_folders),
                "version_families_count": len(version_families),
                "zero_byte_count": len(zero_byte_files),
                "excluded_dirs_skipped": len(excluded_dirs_skipped),
                "hardlinks_skipped": hardlinks_skipped,
                "symlinks_skipped": symlinks_skipped,
                "cache_hits": sample_cache_hits + full_cache_hits,
                "access_errors_count": len(access_errors),
                "missing_roots": missing_roots,
            },
            "groups": [asdict(g) for g in final_groups],
            "duplicate_folders": duplicate_folders,
            "version_families": version_families,
            "zero_byte_files": [asdict(z) for z in zero_byte_files],
            "excluded_dirs_skipped": sorted(excluded_dirs_skipped)[:500],
            "access_errors": access_errors[:200],
        }
    finally:
        if cache is not None:
            cache.close()


def run_selftest() -> bool:
    """Run isolated self-tests verifying exclusions, quarantine auto-skip, hardlinks, cache, parallel hashing, and strategies."""
    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_db = root / "test_cache.db"
            (root / "music").mkdir()
            (root / "backup" / "deep").mkdir(parents=True)
            (root / "MAME CHDs (merged)").mkdir()
            (root / "_HMS_QUARANTINE_20261224_120000").mkdir()

            payload_a = b"RIFF" + os.urandom(8192)
            payload_b = b"RIFF" + os.urandom(8192)

            old_file = root / "backup" / "deep" / "track_old.wav"
            new_file = root / "music" / "track_latest.wav"
            unique_file = root / "music" / "unique.wav"
            lossy_variant = root / "music" / "unique.mp3"
            excluded_dup = root / "MAME CHDs (merged)" / "track_excluded.wav"
            quarantined_dup = root / "_HMS_QUARANTINE_20261224_120000" / "track_q.wav"
            zero_file = root / "music" / "empty.wav"
            hardlink_file = root / "music" / "unique_hardlink.wav"

            old_file.write_bytes(payload_a)
            new_file.write_bytes(payload_a)
            unique_file.write_bytes(payload_b)
            lossy_variant.write_bytes(b"ID3" + os.urandom(2048))
            excluded_dup.write_bytes(payload_a)
            quarantined_dup.write_bytes(payload_a)
            zero_file.write_bytes(b"")
            try:
                os.link(unique_file, hardlink_file)
                hardlink_supported = True
            except OSError:
                hardlink_supported = False

            old_ts = time.time() - 7200
            new_ts = time.time() - 10
            os.utime(old_file, (old_ts, old_ts))
            os.utime(new_file, (new_ts, new_ts))

            cfg = ScanConfig(
                roots=[str(root)],
                exclude_dirs=["MAME CHDs (merged)"],
                profile="audio",
                full_sha256=True,
                use_cache=True,
                cache_db_path=str(cache_db),
                max_workers=2,
            )
            report = run_duplicate_scan(cfg)

            assert not report["cancelled"], "Scan should not be cancelled"
            assert report["summary"]["excluded_dirs_skipped"] == 2, f"Expected 2 skipped dirs (excl + quarantine), got {report['summary']}"
            assert report["summary"]["duplicate_groups"] == 1, f"Expected 1 dup group, got {report['summary']}"
            assert report["summary"]["duplicate_folders_count"] == 1, f"Expected 1 redundant folder (backup/deep): {report['duplicate_folders']}"
            assert report["summary"]["version_families_count"] == 1, f"Expected 1 version family (unique.wav/mp3): {report['version_families']}"
            assert report["summary"]["zero_byte_count"] == 1, "Zero-byte file not detected"
            if hardlink_supported:
                assert report["summary"]["hardlinks_skipped"] == 1, f"Hardlink was not deduplicated: {report['summary']}"

            grp = report["groups"][0]
            assert grp["selected"] is True
            assert len(grp["files"]) == 2, "Excluded or quarantined file leaked into duplicate group"
            kept = [f for f in grp["files"] if f["keep"]]
            assert len(kept) == 1 and kept[0]["name"] == "track_latest.wav", "Latest file was not chosen as KEEP"
            assert grp["hash_type"] == "sha256" and len(grp["digest"]) == 64

            # Second scan should hit SQLite cache
            report2 = run_duplicate_scan(cfg)
            assert report2["summary"]["cache_hits"] >= 2, f"Expected SQLite cache hits on repeat scan: {report2['summary']}"

            # Verify shortest_path & preferred_root strategies
            entries = [FileEntry(**f) for f in grp["files"]]
            _select_keep_winner(entries, preferred_keep_root=str(root / "backup"), strategy="preferred_root")
            assert [e.name for e in entries if e.keep] == ["track_old.wav"]
            _select_keep_winner(entries, strategy="shortest_path")
            assert [e.name for e in entries if e.keep] == ["track_latest.wav"]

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
