"""HMS File Forge — Atomic File Organizer, Reversible Quarantine & Verified Cleaner.

Provides:
    - Atomic JSON/text/binary file writes (sibling temp -> fsync -> non-zero check -> os.replace).
    - Atomic SHA-256 verified file copy with timestamp preservation and `only_if_newer` gating.
    - Reversible Quarantine: instant atomic same-volume rename (or cross-volume SHA-256 verified
      copy + unlink) into `_HMS_QUARANTINE_<ts>` + `restore_manifest.json`.
    - Latest-Only Sort/Copy into a target vault (per-item folder, preserve-relative, or flat).
    - Native Windows Recycle Bin (SHA-256 re-verified `SHFileOperationW` with `FOF_ALLOWUNDO`).
    - Verified Permanent Delete (refuses to delete unless kept copy is re-verified by SHA-256).
    - Safe Post-Cleanup Empty Folder Pruner (never removes protected root folders).
    - Safe Zero-Byte File Cleanup (re-verifies 0-byte size immediately before quarantine/delete).
    - Atomic JSON and CSV report exporters.

Includes isolated `--selftest` driver using `tempfile.TemporaryDirectory()`.
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    from core.scanner import full_sha256_file, human_size
except ImportError:
    from scanner import full_sha256_file, human_size  # type: ignore

logger = logging.getLogger("hms_file_forge.organizer")


def atomic_write_bytes(target: Path, data: bytes) -> None:
    """Write non-empty bytes atomically via sibling temp file, fsync, and os.replace."""
    if not data:
        raise ValueError(f"Refusing to write 0-byte file: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    try:
        with tmp_path.open("wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if tmp_path.stat().st_size != len(data) or tmp_path.stat().st_size <= 0:
            raise IOError(f"Atomic write size check failed for {tmp_path}")
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def atomic_write_json(target: Path, payload: dict) -> None:
    """Serialize payload as UTF-8 JSON and commit atomically."""
    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, raw)


def _same_volume(src: Path, dst_dir: Path) -> bool:
    """Return True if src and dst_dir reside on the exact same filesystem volume/device."""
    try:
        return src.stat().st_dev == dst_dir.stat().st_dev
    except OSError:
        return False


def send_to_recycle_bin(path: Path) -> None:
    """Send an existing file to the Windows Recycle Bin via stdlib ctypes SHFileOperationW."""
    if os.name != "nt":
        raise RuntimeError("Windows Recycle Bin mode is only supported on Windows.")
    resolved = str(path.resolve())
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    FO_DELETE = 3
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_NOERRORUI = 0x0400

    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = resolved + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT

    rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if rc != 0 or op.fAnyOperationsAborted:
        raise OSError(f"SHFileOperationW failed (code={rc}, aborted={op.fAnyOperationsAborted}) for {resolved}")


def prune_empty_dirs(
    touched_dirs: Iterable[Path],
    protected_roots: Optional[Sequence[str]] = None,
) -> List[str]:
    """Walk upward from touched_dirs removing empty folders without ever removing protected roots."""
    protected: Set[str] = set()
    for raw in protected_roots or []:
        if raw and str(raw).strip():
            try:
                protected.add(os.path.normcase(os.path.abspath(str(raw))))
            except OSError:
                continue

    pruned: List[str] = []
    # Sort deepest paths first so child empty folders are removed before parents
    candidates = sorted(
        {d.resolve() for d in touched_dirs if d.exists() and d.is_dir()},
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for start_dir in candidates:
        cur = start_dir
        while True:
            norm = os.path.normcase(os.path.abspath(str(cur)))
            if norm in protected:
                break
            if cur.parent == cur:
                break  # Never touch drive/filesystem root
            if cur.name.lower().startswith("_hms_quarantine_"):
                break
            try:
                if any(cur.iterdir()):
                    break
                cur.rmdir()
                pruned.append(str(cur))
                cur = cur.parent
            except OSError:
                break
    return pruned


def atomic_copy_verified(
    src: Path,
    dst: Path,
    only_if_newer: bool = True,
    chunk_size: int = 4 * 1024 * 1024,
) -> Tuple[str, str]:
    """Copy src to dst atomically with full SHA-256 verification and zero-byte protection."""
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"Source file missing: {src}")
    src_stat = src.stat()
    if src_stat.st_size <= 0:
        raise ValueError(f"Refusing to copy 0-byte source file: {src}")

    if src.resolve() == dst.resolve():
        return ("skipped_same_path", full_sha256_file(src, chunk_size))

    dst.parent.mkdir(parents=True, exist_ok=True)

    if dst.exists():
        dst_stat = dst.stat()
        if dst_stat.st_size == src_stat.st_size:
            src_hash = full_sha256_file(src, chunk_size)
            dst_hash = full_sha256_file(dst, chunk_size)
            if src_hash == dst_hash:
                return ("skipped_identical", src_hash)
        if only_if_newer and dst_stat.st_mtime >= src_stat.st_mtime - 2.0:
            return ("skipped_dst_newer", full_sha256_file(dst, chunk_size))
        write_status = "updated_newer"
    else:
        write_status = "copied"

    tmp_path = dst.with_name(f".{dst.name}.tmp.{os.getpid()}")
    try:
        src_hasher = hashlib.sha256()
        with src.open("rb") as fin, tmp_path.open("wb") as fout:
            while True:
                buf = fin.read(chunk_size)
                if not buf:
                    break
                src_hasher.update(buf)
                fout.write(buf)
            fout.flush()
            os.fsync(fout.fileno())

        expected_hash = src_hasher.hexdigest()
        tmp_size = tmp_path.stat().st_size
        if tmp_size != src_stat.st_size or tmp_size <= 0:
            raise ValueError(f"Size mismatch after copy: src={src_stat.st_size}, tmp={tmp_size}")

        actual_hash = full_sha256_file(tmp_path, chunk_size)
        if actual_hash != expected_hash:
            raise ValueError(f"SHA-256 mismatch for {dst}: expected={expected_hash}, actual={actual_hash}")

        os.utime(tmp_path, (src_stat.st_atime, src_stat.st_mtime))
        os.replace(tmp_path, dst)
        return (write_status, actual_hash)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def sanitize_folder_name(name: str) -> str:
    """Convert a filename stem into a clean, Windows-safe directory name."""
    cleaned = re.sub(r'[<>:"/\\|?*]+', "_", name).strip().rstrip(".")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned or "Untitled"


def _safe_rel_under_quarantine(src: Path) -> Path:
    """Create a collision-free relative path preserving drive letter and folders."""
    resolved = src.resolve()
    drive = resolved.drive.replace(":", "") if resolved.drive else "ROOT"
    parts = [p for p in resolved.parts[1:] if p not in ("\\", "/")]
    return Path(drive, *parts)


def preview_action(
    groups: Sequence[dict],
    mode: str,
    target_dir: str = "",
    sort_layout: str = "per_item_folder",
) -> dict:
    """Build a dry-run preview of planned operations for selected groups before modifying any file."""
    planned: List[dict] = []
    total_bytes = 0
    groups_with_no_keeper = 0
    groups_skipped_unselected = 0

    for grp in groups:
        if not grp.get("selected", True):
            groups_skipped_unselected += 1
            continue
        files = grp.get("files", [])
        keepers = [f for f in files if f.get("keep")]
        dupes = [f for f in files if not f.get("keep")]
        if not keepers:
            groups_with_no_keeper += 1
            continue
        keeper = keepers[0]

        if mode in ("quarantine", "delete_verified", "recycle_verified"):
            for d in dupes:
                planned.append({
                    "group_id": grp["group_id"],
                    "action": mode,
                    "src": d["path"],
                    "kept_reference": keeper["path"],
                    "size": d["size"],
                    "size_human": human_size(d["size"]),
                    "mtime_iso": d.get("mtime_iso", ""),
                })
                total_bytes += d["size"]
        elif mode == "sort_latest":
            base = Path(target_dir) if target_dir.strip() else Path("TARGET_NOT_SET")
            kp = Path(keeper["path"])
            if sort_layout == "per_item_folder":
                dst = base / sanitize_folder_name(kp.stem) / kp.name
            elif sort_layout == "preserve_rel":
                dst = base / keeper.get("rel", kp.name)
            else:
                dst = base / kp.name
            planned.append({
                "group_id": grp["group_id"],
                "action": "sort_latest",
                "src": keeper["path"],
                "dst": str(dst),
                "size": keeper["size"],
                "size_human": human_size(keeper["size"]),
                "mtime_iso": keeper.get("mtime_iso", ""),
            })
            total_bytes += keeper["size"]

    return {
        "mode": mode,
        "target_dir": target_dir,
        "sort_layout": sort_layout,
        "op_count": len(planned),
        "total_bytes": total_bytes,
        "total_human": human_size(total_bytes),
        "groups_with_no_keeper": groups_with_no_keeper,
        "groups_skipped_unselected": groups_skipped_unselected,
        "operations": planned,
    }


def execute_quarantine(
    groups: Sequence[dict],
    quarantine_base_dir: Path,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    prune_empty: bool = False,
    protected_roots: Optional[Sequence[str]] = None,
) -> dict:
    """Safely move redundant duplicates in selected groups into a timestamped quarantine folder.

    Re-verifies each group's kept file exists and matches SHA-256 before moving any duplicate.
    Uses instant atomic `os.replace()` when on the same volume, falling back to `atomic_copy_verified`
    + `unlink()` across different volumes.
    """
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    q_dir = quarantine_base_dir / f"_HMS_QUARANTINE_{ts}"
    q_dir.mkdir(parents=True, exist_ok=True)

    tasks: List[Tuple[str, Path, Path, int]] = []
    for grp in groups:
        if not grp.get("selected", True):
            continue
        files = grp.get("files", [])
        keepers = [f for f in files if f.get("keep")]
        if not keepers:
            continue
        keeper_path = Path(keepers[0]["path"])
        for d in files:
            if not d.get("keep"):
                tasks.append((grp["group_id"], Path(d["path"]), keeper_path, int(d["size"])))

    moved: List[dict] = []
    errors: List[str] = []
    freed_bytes = 0
    keeper_hash_cache: Dict[str, str] = {}

    for idx, (gid, dup_path, keeper_path, sz) in enumerate(tasks, 1):
        if progress_cb:
            progress_cb(idx, len(tasks), str(dup_path))
        try:
            if not dup_path.exists():
                errors.append(f"Skipped missing duplicate: {dup_path}")
                continue
            if not keeper_path.exists() or keeper_path.stat().st_size <= 0:
                errors.append(f"Refused to quarantine {dup_path}: kept file missing/empty ({keeper_path})")
                continue

            k_key = str(keeper_path).lower()
            if k_key not in keeper_hash_cache:
                keeper_hash_cache[k_key] = full_sha256_file(keeper_path)
            dup_hash = full_sha256_file(dup_path)
            if dup_hash != keeper_hash_cache[k_key]:
                errors.append(f"SHA-256 mismatch — refused to quarantine {dup_path} vs kept {keeper_path}")
                continue

            dst = q_dir / _safe_rel_under_quarantine(dup_path)
            dst.parent.mkdir(parents=True, exist_ok=True)

            move_method = "cross_volume_copy"
            verified_hash = dup_hash
            if _same_volume(dup_path, dst.parent) and not dst.exists():
                try:
                    os.replace(dup_path, dst)
                    move_method = "atomic_rename"
                except OSError:
                    move_method = "cross_volume_copy"

            if move_method != "atomic_rename":
                _status, verified_hash = atomic_copy_verified(dup_path, dst, only_if_newer=False)
                if verified_hash != dup_hash:
                    raise ValueError(f"Quarantine copy hash mismatch for {dst}")
                dup_path.unlink()

            freed_bytes += sz
            moved.append({
                "group_id": gid,
                "original_path": str(dup_path),
                "quarantine_path": str(dst),
                "kept_reference": str(keeper_path),
                "size": sz,
                "sha256": verified_hash,
                "move_method": move_method,
            })
        except Exception as exc:
            logger.exception("Quarantine failed for %s", dup_path)
            errors.append(f"{dup_path}: {exc}")

    pruned_dirs = (
        prune_empty_dirs([Path(it["original_path"]).parent for it in moved], protected_roots)
        if prune_empty and moved
        else []
    )
    manifest = {
        "created_at": datetime.now().isoformat(),
        "quarantine_dir": str(q_dir),
        "kind": "duplicates",
        "moved_count": len(moved),
        "freed_bytes": freed_bytes,
        "freed_human": human_size(freed_bytes),
        "pruned_empty_dirs": pruned_dirs,
        "errors": errors,
        "items": moved,
    }
    manifest_path = q_dir / "restore_manifest.json"
    atomic_write_json(manifest_path, manifest)
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def restore_quarantine(manifest_path: Path) -> dict:
    """Restore all files listed in a quarantine `restore_manifest.json` back to their original paths."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Restore manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    restored = 0
    errors: List[str] = []

    for item in manifest.get("items", []):
        q_path = Path(item["quarantine_path"])
        orig_path = Path(item["original_path"])
        expected_sha = item.get("sha256", "")
        is_zero = int(item.get("size", 0)) == 0
        try:
            if not q_path.exists():
                errors.append(f"Missing quarantined file: {q_path}")
                continue
            orig_path.parent.mkdir(parents=True, exist_ok=True)
            if is_zero:
                if q_path.stat().st_size != 0:
                    raise ValueError(f"Expected 0-byte quarantined file: {q_path}")
                if _same_volume(q_path, orig_path.parent):
                    os.replace(q_path, orig_path)
                else:
                    shutil.move(str(q_path), str(orig_path))
                restored += 1
                continue

            if expected_sha:
                actual_sha = full_sha256_file(q_path)
                if actual_sha != expected_sha:
                    raise ValueError(f"Restore SHA-256 mismatch for {orig_path}")

            if _same_volume(q_path, orig_path.parent) and not orig_path.exists():
                try:
                    os.replace(q_path, orig_path)
                    restored += 1
                    continue
                except OSError:
                    pass

            _status, digest = atomic_copy_verified(q_path, orig_path, only_if_newer=False)
            if expected_sha and digest != expected_sha:
                raise ValueError(f"Restore SHA-256 mismatch for {orig_path}")
            q_path.unlink()
            restored += 1
        except Exception as exc:
            errors.append(f"{orig_path}: {exc}")

    return {"restored_count": restored, "errors": errors, "manifest_path": str(manifest_path)}


def execute_recycle_verified(
    groups: Sequence[dict],
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    prune_empty: bool = False,
    protected_roots: Optional[Sequence[str]] = None,
    _recycle_fn: Optional[Callable[[Path], None]] = None,
) -> dict:
    """Send redundant duplicates in selected groups to the Windows Recycle Bin after SHA-256 verification."""
    recycler = _recycle_fn or send_to_recycle_bin
    tasks: List[Tuple[str, Path, Path, int]] = []
    for grp in groups:
        if not grp.get("selected", True):
            continue
        files = grp.get("files", [])
        keepers = [f for f in files if f.get("keep")]
        if not keepers:
            continue
        keeper_path = Path(keepers[0]["path"])
        for d in files:
            if not d.get("keep"):
                tasks.append((grp["group_id"], Path(d["path"]), keeper_path, int(d["size"])))

    recycled: List[dict] = []
    errors: List[str] = []
    freed_bytes = 0
    keeper_hash_cache: Dict[str, str] = {}

    for idx, (gid, dup_path, keeper_path, sz) in enumerate(tasks, 1):
        if progress_cb:
            progress_cb(idx, len(tasks), str(dup_path))
        try:
            if not dup_path.exists():
                continue
            if dup_path.resolve() == keeper_path.resolve():
                errors.append(f"Safety stop: dup path equals kept path ({dup_path})")
                continue
            if not keeper_path.exists() or keeper_path.stat().st_size <= 0:
                errors.append(f"Safety stop: kept file missing/empty ({keeper_path})")
                continue
            k_key = str(keeper_path).lower()
            if k_key not in keeper_hash_cache:
                keeper_hash_cache[k_key] = full_sha256_file(keeper_path)
            dup_hash = full_sha256_file(dup_path)
            if dup_hash != keeper_hash_cache[k_key]:
                errors.append(f"Safety stop: SHA-256 mismatch between {dup_path} and {keeper_path}")
                continue
            recycler(dup_path)
            freed_bytes += sz
            recycled.append({
                "group_id": gid,
                "deleted_path": str(dup_path),
                "kept_reference": str(keeper_path),
                "size": sz,
                "sha256": dup_hash,
            })
        except Exception as exc:
            logger.exception("Recycle failed for %s", dup_path)
            errors.append(f"{dup_path}: {exc}")

    pruned_dirs = (
        prune_empty_dirs([Path(it["deleted_path"]).parent for it in recycled], protected_roots)
        if prune_empty and recycled
        else []
    )
    return {
        "completed_at": datetime.now().isoformat(),
        "recycled_count": len(recycled),
        "freed_bytes": freed_bytes,
        "freed_human": human_size(freed_bytes),
        "pruned_empty_dirs": pruned_dirs,
        "errors": errors,
        "items": recycled,
    }


def execute_delete_verified(
    groups: Sequence[dict],
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    prune_empty: bool = False,
    protected_roots: Optional[Sequence[str]] = None,
) -> dict:
    """Permanently delete redundant duplicates in selected groups ONLY after re-verifying kept SHA-256."""
    tasks: List[Tuple[str, Path, Path, int]] = []
    for grp in groups:
        if not grp.get("selected", True):
            continue
        files = grp.get("files", [])
        keepers = [f for f in files if f.get("keep")]
        if not keepers:
            continue
        keeper_path = Path(keepers[0]["path"])
        for d in files:
            if not d.get("keep"):
                tasks.append((grp["group_id"], Path(d["path"]), keeper_path, int(d["size"])))

    deleted: List[dict] = []
    errors: List[str] = []
    freed_bytes = 0
    keeper_hash_cache: Dict[str, str] = {}

    for idx, (gid, dup_path, keeper_path, sz) in enumerate(tasks, 1):
        if progress_cb:
            progress_cb(idx, len(tasks), str(dup_path))
        try:
            if not dup_path.exists():
                continue
            if dup_path.resolve() == keeper_path.resolve():
                errors.append(f"Safety stop: dup path equals kept path ({dup_path})")
                continue
            if not keeper_path.exists() or keeper_path.stat().st_size <= 0:
                errors.append(f"Safety stop: kept file missing/empty ({keeper_path})")
                continue
            k_key = str(keeper_path).lower()
            if k_key not in keeper_hash_cache:
                keeper_hash_cache[k_key] = full_sha256_file(keeper_path)
            dup_hash = full_sha256_file(dup_path)
            if dup_hash != keeper_hash_cache[k_key]:
                errors.append(f"Safety stop: SHA-256 mismatch between {dup_path} and {keeper_path}")
                continue
            dup_path.unlink()
            freed_bytes += sz
            deleted.append({
                "group_id": gid,
                "deleted_path": str(dup_path),
                "kept_reference": str(keeper_path),
                "size": sz,
                "sha256": dup_hash,
            })
        except Exception as exc:
            logger.exception("Delete failed for %s", dup_path)
            errors.append(f"{dup_path}: {exc}")

    pruned_dirs = (
        prune_empty_dirs([Path(it["deleted_path"]).parent for it in deleted], protected_roots)
        if prune_empty and deleted
        else []
    )
    return {
        "completed_at": datetime.now().isoformat(),
        "deleted_count": len(deleted),
        "freed_bytes": freed_bytes,
        "freed_human": human_size(freed_bytes),
        "pruned_empty_dirs": pruned_dirs,
        "errors": errors,
        "items": deleted,
    }


def execute_sort_latest(
    groups: Sequence[dict],
    target_dir: Path,
    sort_layout: str = "per_item_folder",
    only_if_newer: bool = True,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> dict:
    """Atomically copy + SHA-256 verify each selected group's kept (latest) file into target_dir."""
    preview = preview_action(groups, mode="sort_latest", target_dir=str(target_dir), sort_layout=sort_layout)
    ops = preview["operations"]
    results: List[dict] = []
    errors: List[str] = []
    copied_bytes = 0

    for idx, op in enumerate(ops, 1):
        if progress_cb:
            progress_cb(idx, len(ops), op["src"])
        try:
            status, digest = atomic_copy_verified(Path(op["src"]), Path(op["dst"]), only_if_newer=only_if_newer)
            copied_bytes += op["size"]
            results.append({
                "group_id": op["group_id"],
                "src": op["src"],
                "dst": op["dst"],
                "size": op["size"],
                "sha256": digest,
                "status": status,
            })
        except Exception as exc:
            logger.exception("Sort copy failed for %s", op["src"])
            errors.append(f"{op['src']} -> {op['dst']}: {exc}")

    manifest_path = target_dir / f"_HMS_SORT_MANIFEST_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    summary = {
        "completed_at": datetime.now().isoformat(),
        "target_dir": str(target_dir),
        "sort_layout": sort_layout,
        "processed_count": len(results),
        "processed_bytes": copied_bytes,
        "processed_human": human_size(copied_bytes),
        "errors": errors,
        "items": results,
    }
    atomic_write_json(manifest_path, summary)
    summary["manifest_path"] = str(manifest_path)
    return summary


def execute_zero_byte_cleanup(
    paths: Sequence[str],
    mode: str = "quarantine",
    quarantine_base_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> dict:
    """Safely quarantine or delete verified 0-byte files.

    Re-checks `st_size == 0` immediately before touching each file so any file that
    became non-empty after the scan is never modified.
    """
    if mode not in ("quarantine", "delete"):
        raise ValueError(f"Unsupported zero-byte cleanup mode: {mode}")
    if mode == "quarantine" and quarantine_base_dir is None:
        raise ValueError("quarantine_base_dir is required for zero-byte quarantine.")

    q_dir: Optional[Path] = None
    if mode == "quarantine" and quarantine_base_dir is not None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        q_dir = quarantine_base_dir / f"_HMS_QUARANTINE_{ts}_ZEROBYTE"
        q_dir.mkdir(parents=True, exist_ok=True)

    processed: List[dict] = []
    errors: List[str] = []
    total = len(paths)

    for idx, raw in enumerate(paths, 1):
        p = Path(raw)
        if progress_cb:
            progress_cb(idx, total, str(p))
        try:
            if not p.exists() or not p.is_file():
                errors.append(f"Skipped missing file: {p}")
                continue
            if p.stat().st_size != 0:
                errors.append(f"Safety stop: file is no longer 0 bytes ({p})")
                continue
            if mode == "delete":
                p.unlink()
                processed.append({"deleted_path": str(p), "original_path": str(p), "size": 0})
            else:
                assert q_dir is not None
                dst = q_dir / _safe_rel_under_quarantine(p)
                dst.parent.mkdir(parents=True, exist_ok=True)
                if _same_volume(p, dst.parent):
                    os.replace(p, dst)
                else:
                    shutil.move(str(p), str(dst))
                processed.append({
                    "original_path": str(p),
                    "quarantine_path": str(dst),
                    "size": 0,
                    "sha256": "",
                })
        except Exception as exc:
            errors.append(f"{p}: {exc}")

    result: dict = {
        "completed_at": datetime.now().isoformat(),
        "mode": mode,
        "kind": "zero_byte",
        "processed_count": len(processed),
        "moved_count": len(processed) if mode == "quarantine" else 0,
        "deleted_count": len(processed) if mode == "delete" else 0,
        "freed_bytes": 0,
        "freed_human": "0.00 B",
        "errors": errors,
        "items": processed,
    }
    if mode == "quarantine" and q_dir is not None:
        result["quarantine_dir"] = str(q_dir)
        manifest_path = q_dir / "restore_manifest.json"
        atomic_write_json(manifest_path, result)
        result["manifest_path"] = str(manifest_path)
    return result


def export_report_json(report: dict, out_path: Path) -> Path:
    """Atomically export full scan report as JSON."""
    atomic_write_json(out_path, report)
    return out_path


def export_report_csv(report: dict, out_path: Path) -> Path:
    """Atomically export duplicate groups as a flat CSV spreadsheet."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["group_id", "selected", "hash_type", "digest", "action", "size_bytes", "size_human", "modified", "path"])
    for grp in report.get("groups", []):
        for f in grp.get("files", []):
            writer.writerow([
                grp["group_id"],
                "YES" if grp.get("selected", True) else "SKIP",
                grp["hash_type"],
                grp["digest"],
                "KEEP" if f.get("keep") else "DUPLICATE",
                f["size"],
                human_size(f["size"]),
                f.get("mtime_iso", ""),
                f["path"],
            ])
    atomic_write_bytes(out_path, buf.getvalue().encode("utf-8-sig"))
    return out_path


def run_selftest() -> bool:
    """Run isolated self-tests for same-volume quarantine, restore, unselected skip, zero-byte cleanup, sort, delete, and export."""
    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_a = root / "a" / "song.wav"
            src_b = root / "b" / "song_copy.wav"
            src_c = root / "c" / "song_copy2.wav"
            unselected_a = root / "u" / "keep.wav"
            unselected_b = root / "u" / "dup.wav"
            zero_a = root / "z" / "empty1.wav"
            zero_b = root / "z" / "empty2.wav"
            not_zero = root / "z" / "nonempty.wav"

            for p in (src_a, src_b, src_c, unselected_a, unselected_b, zero_a, zero_b, not_zero):
                p.parent.mkdir(parents=True, exist_ok=True)

            payload = b"RIFF" + os.urandom(4096)
            src_a.write_bytes(payload)
            src_b.write_bytes(payload)
            src_c.write_bytes(payload)
            unselected_a.write_bytes(payload)
            unselected_b.write_bytes(payload)
            zero_a.write_bytes(b"")
            zero_b.write_bytes(b"")
            not_zero.write_bytes(b"DATA")
            digest = full_sha256_file(src_a)

            groups = [
                {
                    "group_id": "sha256_test",
                    "hash_type": "sha256",
                    "digest": digest,
                    "file_size": len(payload),
                    "wasted_bytes": len(payload) * 2,
                    "selected": True,
                    "files": [
                        {"path": str(src_a), "rel": "a/song.wav", "size": len(payload), "mtime_iso": "2026-12-24 12:00:00", "keep": True},
                        {"path": str(src_b), "rel": "b/song_copy.wav", "size": len(payload), "mtime_iso": "2026-12-20 12:00:00", "keep": False},
                        {"path": str(src_c), "rel": "c/song_copy2.wav", "size": len(payload), "mtime_iso": "2026-12-19 12:00:00", "keep": False},
                    ],
                },
                {
                    "group_id": "sha256_skipped",
                    "hash_type": "sha256",
                    "digest": digest,
                    "file_size": len(payload),
                    "wasted_bytes": len(payload),
                    "selected": False,
                    "files": [
                        {"path": str(unselected_a), "rel": "u/keep.wav", "size": len(payload), "mtime_iso": "2026-12-24 12:00:00", "keep": True},
                        {"path": str(unselected_b), "rel": "u/dup.wav", "size": len(payload), "mtime_iso": "2026-12-20 12:00:00", "keep": False},
                    ],
                },
            ]

            # 1. Dry-run skips unselected group
            prev = preview_action(groups, mode="quarantine", target_dir=str(root / "quarantine"))
            assert prev["op_count"] == 2 and prev["groups_skipped_unselected"] == 1

            # 2. Same-volume instant atomic Quarantine + Restore round-trip
            q_base = root / "quarantine"
            q_res = execute_quarantine(groups, q_base)
            assert q_res["moved_count"] == 2 and not q_res["errors"], f"Quarantine failed: {q_res}"
            assert all(it["move_method"] == "atomic_rename" for it in q_res["items"]), f"Expected atomic_rename: {q_res}"
            assert src_a.exists() and not src_b.exists() and not src_c.exists()
            assert unselected_b.exists(), "Unselected group file should not be quarantined"

            r_res = restore_quarantine(Path(q_res["manifest_path"]))
            assert r_res["restored_count"] == 2 and not r_res["errors"], f"Restore failed: {r_res}"
            assert src_b.exists() and src_c.exists()

            # 3. Zero-byte quarantine + restore + delete + safety refusal on non-zero
            zq_res = execute_zero_byte_cleanup([str(zero_a), str(not_zero)], mode="quarantine", quarantine_base_dir=q_base)
            assert zq_res["moved_count"] == 1 and len(zq_res["errors"]) == 1
            assert not zero_a.exists() and not_zero.exists()
            zr_res = restore_quarantine(Path(zq_res["manifest_path"]))
            assert zr_res["restored_count"] == 1 and zero_a.exists()
            zd_res = execute_zero_byte_cleanup([str(zero_a), str(zero_b)], mode="delete")
            assert zd_res["deleted_count"] == 2 and not zero_a.exists() and not zero_b.exists()

            # 4. Sort latest-only into target vault
            vault = root / "vault"
            s_res = execute_sort_latest(groups, vault, sort_layout="per_item_folder")
            assert s_res["processed_count"] == 1 and not s_res["errors"]
            assert (vault / "song" / "song.wav").exists()

            # 5. Verified Recycle Bin (mocked recycler so real OS Recycle Bin is untouched) + Empty Dir Pruner
            recycle_log: List[Path] = []
            def _mock_recycle(p: Path) -> None:
                recycle_log.append(p)
                p.unlink()

            rec_res = execute_recycle_verified(
                groups,
                prune_empty=True,
                protected_roots=[str(root)],
                _recycle_fn=_mock_recycle,
            )
            assert rec_res["recycled_count"] == 2 and len(recycle_log) == 2 and not rec_res["errors"]
            assert src_a.exists() and not src_b.exists() and not src_c.exists()
            assert len(rec_res["pruned_empty_dirs"]) == 2 and not (root / "b").exists() and not (root / "c").exists()
            assert root.exists(), "Protected root must never be pruned"
            assert unselected_b.exists()

            # Recreate src_b & src_c to also test Verified Permanent Delete
            (root / "b").mkdir(exist_ok=True)
            (root / "c").mkdir(exist_ok=True)
            src_b.write_bytes(payload)
            src_c.write_bytes(payload)
            d_res = execute_delete_verified(groups, prune_empty=True, protected_roots=[str(root)])
            assert d_res["deleted_count"] == 2 and not d_res["errors"]
            assert src_a.exists() and not src_b.exists() and not src_c.exists()
            assert not (root / "b").exists() and not (root / "c").exists()
            assert unselected_b.exists()

            # 6. CSV + JSON atomic exports
            rep = {"groups": groups}
            export_report_json(rep, root / "out.json")
            export_report_csv(rep, root / "out.csv")
            assert (root / "out.json").stat().st_size > 0
            assert (root / "out.csv").stat().st_size > 0

        print("organizer.py SELFTEST PASSED: all assertions succeeded.")
        return True
    except Exception as exc:
        print(f"organizer.py SELFTEST FAILED: {exc}", file=sys.stderr)
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HMS File Forge — Organizer Engine")
    parser.add_argument("--selftest", action="store_true", help="Run localized module self-tests")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(0 if run_selftest() else 1)
    parser.print_help()
