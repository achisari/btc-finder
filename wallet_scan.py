#!/usr/bin/env python3
"""
BTC Wallet Recovery Scanner (MVP)

Uso orientado a recuperación en discos propios/autorizados.
Escanea una unidad en Windows buscando candidatos relacionados con wallets
por ruta, nombre/extensión y contenido textual por palabras clave.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import fnmatch
import json
import os
import re
import string
import sys
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple


TEXT_EXTENSIONS_DEFAULT = {
    ".txt",
    ".md",
    ".json",
    ".csv",
    ".log",
    ".ini",
    ".conf",
    ".yaml",
    ".yml",
    ".xml",
    ".rtf",
}

HIGH_SIGNAL_EXTENSIONS = {
    ".txt",
    ".md",
    ".json",
    ".csv",
    ".dat",
    ".wallet",
    ".key",
    ".keys",
    ".bak",
}


@dataclass
class MatchResult:
    path: str
    size_bytes: int
    modified_time: str
    score: int
    reasons: List[str]


def load_patterns(path: Path) -> Dict:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data


def list_windows_drives() -> List[str]:
    drives = []
    for letter in string.ascii_uppercase:
        drive = f"{letter}:\\"
        if os.path.exists(drive):
            drives.append(f"{letter}:")
    return drives


def normalize_path(p: str) -> str:
    return p.replace("/", "\\").lower()


def choose_drive_interactive() -> str:
    drives = list_windows_drives()
    if not drives:
        raise RuntimeError("No se detectaron unidades en Windows.")

    print("Unidades disponibles:")
    for i, d in enumerate(drives, 1):
        print(f"  {i}) {d}")

    while True:
        choice = input("Seleccioná número de unidad a escanear: ").strip()
        if not choice.isdigit():
            print("Entrada inválida. Ingresá un número.")
            continue
        idx = int(choice)
        if 1 <= idx <= len(drives):
            return drives[idx - 1]
        print("Número fuera de rango.")


def compile_regexes(patterns: Dict) -> List[re.Pattern]:
    regex_list = patterns.get("content_regex", [])
    compiled = []
    for r in regex_list:
        try:
            compiled.append(re.compile(r, re.IGNORECASE | re.UNICODE))
        except re.error:
            pass
    return compiled


def should_scan_content(ext: str, size_bytes: int, max_read_mb: int, text_extensions: Set[str]) -> bool:
    if size_bytes > max_read_mb * 1024 * 1024:
        return False
    if ext in text_extensions:
        return True
    # Para extensiones objetivo no-texto igualmente intentamos leer por si contienen texto.
    return False


def read_text_safely(path: Path) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def safe_print(line: str) -> None:
    """Imprime texto tolerando consolas Windows con cp1252."""
    try:
        print(line)
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "utf-8"
        safe_line = line.encode(enc, errors="replace").decode(enc, errors="replace")
        print(safe_line)


def build_candidate_paths_quick(drive: str, patterns: Dict) -> List[Path]:
    roots = []

    users_root = Path(drive + "\\Users")
    if users_root.exists():
        for user_dir in users_root.iterdir():
            if not user_dir.is_dir():
                continue
            roots.extend(
                [
                    user_dir / "Desktop",
                    user_dir / "Documents",
                    user_dir / "Downloads",
                    user_dir / "AppData" / "Roaming",
                    user_dir / "AppData" / "Local",
                ]
            )

    # Expansión simple de rutas conocidas (con y sin wildcard '*')
    drive_root = Path(drive + "\\")
    for rel in patterns.get("known_wallet_paths", []):
        rel_win = rel.replace("/", "\\")
        if "*" in rel_win:
            glob_pat = rel_win.replace("\\", "/")
            try:
                for p in drive_root.glob(glob_pat):
                    roots.append(p)
            except Exception:
                pass
        else:
            p = drive_root / Path(rel_win)
            roots.append(p)

    # Remueve duplicados conservando orden
    seen = set()
    unique_roots = []
    for p in roots:
        key = str(p).lower()
        if key not in seen and p.exists():
            seen.add(key)
            unique_roots.append(p)
    return unique_roots


def iter_files(base_paths: Iterable[Path], excludes: Set[str]) -> Iterable[Path]:
    excludes_lower = {x.strip().lower() for x in excludes if x.strip()}

    for base in base_paths:
        for root, dirs, files in os.walk(base, topdown=True):
            root_path = normalize_path(root)

            dirs[:] = [
                d
                for d in dirs
                if not any(ex in normalize_path(os.path.join(root, d)) for ex in excludes_lower)
            ]

            if any(ex in root_path for ex in excludes_lower):
                continue

            for fn in files:
                yield Path(root) / fn


def analyze_file(
    path: Path,
    patterns: Dict,
    compiled_regexes: List[re.Pattern],
    max_read_mb: int,
    text_extensions: Set[str],
    mode: str,
    focus_text: bool,
) -> Optional[MatchResult]:
    try:
        stat = path.stat()
    except Exception:
        return None

    size_bytes = stat.st_size
    modified_time = datetime.fromtimestamp(stat.st_mtime).isoformat(sep=" ", timespec="seconds")
    file_name = path.name.lower()
    ext = path.suffix.lower()
    path_norm = normalize_path(str(path))

    if focus_text and ext not in text_extensions:
        return None

    score = 0
    reasons: List[str] = []

    # 1) Rutas conocidas
    for rel in patterns.get("known_wallet_paths", []):
        rel_norm = normalize_path(rel)
        if "*" in rel_norm:
            matched = fnmatch.fnmatch(path_norm, f"*{rel_norm}*")
        else:
            matched = rel_norm in path_norm
        if matched:
            score += int(patterns.get("weights", {}).get("known_path", 50))
            reasons.append(f"known_path:{rel}")
            break

    # 2) Nombres objetivo
    for n in patterns.get("target_filenames", []):
        if n.lower() in file_name:
            score += int(patterns.get("weights", {}).get("filename", 20))
            reasons.append(f"filename:{n}")

    # 3) Extensión objetivo
    if ext in {e.lower() for e in patterns.get("target_extensions", [])}:
        score += int(patterns.get("weights", {}).get("extension", 10))
        reasons.append(f"extension:{ext}")

    # 4) Contenido textual
    if should_scan_content(ext, size_bytes, max_read_mb, text_extensions):
        text = read_text_safely(path)
        if text:
            text_lower = text.lower()

            kw_hits = 0
            for kw in patterns.get("content_keywords", []):
                if kw.lower() in text_lower:
                    kw_hits += 1
            if kw_hits:
                score += kw_hits * int(patterns.get("weights", {}).get("keyword", 5))
                reasons.append(f"keywords:{kw_hits}")

            rx_hits = 0
            for rx in compiled_regexes:
                if rx.search(text):
                    rx_hits += 1
            if rx_hits:
                score += rx_hits * int(patterns.get("weights", {}).get("regex", 8))
                reasons.append(f"regex:{rx_hits}")

    if score <= 0:
        return None

    # En quick evitamos ruido: no devolver resultados por "solo extensión".
    if mode == "quick":
        has_known_path = any(reason.startswith("known_path:") for reason in reasons)
        has_filename = any(reason.startswith("filename:") for reason in reasons)
        has_keywords = any(reason.startswith("keywords:") for reason in reasons)
        has_regex = any(reason.startswith("regex:") for reason in reasons)

        # Priorización fuerte para quick:
        # - contenido con keywords/regex SIEMPRE
        # - rutas conocidas SIEMPRE
        # - filename solo si además la extensión es de alta señal (evita ruido en PDF/DOC)
        has_very_strong_signal = (
            has_keywords
            or has_regex
            or has_known_path
            or (has_filename and ext in HIGH_SIGNAL_EXTENSIONS)
        )

        if not has_very_strong_signal:
            return None

    return MatchResult(
        path=str(path),
        size_bytes=size_bytes,
        modified_time=modified_time,
        score=score,
        reasons=reasons,
    )


def print_results(results: List[MatchResult], top_n: int = 300) -> None:
    if not results:
        print("\nNo se encontraron candidatos con los patrones actuales.")
        return

    results_sorted = sorted(results, key=lambda r: (-r.score, -r.size_bytes, r.path))
    safe_print(f"\nTotal candidatos: {len(results_sorted)}")
    safe_print(f"Mostrando hasta {top_n} resultados:\n")

    header = f"{'SCORE':<7} {'SIZE(B)':>12} {'MODIFIED':<19} {'REASON':<35} PATH"
    safe_print(header)
    safe_print("-" * min(len(header) + 80, 180))

    for r in results_sorted[:top_n]:
        reason = ",".join(r.reasons)
        if len(reason) > 34:
            reason = reason[:31] + "..."
        safe_print(f"{r.score:<7} {r.size_bytes:>12} {r.modified_time:<19} {reason:<35} {r.path}")


def save_csv(results: List[MatchResult], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = output_dir / f"scan_results_{ts}.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["path", "size_bytes", "modified_time", "score", "reasons"])
        for r in sorted(results, key=lambda x: -x.score):
            w.writerow([r.path, r.size_bytes, r.modified_time, r.score, "|".join(r.reasons)])
    return out


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scanner simple para archivos potencialmente relacionados con wallets.")
    parser.add_argument("--drive", help="Unidad Windows, ej: D:")
    parser.add_argument("--mode", choices=["quick", "deep"], default="quick", help="Modo de escaneo")
    parser.add_argument("--patterns", default="patterns.json", help="Ruta al JSON de patrones")
    parser.add_argument("--max-read-mb", type=int, default=10, help="Tamaño máximo para leer contenido textual")
    parser.add_argument("--threads", type=int, default=8, help="Cantidad de hilos para análisis")
    parser.add_argument(
        "--exclude",
        default="System Volume Information,$Recycle.Bin,Windows\\WinSxS",
        help="Nombres/rutas parciales a excluir separadas por coma",
    )
    parser.add_argument("--save-csv", action="store_true", help="Guarda además resultados en CSV (results/)" )
    parser.add_argument("--top", type=int, default=300, help="Cantidad máxima a mostrar en consola")
    parser.add_argument("--min-score", type=int, default=0, help="Filtra resultados con score menor a este valor")
    parser.add_argument(
        "--focus-text",
        action="store_true",
        help="Prioriza archivos textuales (txt/md/json/csv/log/etc.) para reducir ruido",
    )
    return parser.parse_args()


def main() -> int:
    # Evita crashes por caracteres no representables en codepages Windows.
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass

    args = parse_args()

    patterns_path = Path(args.patterns)
    if not patterns_path.exists():
        print(f"ERROR: no existe archivo de patrones: {patterns_path}")
        return 1

    patterns = load_patterns(patterns_path)
    compiled_regexes = compile_regexes(patterns)
    text_exts = {e.lower() for e in patterns.get("text_extensions", [])} or TEXT_EXTENSIONS_DEFAULT

    drive = args.drive
    if not drive:
        drive = choose_drive_interactive()
    drive = drive.rstrip("\\/")

    if len(drive) != 2 or drive[1] != ":":
        print("ERROR: formato de unidad inválido. Ejemplo válido: D:")
        return 1

    drive_root = Path(drive + "\\")
    if not drive_root.exists():
        print(f"ERROR: la unidad no existe o no está montada: {drive}")
        return 1

    excludes = {x.strip() for x in args.exclude.split(",") if x.strip()}

    if args.mode == "quick":
        base_paths = build_candidate_paths_quick(drive, patterns)
        if not base_paths:
            base_paths = [drive_root]
    else:
        base_paths = [drive_root]

    print("=" * 72)
    print("BTC Wallet Scanner MVP")
    print(f"Unidad: {drive}")
    print(f"Modo: {args.mode}")
    print(f"Base paths: {len(base_paths)}")
    print(f"Threads: {args.threads}")
    print(f"Max read MB: {args.max_read_mb}")
    print("=" * 72)

    file_iter = iter_files(base_paths, excludes)
    results: List[MatchResult] = []
    lock = threading.Lock()

    def worker(p: Path) -> Optional[MatchResult]:
        return analyze_file(
            p,
            patterns=patterns,
            compiled_regexes=compiled_regexes,
            max_read_mb=args.max_read_mb,
            text_extensions=text_exts,
            mode=args.mode,
            focus_text=args.focus_text,
        )

    scanned = 0
    print_every = 5000

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as ex:
        for i, r in enumerate(ex.map(worker, file_iter, chunksize=50), 1):
            scanned = i
            if r:
                with lock:
                    results.append(r)
            if i % print_every == 0:
                print(f"[progreso] archivos analizados: {i} | hits: {len(results)}")

    if args.min_score > 0:
        results = [r for r in results if r.score >= args.min_score]

    print_results(results, top_n=args.top)

    if args.save_csv:
        out = save_csv(results, Path("results"))
        print(f"\nCSV guardado en: {out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
