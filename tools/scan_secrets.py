#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_secrets.py — офлайн-сканер секретов в дереве файлов.

Сеть не используется нигде: скрипт только читает локальные файлы.
Задачи:
  1. найти утёкшие/оставшиеся ключи в сдачах, архивах, бэкапах, логах;
  2. сгенерировать «манифест утечки» — только sha256 и маскированные
     превью, без открытого текста. Этот манифест потом использует
     verify_fix.py, чтобы подтвердить, что ключи реально ротированы.

Использование:
    python scan_secrets.py <путь> [<путь> ...]
    python scan_secrets.py <путь> --manifest-out leaks.json
    python scan_secrets.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".idea", ".vscode", ".next", "target",
}
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".tif", ".tiff",
    ".pdf", ".zip", ".gz", ".7z", ".rar", ".xz", ".bz2", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".class", ".pyc",
    ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".flac", ".ogg",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
}
MAX_FILE_BYTES = 5 * 1024 * 1024

# Порядок важен: специфичные шаблоны проверяются раньше generic.
SPECIFIC: list[tuple[str, re.Pattern[str]]] = [
    ("github_fine_grained_pat", re.compile(r"github_pat_[A-Za-z0-9_]{22,}")),
    ("github_classic_pat", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("google_oauth_client_secret", re.compile(r"GOCSPX-[A-Za-z0-9_\-]{15,}")),
    ("google_oauth_client_id", re.compile(r"\d{6,}-[a-z0-9]{20,}\.apps\.googleusercontent\.com")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}")),
    ("tavily_api_key", re.compile(r"tvly-[A-Za-z0-9_\-]{20,}")),
    ("anthropic_api_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_project_key", re.compile(r"sk-proj-[A-Za-z0-9_\-]{20,}")),
    ("deepseek_api_key", re.compile(r"\bsk-[0-9a-f]{32}\b")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")),
]

GENERIC = re.compile(
    r"""
    (?P<name>[A-Za-z0-9_]*(?:secret|token|api_?key|passwd|password|passphrase|credential)[A-Za-z0-9_]*)
    \s*[:=]\s*
    ['"]?(?P<value>[A-Za-z0-9_\-+/=.]{16,})['"]?
    """,
    re.IGNORECASE | re.VERBOSE,
)

PLACEHOLDER_HINTS = (
    "change_me", "change-me", "changeme", "example", "sample", "dummy",
    "your_", "yourtoken", "placeholder", "replace_me", "redacted",
    "todo", "xxx", "***", "<", ">", "${",
)

VAR_PREFIX = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*$")


def force_utf8() -> None:
    """Консоль Windows по умолчанию cp1252 — кириллица в отчёте падает."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


@dataclass(frozen=True)
class Finding:
    kind: str
    value: str
    path: str
    line: int
    name: str = ""

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()

    @property
    def preview(self) -> str:
        return mask(self.value)


def mask(value: str) -> str:
    if len(value) <= 12:
        return value[:2] + "…"
    return f"{value[:10]}…{value[-4:]}"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_secret(value: str) -> bool:
    if len(value) < 16:
        return False
    low = value.lower()
    if low in {"true", "false", "none", "null", "localhost"}:
        return False
    if any(h in low for h in PLACEHOLDER_HINTS):
        return False
    # Пути и URL — не секреты, даже если попали в переменную с «key» в имени.
    if "://" in value or value.startswith(("/", "\\", "./", "../", "~")):
        return False
    has_alpha = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    entropy = shannon_entropy(value)
    return entropy >= 3.0 or (has_alpha and has_digit and len(value) >= 24)


def var_name_before(line: str, start: int) -> str:
    m = VAR_PREFIX.search(line[:start])
    return m.group(1) if m else ""


def scan_text(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        spans: list[tuple[int, int]] = []
        candidates: list[tuple[int, int, str, str]] = []

        for kind, rx in SPECIFIC:
            for m in rx.finditer(line):
                candidates.append((m.start(), m.end(), kind, m.group(0)))
                spans.append((m.start(), m.end()))

        for m in GENERIC.finditer(line):
            v_start, v_end = m.start("value"), m.end("value")
            if any(not (v_end <= s or v_start >= e) for s, e in spans):
                continue
            value = m.group("value")
            if not looks_like_secret(value):
                continue
            candidates.append((v_start, v_end, "generic_credential", value))
            spans.append((v_start, v_end))

        for start, _end, kind, value in candidates:
            findings.append(
                Finding(kind=kind, value=value, path=path, line=lineno,
                        name=var_name_before(line, start))
            )
    return findings


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", "replace")


def iter_files(root: Path, include: list[str] | None = None,
               exclude: list[str] | None = None):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if include and not any(path.match(g) for g in include):
                continue
            if exclude and any(path.match(g) for g in exclude):
                continue
            yield path


def find_in_tree(root: Path, include: list[str] | None = None,
                 exclude: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(root, include, exclude):
        text = read_text(path)
        if text is None:
            continue
        findings.extend(scan_text(text, str(path)))
    return findings


def render_table(findings: list[Finding], root: Path) -> str:
    if not findings:
        return "Секретов не найдено."
    rows = []
    for f in findings:
        try:
            rel = os.path.relpath(f.path, root)
        except ValueError:
            rel = f.path
        rows.append([f"{rel}:{f.line}", f.kind, f.name or "-", f.preview, f.digest[:12]])
    headers = ["файл:строка", "тип", "переменная", "превью", "sha256[:12]"]
    widths = [max(len(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    sep = "  "
    out = [sep.join(h.ljust(w) for h, w in zip(headers, widths)), sep.join("-" * w for w in widths)]
    for r in rows:
        out.append(sep.join(str(c).ljust(w) for c, w in zip(r, widths)))
    return "\n".join(out)


def build_manifest(findings: list[Finding], source: str) -> dict:
    unique: dict[str, dict] = {}
    for f in findings:
        d = f.digest
        if d in unique:
            continue
        unique[d] = {
            "kind": f.kind,
            "label": f.name,
            "sha256": d,
            "preview": f.preview,
            "first_seen": f"{f.path}:{f.line}",
        }
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "note": "Только sha256 и маскированные превью. Открытого текста нет.",
        "secrets": sorted(unique.values(), key=lambda e: e["kind"]),
    }


# Образец для self-test собирается из коротких кусков: иначе сам этот файл
# содержал бы строки, которые сканер обязан находить, и скан папки с отчётом
# всегда давал бы ложные срабатывания.
SELF_TEST_SAMPLE = "\n".join([
    "DEEPSEEK_API_KEY=" + "sk-" + "0123456789abcdef0123456789abcdef",
    "ASSISTANT_WEB_TAVILY_API_KEY=" + "tvly-" + "A" * 30,
    "ASSISTANT_GITHUB_TOKEN=" + "github_pat_" + "11ABCDEFG0123456789_" + "abcdefghijklmnop",
    "ASSISTANT_GOOGLE_CALENDAR_CLIENT_SECRET=" + "GOCSPX-" + "FAKEfakeFAKEfake123",
    "ASSISTANT_TELEGRAM_BOT_TOKEN=" + "123456789" + ":" + "AAH" + "f" * 32,
    "CUSTOM_SECRET_KEY=" + "Zx9Kq2LmNp4Rt7Vw1Yb3Cd6Ef8Gh",
    "PLACEHOLDER_TOKEN=" + "change_me_please",
    "TRACE_ENDPOINT=" + "http://localhost:4318",
    "GITHUB_WRITE_ENABLED=true",
])

SELF_TEST_EXPECTED = {"deepseek_api_key", "tavily_api_key", "github_fine_grained_pat",
                      "google_oauth_client_secret", "telegram_bot_token"}


def self_test() -> int:
    # Каталог рядом со скриптом, а не %TEMP%: в песочнице запись в TEMP
    # может быть запрещена, а рядом со скриптом — предсказуемо разрешена.
    tmp = Path(__file__).resolve().parent / ".selftest_tmp"
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        sample = tmp / ".env"
        sample.write_text(SELF_TEST_SAMPLE, encoding="utf-8")
        findings = find_in_tree(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    kinds = {f.kind for f in findings}
    missing = SELF_TEST_EXPECTED - kinds
    leaked_placeholders = [f for f in findings if "change_me" in f.value or f.value == "true"]
    generic = [f for f in findings if f.kind == "generic_credential"]
    print(render_table(findings, Path(tmp)))
    ok = not missing and not leaked_placeholders and len(generic) >= 1
    print()
    print(f"self-test: найдено типов={sorted(kinds)}")
    if missing:
        print(f"ОШИБКА: не найдены {sorted(missing)}", file=sys.stderr)
    if leaked_placeholders:
        print(f"ОШИБКА: отчёт содержит placeholder-значения: {leaked_placeholders}", file=sys.stderr)
    if not generic:
        print("ОШИБКА: не сработал generic-шаблон (ASSISTANT_SECRET_KEY)", file=sys.stderr)
    print("self-test: OK" if ok else "self-test: FAILED")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Офлайн-сканер секретов (без сети).")
    parser.add_argument("paths", nargs="*", help="файлы или каталоги для сканирования")
    parser.add_argument("--manifest-out", help="записать манифест утечки (только sha256)")
    parser.add_argument("--json-out", help="полный результат в JSON")
    parser.add_argument("--include", action="append", help="glob-фильтр включаемых файлов")
    parser.add_argument("--exclude", action="append", help="glob-фильтр исключаемых файлов")
    parser.add_argument("--self-test", action="store_true", help="прогнать встроенную проверку")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="вернуть код 1, если что-то найдено")
    args = parser.parse_args(argv)
    force_utf8()

    if args.self_test:
        return self_test()

    if not args.paths:
        parser.error("укажите путь или --self-test")

    all_findings: list[Finding] = []
    for raw in args.paths:
        root = Path(raw)
        if not root.exists():
            print(f"пропуск: {raw} не существует", file=sys.stderr)
            continue
        if root.is_file():
            text = read_text(root)
            local = scan_text(text, str(root)) if text else []
            base = root.parent
        else:
            local = find_in_tree(root, args.include, args.exclude)
            base = root

        all_findings.extend(local)
        print(f"\n=== {root} ===")
        print(render_table(local, base))

    if args.json_out:
        payload = [{"kind": f.kind, "path": f.path, "line": f.line,
                    "name": f.name, "preview": f.preview, "sha256": f.digest}
                   for f in all_findings]
        Path(args.json_out).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON: {args.json_out}")

    if args.manifest_out:
        manifest = build_manifest(all_findings, source=", ".join(args.paths))
        Path(args.manifest_out).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Манифест: {args.manifest_out} ({len(manifest['secrets'])} уникальных значений)")

    print(f"\nВсего находок: {len(all_findings)} "
          f"(уникальных значений: {len({f.digest for f in all_findings})})")
    return 1 if (args.fail_on_findings and all_findings) else 0


if __name__ == "__main__":
    sys.exit(main())
