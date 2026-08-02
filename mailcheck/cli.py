from __future__ import annotations

import argparse
import asyncio
import csv
import os
import sys
import time

import httpx
from rich.console import Console
from rich.table import Table
from tqdm import tqdm

from . import __version__
from .verifier import EmailVerifier, VerificationResult


class RateLimiter:
    def __init__(self, capacity: float = 10, refill: float = 10) -> None:
        self._capacity = capacity
        self._refill = refill
        self._tokens = capacity
        self._last = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                self._tokens = min(self._capacity, self._tokens + (now - self._last) * self._refill)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                wait = (1 - self._tokens) / self._refill
                self._tokens = 0
            await asyncio.sleep(wait)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcheck",
        description=f"mailcheck {__version__} - CLI de validación de emails: sintaxis, MX, desechables, role accounts, catch-all y scoring.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Verifica un único email")
    p_check.add_argument("email", help="Email a verificar")
    p_check.add_argument("--no-smtp", action="store_true", help="Omite la comprobación SMTP")
    p_check.set_defaults(func=_cmd_check)

    p_bulk = sub.add_parser("bulk", help="Verifica una lista de emails desde un CSV")
    p_bulk.add_argument("input", help="CSV de entrada")
    p_bulk.add_argument("-o", "--output", required=True, help="CSV de salida")
    p_bulk.add_argument("-w", "--workers", type=int, default=20, help="Número de verificaciones en paralelo (por defecto: 20)")
    p_bulk.add_argument("--no-smtp", action="store_true", help="Omite la comprobación SMTP")
    p_bulk.add_argument("--strict", action="store_true", help="Cuenta los emails arriesgados como inválidos en el resumen")
    p_bulk.add_argument("--email-column", metavar="COL", help="Nombre de la columna que contiene el email")
    p_bulk.add_argument("--limit", type=int, metavar="N", help="Verifica solo las primeras N filas")
    p_bulk.set_defaults(func=_cmd_bulk)

    p_push = sub.add_parser("push-mailrelay", help="Sube los emails verificados a Mailrelay")
    p_push.add_argument("csv", help="CSV de salida del comando bulk")
    p_push.add_argument("--api-key", required=True, help="Token de API de Mailrelay")
    p_push.add_argument("--group-id", type=int, required=True, help="ID del grupo de Mailrelay")
    p_push.add_argument("--filter", choices=["valid", "valid+risky", "all"], default="valid", help="Filtro de estados a subir (por defecto: valid)")
    p_push.set_defaults(func=_cmd_push)

    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    verifier = EmailVerifier(check_smtp=not args.no_smtp)
    result = asyncio.run(verifier.verify(args.email))

    console = Console()
    table = Table(show_header=True, header_style="bold")
    table.add_column("Email")
    table.add_column("Status")
    table.add_column("Reason")
    table.add_column("Score")
    table.add_column("Catch-all")
    table.add_column("Suggestion")
    table.add_row(
        result.email,
        result.status,
        result.reason,
        str(result.score),
        "si" if result.catch_all else "no",
        result.suggestion or "-",
    )
    console.print(table)

    return {"valid": 0, "risky": 1, "invalid": 2}.get(result.status, 1)


def _detect_columns(fieldnames: list[str], email_override: str | None) -> tuple[str | None, str | None, str | None]:
    lower = {fn.strip().lower(): fn for fn in fieldnames}

    if email_override:
        if email_override.lower() not in lower:
            return None, None, None
        email_col = lower[email_override.lower()]
    else:
        email_col = next((lower[k] for k in lower if "email" in k), None)

    empresa_col = next((lower[k] for k in lower if "empresa" in k or "company" in k), None)
    web_col = next((lower[k] for k in lower if k == "web" or "website" in k), None)
    return email_col, empresa_col, web_col


def _cmd_bulk(args: argparse.Namespace) -> int:
    if not os.path.exists(args.input):
        print(f"error: archivo no encontrado: {args.input}", file=sys.stderr)
        return 2

    with open(args.input, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    email_col, empresa_col, web_col = _detect_columns(fieldnames, args.email_column)
    if args.email_column and email_col is None:
        print(f"error: la columna '{args.email_column}' no existe en el CSV", file=sys.stderr)
        return 2
    if email_col is None:
        print("error: no se encontró una columna de email en el CSV", file=sys.stderr)
        return 2

    if args.limit is not None:
        rows = rows[: args.limit]

    async def _run() -> list[VerificationResult]:
        verifier = EmailVerifier(check_smtp=not args.no_smtp)
        sem = asyncio.Semaphore(max(1, args.workers))

        async def verify_one(index: int, row: dict[str, str]) -> tuple[int, VerificationResult]:
            async with sem:
                empresa = row.get(empresa_col) if empresa_col else None
                web = row.get(web_col) if web_col else None
                return index, await verifier.verify(
                    row.get(email_col, "") or "",
                    company_domain=empresa,
                    website=web,
                )

        tasks = [asyncio.create_task(verify_one(i, row)) for i, row in enumerate(rows)]
        results: list[VerificationResult | None] = [None] * len(rows)
        for fut in tqdm(asyncio.as_completed(tasks), total=len(rows), desc="Verificando", unit="emails"):
            index, result = await fut
            results[index] = result
        return [r for r in results if r is not None]

    results = asyncio.run(_run())

    new_fieldnames = fieldnames + ["mc_status", "mc_reason", "mc_score", "mc_catch_all", "mc_suggestion"]
    with open(args.output, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=new_fieldnames)
        writer.writeheader()
        for row, result in zip(rows, results):
            out = dict(row)
            out["mc_status"] = result.status
            out["mc_reason"] = result.reason
            out["mc_score"] = result.score
            out["mc_catch_all"] = "si" if result.catch_all else "no"
            out["mc_suggestion"] = result.suggestion or ""
            writer.writerow(out)

    total = len(results)
    valid = sum(1 for r in results if r.status == "valid")
    risky = sum(1 for r in results if r.status == "risky")
    invalid = sum(1 for r in results if r.status == "invalid")
    catch_all = sum(1 for r in results if r.catch_all)
    if args.strict:
        invalid += risky
        risky = 0
    title = "Resultados (strict):" if args.strict else "Resultados:"
    print(f"{title} total={total} | valid={valid} | risky={risky} | invalid={invalid} | catch_all={catch_all}")
    return 0


def _cmd_push(args: argparse.Namespace) -> int:
    if not os.path.exists(args.csv):
        print(f"error: archivo no encontrado: {args.csv}", file=sys.stderr)
        return 2

    with open(args.csv, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    email_col, _, _ = _detect_columns(fieldnames, None)
    if email_col is None:
        print("error: no se encontró una columna de email en el CSV", file=sys.stderr)
        return 2

    filter_set = {
        "valid": {"valid"},
        "valid+risky": {"valid", "risky"},
        "all": {"valid", "risky", "invalid"},
    }[args.filter]

    to_upload = []
    omitted = 0
    for row in rows:
        status = (row.get("mc_status") or "").strip().lower()
        email = (row.get(email_col) or "").strip()
        if not status or status not in filter_set or not email:
            omitted += 1
            continue
        to_upload.append(email)

    async def _run() -> tuple[int, int]:
        limiter = RateLimiter()
        sem = asyncio.Semaphore(10)
        uploaded = 0
        failed = 0

        async def upload(client: httpx.AsyncClient, email: str) -> None:
            nonlocal uploaded, failed
            async with sem:
                await limiter.acquire()
                try:
                    resp = await client.post(
                        "https://api.mailrelay.com/v1/subscribers",
                        headers={
                            "X-AUTH-TOKEN": args.api_key,
                            "Content-Type": "application/json",
                        },
                        json={"email": email, "groups": [args.group_id]},
                    )
                except httpx.HTTPError:
                    failed += 1
                    return
                if resp.status_code >= 400:
                    failed += 1
                else:
                    uploaded += 1

        async with httpx.AsyncClient(timeout=15) as client:
            await asyncio.gather(*(upload(client, email) for email in to_upload))
        return uploaded, failed

    uploaded, failed = asyncio.run(_run())

    print(f"Omitidos (fuera de filtro): {omitted}")
    print(f"Subidos: {uploaded}")
    print(f"Fallidos: {failed}")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
