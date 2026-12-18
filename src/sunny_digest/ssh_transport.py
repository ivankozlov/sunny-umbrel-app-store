from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

from .contracts import (
    canonical_digest_bytes,
    canonical_monitor_bytes,
    status_request,
    validate_gate,
    validate_receipt,
    validate_digest_upload,
    validate_monitor_upload,
)
from .storage import Paths


MAX_SSH_RESPONSE_BYTES = 64 * 1024
PROCESS_TERMINATE_GRACE_S = 2.0


async def _terminate_process_inner(process: Any) -> None:
    try:
        process.terminate()
    except ProcessLookupError:
        await process.wait()
        return
    try:
        await asyncio.wait_for(
            process.wait(), timeout=PROCESS_TERMINATE_GRACE_S)
    except (asyncio.TimeoutError, ProcessLookupError):
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()


async def _cleanup_process(
    process: Any, operation: asyncio.Task[Any],
) -> None:
    try:
        await _terminate_process_inner(process)
    finally:
        if not operation.done():
            operation.cancel()
        try:
            await operation
        except BaseException:
            pass


async def _finish_process_cleanup(
    process: Any, operation: asyncio.Task[Any],
) -> bool:
    """Reap a sensitive child fully; report cancellation received meanwhile."""
    cleanup = asyncio.create_task(_cleanup_process(process, operation))
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True
    cleanup.result()
    return cancelled


async def _run_command(args: list[str], stdin: bytes | None = None,
                       timeout: float = 30.0) -> Tuple[int, bytes]:
    process = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    operation = asyncio.create_task(process.communicate(stdin))
    try:
        stdout, _ = await asyncio.wait_for(operation, timeout=timeout)
    except BaseException:
        cleanup_cancelled = await _finish_process_cleanup(process, operation)
        if cleanup_cancelled:
            raise asyncio.CancelledError
        raise
    if len(stdout) > MAX_SSH_RESPONSE_BYTES:
        raise RuntimeError("SSH response exceeds size limit")
    return process.returncode, stdout


async def _bounded_exchange(process: Any, request: bytes) -> bytes:
    if process.stdin is None or process.stdout is None:
        raise RuntimeError("SSH pipes are unavailable")
    process.stdin.write(request)
    await process.stdin.drain()
    process.stdin.close()
    try:
        await process.stdin.wait_closed()
    except (AttributeError, BrokenPipeError, ConnectionResetError):
        pass

    chunks = []
    size = 0
    while True:
        chunk = await process.stdout.read(min(8192, MAX_SSH_RESPONSE_BYTES + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_SSH_RESPONSE_BYTES:
            raise RuntimeError("SSH response exceeds size limit")
    await process.wait()
    return b"".join(chunks)


async def generate_upload_key(paths: Paths, source_id: str) -> Tuple[str, str]:
    if paths.upload_key.exists() or paths.upload_public_key.exists():
        raise RuntimeError("upload key already exists")
    if hasattr(paths, "vault"):
        from .secret_files import generate_encrypted_ed25519
        return generate_encrypted_ed25519(
            paths, "upload_key", "upload_public_key", f"{source_id}@sunny-umbrel")
    args = [
        "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
        f"{source_id}@sunny-umbrel", "-f", str(paths.upload_key),
    ]
    returncode, _ = await _run_command(args, timeout=15)
    if returncode != 0:
        raise RuntimeError("ssh-keygen failed")
    os.chmod(paths.upload_key, 0o600)
    os.chmod(paths.upload_public_key, 0o600)
    public_key = paths.upload_public_key.read_text(encoding="ascii").strip()
    returncode, output = await _run_command(
        ["ssh-keygen", "-lf", str(paths.upload_public_key), "-E", "sha256"], timeout=10)
    if returncode != 0:
        raise RuntimeError("ssh-keygen fingerprint failed")
    fields = output.decode("ascii").strip().split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        raise RuntimeError("ssh-keygen returned an invalid fingerprint")
    return public_key, fields[1]


class SSHTransport:
    def __init__(self, paths: Paths, upload: Dict[str, Any]):
        self.paths = paths
        self.host = upload["host"]
        self.port = int(upload["port"])
        self.user = upload["user"]

    def _args(self, command: str, *, identity=None, known_hosts=None) -> list[str]:
        if command not in ("status-v2", "monitor-upload-v2", "digest-upload-v2",
                           "manual-status-v2", "manual-digest-upload-v2"):
            raise ValueError("unsupported receiver command")
        return [
            "ssh", "-F", "/dev/null", "-T",
            "-i", str(identity if identity is not None else self.paths.upload_key),
            "-p", str(self.port),
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts if known_hosts is not None else self.paths.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "HostKeyAlgorithms=ssh-ed25519",
            "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "PermitLocalCommand=no",
            "-o", "ProxyCommand=none",
            "-o", "ProxyJump=none",
            "-o", "UpdateHostKeys=no",
            "-o", "RequestTTY=no",
            "-o", "LogLevel=ERROR",
            f"{self.user}@{self.host}",
            command,
        ]

    async def _exchange(self, command: str, request: bytes,
                        revoked: asyncio.Event) -> Dict[str, Any]:
        if hasattr(self.paths, "vault"):
            from .secret_files import secret_files
            with secret_files(self.paths.scratch, {
                "identity": self.paths.upload_key.read_bytes(),
                "known_hosts": self.paths.known_hosts.read_bytes(),
            }) as files:
                return await self._exchange_inner(command, request, revoked,
                                                  identity=files["identity"],
                                                  known_hosts=files["known_hosts"])
        return await self._exchange_inner(command, request, revoked)

    async def _exchange_inner(self, command: str, request: bytes,
                              revoked: asyncio.Event, **files) -> Dict[str, Any]:
        if revoked.is_set():
            raise asyncio.CancelledError
        process = await asyncio.create_subprocess_exec(
            *self._args(command, **files), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        exchange = asyncio.create_task(_bounded_exchange(process, request))
        if hasattr(self.paths, "vault"):
            try:
                from .memory_guard import verify_native_child
                verify_native_child(process.pid)
            except BaseException:
                await _finish_process_cleanup(process, exchange)
                raise
        cancelled = asyncio.create_task(revoked.wait())
        try:
            done, _ = await asyncio.wait(
                (exchange, cancelled), timeout=30, return_when=asyncio.FIRST_COMPLETED)
            if cancelled in done and revoked.is_set():
                raise asyncio.CancelledError
            if exchange not in done:
                raise RuntimeError("SSH exchange timed out")
            stdout = exchange.result()
        except BaseException:
            cleanup_cancelled = await _finish_process_cleanup(process, exchange)
            if cleanup_cancelled:
                raise asyncio.CancelledError
            raise
        finally:
            cancelled.cancel()
            await asyncio.gather(cancelled, return_exceptions=True)
        if revoked.is_set():
            # Receipt may already be durable remotely. Keep pending bytes and let the
            # next status-v2 query reconcile the independent stream chain.
            raise asyncio.CancelledError
        if process.returncode != 0:
            raise RuntimeError("SSH forced command failed")
        try:
            value = json.loads(stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise RuntimeError("SSH response is not valid JSON") from None
        if not isinstance(value, dict):
            raise RuntimeError("SSH response root is not an object")
        return value

    async def gate(self, source_id: str, chat_ids: list[int],
                   revoked: asyncio.Event) -> Dict[str, Any]:
        request = status_request(source_id, chat_ids)
        return validate_gate(
            await self._exchange("status-v2", request, revoked), chat_ids)

    async def manual_gate(self, source_id: str, chat_ids: list[int],
                          revoked: asyncio.Event) -> Dict[str, Any]:
        request = status_request(source_id, chat_ids)
        return validate_gate(
            await self._exchange("manual-status-v2", request, revoked), chat_ids)

    async def _upload(self, pending_bytes: bytes, revoked: asyncio.Event,
                      stream: str) -> Dict[str, Any]:
        try:
            upload = json.loads(pending_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise RuntimeError("pending upload is invalid") from None
        if not isinstance(upload, dict):
            raise RuntimeError("pending upload is invalid")
        if stream == "monitor":
            validate_monitor_upload(upload)
            canonical = canonical_monitor_bytes(upload)
            command = "monitor-upload-v2"
        elif stream == "digest":
            validate_digest_upload(upload)
            canonical = canonical_digest_bytes(upload)
            command = "manual-digest-upload-v2" if upload.get("manual") else "digest-upload-v2"
        else:
            raise ValueError("unsupported upload stream")
        if canonical != pending_bytes:
            raise RuntimeError("pending upload bytes are not canonical")
        receipt = await self._exchange(command, pending_bytes, revoked)
        return validate_receipt(receipt, upload, stream)

    async def upload_monitor(self, pending_bytes: bytes,
                             revoked: asyncio.Event) -> Dict[str, Any]:
        return await self._upload(pending_bytes, revoked, "monitor")

    async def upload_digest(self, pending_bytes: bytes,
                            revoked: asyncio.Event) -> Dict[str, Any]:
        return await self._upload(pending_bytes, revoked, "digest")
