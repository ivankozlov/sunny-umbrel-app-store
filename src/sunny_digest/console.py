"""Owner console commands; bootstrap output is not an application log."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path

from .authn import WebAuthnAuthorizer
from .migrate_vault import legacy_inventory, write_manifest
from .storage import Paths, atomic_write_json, read_json
from .web import IPCClient


def bind_owner(paths, raw, *, apply=False):
    """Provision via trusted console stdin only. Never print or replace a pin."""
    from .relogin import _owner_pin
    try:
        pin = json.loads(raw)
        source = str(uuid.UUID(pin["source_id"]))
        if (len(raw) > 512 or set(pin) != {"source_id", "sha256"} or source != pin["source_id"]
                or not re.fullmatch("[0-9a-f]{64}", pin["sha256"])):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("invalid owner binding") from None
    watch = read_json(paths.watch_state, max_bytes=64 * 1024)
    if (watch.get("source_id") != source or watch.get("phase") != "active"
            or not (paths.private_dir / "vault.json").is_file() or paths.revocation_warning.exists()):
        raise ValueError("active source mismatch")
    target = paths.private_dir / "telegram-owner.json"
    if target.exists() or target.is_symlink():
        if _owner_pin(paths, source) != pin["sha256"]:
            raise ValueError("refusing to change an existing owner binding")
        return "Owner binding already matches."
    if not apply:
        return "Source matches. No changes made."
    with tempfile.TemporaryDirectory(dir=paths.private_dir) as scratch:
        candidate = Path(scratch) / target.name
        atomic_write_json(candidate, pin)
        os.link(candidate, target)
    directory = os.open(paths.private_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    if _owner_pin(paths, source) != pin["sha256"]:
        raise RuntimeError("owner binding verification failed")
    return "Owner binding installed and verified."


def main(args):
    if os.getuid() != 1000:
        raise PermissionError("use the guardian container as uid 1000")
    paths = Paths.from_env()
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("bootstrap", "configure-origin", "migration-check", "repair-manifest", "bind-owner"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--origin")
    parser.add_argument("--rp-id")
    options = parser.parse_args(args)
    if options.apply and options.command != "bind-owner":
        parser.error("--apply requires bind-owner")
    if options.command == "bind-owner":
        print(bind_owner(paths, sys.stdin.buffer.read(513), apply=options.apply))
    elif options.command == "configure-origin":
        validator = WebAuthnAuthorizer(trusted_origin=options.origin, rp_id=options.rp_id)
        path = paths.config_dir / "security-origin.json"
        if path.exists() or (paths.private_dir / "vault.json").exists():
            raise RuntimeError("origin is already fixed; recovery requires a reviewed procedure")
        atomic_write_json(path, {"origin": validator.trusted_origin, "rp_id": validator.rp_id})
        print("Origin configured. Restart guardian before bootstrap.")
    elif options.command == "migration-check":
        print(json.dumps({"legacy": legacy_inventory(paths),
                          "vault_exists": (paths.private_dir / "vault.json").exists()}, ensure_ascii=False))
    elif options.command == "repair-manifest":
        # This privileged local recovery never replaces a passkey or removes
        # plaintext. It reconstructs browser hints from the encrypted canon.
        from .guardian import Guardian
        guardian = Guardian(paths, scratch=Path(os.environ.get("SUNNY_SCRATCH_DIR", "/run/guardian-private")))
        try:
            guardian.vault.unlock(getpass.getpass("Vault passphrase: "))
            guardian._check_runtime_state()
            write_manifest(paths, guardian.vault)
        finally:
            guardian.vault.close()
        print("Browser hints repaired; guardian remains locked. Complete passkey verification in the HTTPS UI.")
    else:
        result = IPCClient(str(paths.runtime_dir / "ipc/admin/admin.sock")).request("console_bootstrap")
        print(result["token"])
    return 0
