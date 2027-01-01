#!/usr/bin/env python3
"""Exercise the real KDE provider on Linux without touching a user's wallet.

Requires installed KWallet 6.30+, dbus-run-session, busctl and kwallet-query.
Usage: python3 scripts/test-isolated-kwallet.py /absolute/path/to/bw-agent

The official ksecretd PAM transport accepts a synthetic 56-byte pre-derived
key over a private inherited pipe. No PAM configuration or authentication is
performed. Sources (verified against the installed 6.30.0 release):
https://github.com/KDE/kwallet/blob/v6.30.0/src/runtime/ksecretd/main.cpp
https://github.com/KDE/kwallet/blob/v6.30.0/src/runtime/ksecretd/ksecretd.cpp
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


APP_ID = "world.fansionia.bw-agent"
SERVICE = "org.kde.kwalletd6"
OBJECT = "/modules/kwalletd6"
INTERFACE = "org.kde.KWallet"


def command(args, *, timeout=15, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout.strip()


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def bus_call(service, object_path, interface, method, signature="", *args):
    call = ["busctl", "--address=" + os.environ["DBUS_SESSION_BUS_ADDRESS"],
            "--timeout=5", "call", service, object_path, interface, method]
    if signature:
        call.extend([signature, *map(str, args)])
    return command(call, timeout=8)


def wallet_call(method, signature="", *args):
    return bus_call(SERVICE, OBJECT, INTERFACE, method, signature, *args)


def wait_until(predicate, description):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for " + description)


def has_owner(name):
    return bus_call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                    "org.freedesktop.DBus", "NameHasOwner", "s", name) == "b true"


def collection_unlocked():
    alias = bus_call("org.freedesktop.secrets", "/org/freedesktop/secrets",
                     "org.freedesktop.Secret.Service", "ReadAlias", "s", "default")
    path = shlex.split(alias)[1]
    if path == "/":
        return False
    return command(["busctl", "--address=" + os.environ["DBUS_SESSION_BUS_ADDRESS"],
                    "--timeout=5", "get-property", "org.freedesktop.secrets", path,
                    "org.freedesktop.Secret.Collection", "Locked"], timeout=8) == "b false"


def stop(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def exercise(binary, root, automatic_test_binary):
    # This entry point is deliberately private and only reached inside our new bus.
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        raise RuntimeError("Private D-Bus session is missing")
    if Path(os.environ["XDG_DATA_HOME"]) != root / "data":
        raise RuntimeError("Refusing to use a non-isolated data directory")

    walletd = None
    secretd = None
    pam_key = secrets.token_bytes(56)
    log_path = root / "provider.log"
    with log_path.open("w+") as log:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                environment_socket = root / "pam-environment.sock"
                listener.bind(str(environment_socket))
                listener.listen(1)
                read_fd, write_fd = os.pipe()
                try:
                    env = dict(os.environ, PAM_KWALLET5_LOGIN="1")
                    secretd = subprocess.Popen(
                        ["ksecretd", "--pam-login", str(read_fd), str(listener.fileno())],
                        env=env, pass_fds=(read_fd, listener.fileno()), stdout=log, stderr=log,
                    )
                    os.close(read_fd)
                    read_fd = -1
                    os.write(write_fd, pam_key)
                    os.close(write_fd)
                    write_fd = -1
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sender:
                        sender.connect(str(environment_socket))
                        # All environment is inherited; sending only the private bus
                        # address also exercises the official environment FD transport.
                        sender.sendall(("DBUS_SESSION_BUS_ADDRESS="
                                        + os.environ["DBUS_SESSION_BUS_ADDRESS"] + "\n").encode())
                finally:
                    for fd in (read_fd, write_fd):
                        if fd >= 0:
                            os.close(fd)

            wait_until(lambda: has_owner("org.freedesktop.secrets"), "ksecretd registration")
            assert bus_call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                            "org.freedesktop.DBus", "GetConnectionUnixProcessID", "s",
                            "org.freedesktop.secrets") == f"u {secretd.pid}"
            wait_until(collection_unlocked, "synthetic collection pre-unlock")
            walletd = subprocess.Popen(["kwalletd6"], stdout=log, stderr=log)
            wait_until(lambda: has_owner(SERVICE), "kwalletd6 registration")
            assert bus_call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                            "org.freedesktop.DBus", "GetConnectionUnixProcessID", "s",
                            SERVICE) == f"u {walletd.pid}"
            # Since KDE 6.30, wrapper isOpen means that a KWallet handle exists;
            # it can be false even while the backend collection is unlocked.
            wrapper_open_before_probe = wallet_call("isOpen", "s", "kdewallet") == "b true"
            automatic_test = None
            if automatic_test_binary:
                automatic_test = command([
                    str(automatic_test_binary), "--ignored", "--exact",
                    "platform::linux::tests::preunlocked_kwallet_allows_automatic_read_without_existing_handle",
                ], env=dict(os.environ, BW_AGENT_ISOLATED_KWALLET_TEST="1"), timeout=30)
                if "1 passed" not in automatic_test:
                    raise RuntimeError("Automatic-read regression test did not run")

            # This application diagnostic writes 64 random bytes, automatically
            # reads them back, checks equality and removes the credential.
            result = json.loads(command(
                [str(binary), "--data-dir", str(root / "application"), "--json",
                 "doctor", "--test-keyring"], timeout=30,
            ))
            if result.get("keyring_probe") != {
                "round_trip": True, "synthetic_credential_deleted": True
            }:
                raise RuntimeError("Application did not report a successful keyring probe")

            # Inspect independently using KDE's own client rather than trusting
            # only the application's cleanup report.
            entries = command(["kwallet-query", "--folder", APP_ID,
                               "--list-entries", "kdewallet"])
            if entries:
                raise RuntimeError("Synthetic wallet folder still contains entries")
            wallet_call("close", "sb", "kdewallet", "true")
            wallet_files = sorted(p.name for p in (root / "data" / "kwalletd").glob("*.kwl"))
            if not wallet_files:
                raise RuntimeError("Real KWallet provider did not persist a wallet file")
            locked_test = None
            if automatic_test_binary:
                alias = bus_call("org.freedesktop.secrets", "/org/freedesktop/secrets",
                                 "org.freedesktop.Secret.Service", "ReadAlias", "s", "default")
                path = shlex.split(alias)[1]
                bus_call("org.freedesktop.secrets", "/org/freedesktop/secrets",
                         "org.freedesktop.Secret.Service", "Lock", "ao", "1", path)
                wait_until(lambda: not collection_unlocked(), "synthetic collection lock")
                locked_test = command([
                    str(automatic_test_binary), "--ignored", "--exact",
                    "platform::linux::tests::locked_kwallet_denies_automatic_read",
                ], env=dict(os.environ, BW_AGENT_ISOLATED_KWALLET_TEST="1"), timeout=30)
                if "1 passed" not in locked_test:
                    raise RuntimeError("Locked-wallet regression test did not run")

            return {
                "status": "passed",
                "platform": platform.platform(),
                "architecture": platform.machine(),
                "provider": "ksecretd + kwalletd6 (real installed KDE services)",
                "provider_owner_pids_verified": True,
                "wallet_preunlocked_via_official_pam_transport": True,
                "backend_collection_locked_before_probe": False,
                "wrapper_is_open_before_probe": wrapper_open_before_probe,
                "automatic_read_regression_test": automatic_test,
                "locked_wallet_regression_test": locked_test,
                "application_doctor": result,
                "independent_empty_folder_check": True,
                "wallet_files_created_in_temporary_xdg_data": wallet_files,
                "scope": "real provider synthetic write/read/delete and temporary wallet file creation",
                "not_tested": ["PAM/SDDM login", "polkit approval", "physical desktop authentication"],
            }
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read()[-8000:], file=sys.stderr)
            raise
        finally:
            stop(walletd)
            stop(secretd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--automatic-test-binary", type=Path,
                        help="Optional compiled Linux library test executable for the automatic-read regression")
    parser.add_argument("--private-session-root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    binary_hash = digest(binary)
    if sys.platform != "linux":
        parser.error("Run this helper on native Linux with the KDE provider installed")
    for executable in ("dbus-run-session", "busctl", "ksecretd", "kwalletd6", "kwallet-query"):
        if not shutil.which(executable):
            parser.error("Required installed executable is missing: " + executable)
    if args.private_session_root:
        # Ensure termination still runs the provider finally block.
        def interrupted(signum, frame):
            raise SystemExit(128 + signum)
        signal.signal(signal.SIGTERM, interrupted)
        print(json.dumps(exercise(binary, args.private_session_root, args.automatic_test_binary), indent=2))
        return

    # HOME and CODEX_HOME are never changed. Qt and KDE wallet state follows XDG.
    with tempfile.TemporaryDirectory(prefix="bw-agent-kwallet-") as temporary:
        root = Path(temporary)
        env = dict(os.environ)
        for key in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE",
                    "DISPLAY", "WAYLAND_DISPLAY", "SESSION_MANAGER", "PAM_KWALLET5_LOGIN"):
            env.pop(key, None)
        for key, directory in {
            "XDG_DATA_HOME": "data", "XDG_CONFIG_HOME": "config",
            "XDG_CACHE_HOME": "cache", "XDG_RUNTIME_DIR": "runtime",
            "XDG_CONFIG_DIRS": "system-config",
        }.items():
            path = root / directory
            path.mkdir(mode=0o700)
            env[key] = str(path)
        env["QT_QPA_PLATFORM"] = "offscreen"
        (root / "config" / "kwalletrc").write_text(
            "[Wallet]\nEnabled=true\nFirst Use=false\nLaunch Manager=false\n"
            "Close When Idle=false\nDefault Wallet=kdewallet\nUse One Wallet=true\n"
            "[KSecretD]\nEnabled=true\n[org.freedesktop.secrets]\napiEnabled=true\n"
        )
        invocation = ["dbus-run-session", "--", sys.executable, str(Path(__file__).resolve()),
                      str(binary), "--private-session-root", str(root)]
        if args.automatic_test_binary:
            invocation.extend(["--automatic-test-binary",
                               str(args.automatic_test_binary.resolve(strict=True))])
        process = subprocess.Popen(invocation, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            output, errors = process.communicate(timeout=180)
        except BaseException:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)
            raise
        if process.returncode:
            raise RuntimeError(f"Isolated KWallet session failed: {errors.strip()}")
    result = json.loads(output)
    if digest(binary) != binary_hash:
        raise RuntimeError("Tested binary changed during the provider validation")
    result["tested_binary_sha256"] = binary_hash
    result["verified_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if shutil.which("pacman"):
        result["provider_package"] = command(["pacman", "-Q", "kwallet"])
    if args.automatic_test_binary:
        result["automatic_test_binary_sha256"] = digest(args.automatic_test_binary.resolve(strict=True))
    result["temporary_directory_deleted"] = not root.exists()
    result["private_bus_and_provider_processes_stopped"] = True
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
