#!/usr/bin/env python3
"""
Build, deploy, and hot-restart ommega artifacts.

Replace the installed module's combined binary and request a runtime restart.
With --full, install the complete module package through ksud for the next boot.
The already-running supervisor itself is refreshed on reboot.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
from uuid import uuid4


REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_ROOT = (REPO_ROOT / Path(os.environ.get("CARGO_TARGET_DIR") or "target").expanduser()).resolve()
DEFAULT_PLATFORM = 24
DEFAULT_ABI = "arm64-v8a"
DEFAULT_PROFILE = "debug"
DEFAULT_STAGING_DIR = "/data/local/tmp"
DEFAULT_WAIT_SECONDS = 40

ABI_TO_TARGET = {
    "arm64-v8a": "aarch64-linux-android",
    "x86_64": "x86_64-linux-android",
}

RESTART_TARGETS = {
    "all": "restart.all",
    "keymint": "restart.keymint",
    "injector": "restart.injector",
}

AUTO_RESTART = "auto"

MODULE_DIR = "/data/adb/modules/ommega"
STATE_DIR = "/data/adb/ommega"
RUN_DIR = f"{STATE_DIR}/run"
PAYLOAD_STATE = f"{STATE_DIR}/conf/injector.payload"
KEYSTORE_DATA = "/data/misc/keystore/ommega"

ANSI_WHITE = "\033[37m"
ANSI_RESET = "\033[0m"


def print_status(message: str, *, file=None) -> None:
    print(f"{ANSI_RESET}{ANSI_WHITE}{message}{ANSI_RESET}", file=file)


def run(
    cmd: list[str],
    *,
    check: bool = True,
    capture_output: bool = False,
    quiet: bool = False,
) -> subprocess.CompletedProcess[str]:
    if not quiet:
        print_status(f"+ {' '.join(cmd)}")
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        check=check,
        text=True,
        capture_output=capture_output,
    )


def sha256sum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def adb(
    serial: str | None,
    *args: str,
    capture_output: bool = False,
    quiet: bool = False,
) -> subprocess.CompletedProcess[str]:
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return run(cmd, capture_output=capture_output, quiet=quiet)


def adb_shell_root(
    serial: str | None,
    command: str,
    *,
    capture_output: bool = False,
    quiet: bool = False,
) -> subprocess.CompletedProcess[str]:
    return adb(
        serial,
        "shell",
        f"su -c {quote(command)}",
        capture_output=capture_output,
        quiet=quiet,
    )


def quote(value: str) -> str:
    return shlex.quote(value)


def target_dir_for(abi: str, release: bool) -> Path:
    profile = "release" if release else DEFAULT_PROFILE
    return TARGET_ROOT / ABI_TO_TARGET[abi] / profile


def default_binary_path(abi: str, release: bool) -> Path:
    return target_dir_for(abi, release) / "ommega-inject"


def build_binary(abi: str, release: bool) -> None:
    command = [
        "cargo",
        "build",
        "--target",
        ABI_TO_TARGET[abi],
        "-p",
        "ommega-injector",
        "--bin",
        "ommega-inject",
    ]
    if release:
        command.append("--release")
    run(command)


def latest_full_package(abi: str, release: bool) -> Path:
    build_type = "release" if release else DEFAULT_PROFILE
    candidates = list(TARGET_ROOT.glob(f"ommega-a-{build_type}-{abi}-*.zip"))
    if not candidates:
        raise FileNotFoundError(f"full package not found for {build_type} {abi}")
    return max(candidates, key=lambda path: path.stat().st_mtime)


def build_full_package(abi: str, platform: int, release: bool) -> Path:
    cmd = [sys.executable, "build.py", "--abi", abi, "--platform", str(platform)]
    if release:
        cmd.append("--release")
    run(cmd)
    package = latest_full_package(abi, release)
    print_status(f"Full package: {package}")
    return package


def require_file(path: Path, label: str) -> None:
    if not path.exists():
        raise FileNotFoundError(f"{label} not found: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"{label} is not a file: {path}")


def remote_path(base_dir: str, name: str) -> str:
    return f"{base_dir.rstrip('/')}/{name}"


def deploy_binary(
    serial: str | None,
    binary: Path,
    destination: str,
    digest: str,
    staging_dir: str,
    keep_staging: bool,
) -> None:
    stage = remote_path(staging_dir, f"ommega.{uuid4().hex}.new")
    cleanup = 'rm -f -- "$tmp"'
    if not keep_staging:
        cleanup += f" {quote(stage)}"
    adb(serial, "push", os.fspath(binary), stage)
    adb_shell_root(
        serial,
        f"""set -eu
tmp=
trap {quote(cleanup)} EXIT
test -f {quote(destination)}
tmp=$(mktemp {quote(destination + ".XXXXXXXX")})
cp -- {quote(stage)} "$tmp"
checksum=$(sha256sum "$tmp")
test "${{checksum%% *}}" = {quote(digest)}
chmod 0755 "$tmp"
chcon u:object_r:system_file:s0 "$tmp" 2>/dev/null || true
mv -f -- "$tmp" {quote(destination)}
""",
    )


def install_full_package(
    serial: str | None,
    package: Path,
    staging_dir: str,
    keep_staging: bool,
) -> None:
    require_file(package, "full package")
    remote_package = remote_path(staging_dir, f"ommega.module.{os.getpid()}.zip")

    print_status(f"Local full package: {package}")
    adb(serial, "push", os.fspath(package), remote_package)

    cleanup_staging = "" if keep_staging else f"rm -f {quote(remote_package)}; "
    command = (
        "set -eu; "
        "if command -v ksud >/dev/null 2>&1; then "
        f"ksud module install {quote(remote_package)}; "
        "elif [ -x /data/adb/ksud ]; then "
        f"/data/adb/ksud module install {quote(remote_package)}; "
        "else echo 'ksud not found' >&2; exit 1; fi; "
        f"{cleanup_staging}"
        "sync"
    )
    adb_shell_root(serial, command)
    print_status("Installed full module package with ksud module install.")


def remote_sha256(serial: str | None, destination: str) -> str:
    output = adb_shell_root(
        serial,
        f"sha256sum {quote(destination)}",
        capture_output=True,
        quiet=True,
    ).stdout.split()
    if not output:
        raise RuntimeError(f"no SHA-256 returned for {destination}")
    return output[0]


def service_state(serial: str | None) -> dict[str, tuple[str, ...]]:
    output = adb_shell_root(
        serial,
        f"""
ks_pids=$(pidof keystore2 2>/dev/null)
ks_pid=${{ks_pids%% *}}
ks_start=
injected=no
if [ -n "$ks_pid" ]; then
    ks_start=$(sed 's/^.*) //' "/proc/$ks_pid/stat" 2>/dev/null | awk '{{print $20}}')
    ident=
    if [ -r {quote(PAYLOAD_STATE)} ]; then
        while read -r pid name rest; do
            if [ "$pid" = "$ks_pid" ] && [ -n "$name" ]; then ident=$name; fi
        done < {quote(PAYLOAD_STATE)}
    fi
    if [ -n "$ident" ] && grep -qF -- "$ident" "/proc/$ks_pid/maps" 2>/dev/null; then
        injected=yes
    fi
fi
printf 'keystore2='
if [ -n "$ks_start" ]; then printf '%s:%s' "$ks_pid" "$ks_start"; fi
printf '\\ninjected=%s\\ninproc=' "$injected"
if [ -n "$ks_start" ]; then
    awk -v expected_pid="$ks_pid" -v expected_start="$ks_start" -v now="$(date +%s)" '
        {{
            for (i = 1; i <= NF; ++i) {{
                split($i, field, "=")
                value[field[1]] = field[2]
            }}
            if (value["pid"] == expected_pid && value["rpc"] == 1 &&
                (!("start" in value) || value["start"] == expected_start) &&
                value["ts"] > 0 && now - value["ts"] <= 90) print "yes"
        }}
    ' {quote(f"{KEYSTORE_DATA}/inproc.heartbeat")} 2>/dev/null
fi
printf '\\nstandalone='
awk -v path={quote(f"{KEYSTORE_DATA}/rpc.sock")} '
    $4 == "00010000" && $8 == path {{ print $7 }}
' /proc/net/unix 2>/dev/null
printf '\\n'
""",
        capture_output=True,
        quiet=True,
    ).stdout
    state = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            state[key] = tuple(value.split())
    return state


def print_service_state(label: str, state: dict[str, tuple[str, ...]]) -> None:
    for name in ("keystore2", "injected", "inproc", "standalone"):
        value = " ".join(state.get(name, ())) or "<none>"
        print_status(f"{label} {name}: {value}")


def trigger_restart(serial: str | None, restart: str) -> None:
    if restart == "none":
        print_status("Restart skipped.")
        return
    marker = RESTART_TARGETS[restart]
    marker_path = remote_path(RUN_DIR, marker)
    command = (
        "set -eu; "
        f"mkdir -p {quote(RUN_DIR)}; "
        f"touch {quote(marker_path)}"
    )
    adb_shell_root(serial, command)
    print_status(f"Requested ommega restart target: {restart}")


def restarted(
    restart: str,
    before: dict[str, tuple[str, ...]],
    after: dict[str, tuple[str, ...]],
) -> bool:
    standalone = set(after.get("standalone", ()))
    standalone_restarted = bool(standalone - set(before.get("standalone", ())))
    if restart == "keymint":
        return standalone_restarted
    if not after.get("keystore2") or before.get("keystore2") == after.get("keystore2"):
        return False
    if after.get("injected") != ("yes",):
        return False
    return after.get("inproc") == ("yes",) or (
        standalone_restarted if restart == "all" else bool(standalone)
    )


def wait_for_restart(
    serial: str | None,
    restart: str,
    before: dict[str, tuple[str, ...]],
    wait_seconds: int,
) -> dict[str, tuple[str, ...]]:
    if restart == "none" or wait_seconds <= 0:
        return service_state(serial)

    deadline = time.monotonic() + wait_seconds
    last_state = service_state(serial)
    if restarted(restart, before, last_state):
        return last_state

    while time.monotonic() < deadline:
        time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
        last_state = service_state(serial)
        if restarted(restart, before, last_state):
            return last_state

    print_service_state("Last observed", last_state)
    raise TimeoutError(f"restart target {restart} was not observed within {wait_seconds}s")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, deploy, hot-restart, or fully install ommega artifacts",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL"), help="adb serial")
    parser.add_argument("--abi", choices=sorted(ABI_TO_TARGET), default=DEFAULT_ABI, help="Android ABI")
    parser.add_argument("--platform", type=int, default=DEFAULT_PLATFORM, help="Android API level kept for compatibility")
    parser.add_argument("--release", action="store_true", help="build and deploy release artifacts instead of debug")
    parser.add_argument("--full", action="store_true", help="build and install the full module package with ksud")
    parser.add_argument("--skip-build", action="store_true", help="deploy or install existing artifacts")
    parser.add_argument(
        "--binary", "--injector", "--keymint", type=Path, help="local combined ommega-inject binary"
    )
    parser.add_argument("--staging-dir", default=DEFAULT_STAGING_DIR, help="device temporary upload directory")
    parser.add_argument("--keep-staging", action="store_true", help="leave pushed files in the staging directory")
    parser.add_argument(
        "--restart",
        choices=[AUTO_RESTART, "all", "keymint", "injector", "none"],
        default=AUTO_RESTART,
        help=(
            "hot-restart target; 'auto' restarts the runtime if the combined binary changes; "
            "'keymint' only restarts an active standalone HAL"
        ),
    )
    parser.add_argument("--wait-seconds", type=int, default=DEFAULT_WAIT_SECONDS, help="restart observation timeout")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.full:
        package = (
            latest_full_package(args.abi, args.release)
            if args.skip_build
            else build_full_package(args.abi, args.platform, args.release)
        )
        install_full_package(args.serial, package, args.staging_dir, args.keep_staging)
        return 0

    if not args.skip_build and args.binary is None:
        build_binary(args.abi, args.release)

    binary = args.binary or default_binary_path(args.abi, args.release)
    require_file(binary, "combined ommega-inject binary")
    destination = f"{MODULE_DIR}/libs/{args.abi}/ommega-inject"
    digest = sha256sum(binary)
    changed = remote_sha256(args.serial, destination) != digest
    restart = args.restart
    if restart == AUTO_RESTART:
        restart = "all" if changed else "none"

    before = service_state(args.serial) if restart != "none" else {}
    if restart == "keymint" and not before.get("standalone"):
        raise RuntimeError("no active standalone HAL; use --restart all for the in-process service")
    if changed:
        print_status(f"Updating {destination} from {binary}")
        deploy_binary(args.serial, binary, destination, digest, args.staging_dir, args.keep_staging)
        if remote_sha256(args.serial, destination) != digest:
            raise RuntimeError(f"installed SHA-256 mismatch for {destination}")
        print_status("Installed binary SHA-256 matches.")
    if restart == "none":
        print_status("Restart skipped.")
        return 0

    print_service_state("Before restart", before)
    trigger_restart(args.serial, restart)
    after = wait_for_restart(args.serial, restart, before, args.wait_seconds)
    print_service_state("After restart", after)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover
        print_status(f"deploy_hot_update.py failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
