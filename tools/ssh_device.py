# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""SSH access for live NX-OS and PAN-OS show / config commands.

Connect order (cached per host after first success):

1. Paramiko (modern devices)
2. System OpenSSH with legacy ssh-rsa flags (old NX-OS)::

       ssh -o HostKeyAlgorithms=+ssh-rsa \\
           -o PubkeyAcceptedAlgorithms=+ssh-rsa ...

OpenSSH requires ``openssh-client`` on the agent runtime (see apt-requirements.txt).
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from typing import Any

try:
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None  # type: ignore[assignment]

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)


class DeviceAccessError(RuntimeError):
    """Raised when SSH/device operations fail."""


# --- Lab SSH credentials (NetBox supplies management IP) ---

DEFAULT_USERNAME = "admin"
CISCO_PASSWORD_CANDIDATES: list[str] = ["Aviz@123", "aviz@123"]
PALO_PASSWORD_CANDIDATES: list[str] = ["StrongAviz@123"]
LAB_PASSWORD_CANDIDATES: list[str] = list(CISCO_PASSWORD_CANDIDATES)


def normalize_host(host: str | None) -> str:
    if not host:
        return ""
    text = str(host).strip()
    if "/" in text:
        text = text.split("/", 1)[0]
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", text)
    if m:
        return m.group(1)
    return text


def resolve_ssh_credentials(
    host: str,
    *,
    username: str | None = None,
    password: str | None = None,
    vendor: str | None = None,
) -> dict[str, Any]:
    """Resolve SSH username and password candidates for a management host.

    vendor: ``cisco`` / ``paloalto`` / ``panos`` selects lab password set.
    Explicit password wins. Never print passwords in chat.
    """
    host_n = normalize_host(host)
    user = (username or "").strip() or DEFAULT_USERNAME
    explicit = (password or "").strip()
    if explicit:
        return {
            "host": host_n or host,
            "username": user,
            "password": explicit,
            "password_candidates": [explicit],
            "credential_source": "explicit",
            "vendor": (vendor or "").strip().lower() or None,
        }

    v = (vendor or "").strip().lower().replace(" ", "")
    if any(x in v for x in ("palo", "panos", "pan-os")):
        candidates = list(PALO_PASSWORD_CANDIDATES)
        source = "palo_lab_password"
    else:
        candidates = list(CISCO_PASSWORD_CANDIDATES)
        source = "cisco_lab_password_candidates"

    return {
        "host": host_n or host,
        "username": user,
        "password": None,
        "password_candidates": candidates,
        "credential_source": source,
        "vendor": v or None,
    }


# host -> "paramiko" | "openssh"
_HOST_MODE_CACHE: dict[str, str] = {}

_PARAMIKO_TIMEOUT = 10

_OPENSSH_LEGACY_OPTS = [
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,"
    "diffie-hellman-group-exchange-sha1",
    "-o", "Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc",
    "-o", "MACs=+hmac-sha1,hmac-sha1-96",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "PubkeyAuthentication=no",
    "-o", "PreferredAuthentications=password,keyboard-interactive",
    "-o", "NumberOfPasswordPrompts=1",
]

_PROMPT_TAIL = re.compile(r"[#>]\s*$")


def _require_paramiko() -> None:
    if paramiko is None:
        raise DeviceAccessError(
            "paramiko is not installed. Add paramiko to requirements.txt and redeploy."
        )


def _remember_mode(host: str, mode: str) -> None:
    if mode.startswith("openssh"):
        _HOST_MODE_CACHE[host] = "openssh"
    elif mode == "paramiko":
        _HOST_MODE_CACHE[host] = "paramiko"


def _connect_paramiko(
    *,
    host: str,
    port: int,
    username: str,
    password: str | None,
    key_filename: str | None,
    timeout: int,
) -> Any:
    _require_paramiko()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    t = min(int(timeout), _PARAMIKO_TIMEOUT)
    client.connect(
        hostname=host,
        port=port,
        username=username,
        password=password,
        key_filename=key_filename,
        look_for_keys=False,
        allow_agent=False,
        timeout=t,
        auth_timeout=t,
        banner_timeout=t,
    )
    return client


def _build_askpass(password: str) -> str:
    fd, path = tempfile.mkstemp(prefix="ncp_ssh_askpass_", suffix=".sh")
    os.close(fd)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(password)}\n")
    os.chmod(path, 0o700)
    return path


def _openssh_base_cmd(
    *,
    host: str,
    username: str,
    port: int,
    key_filename: str | None = None,
) -> list[str]:
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        raise DeviceAccessError("OpenSSH client (ssh) not found on PATH")
    cmd = [ssh_bin, "-p", str(port), *_OPENSSH_LEGACY_OPTS]
    if key_filename:
        cmd.extend(["-i", key_filename, "-o", "PubkeyAuthentication=yes"])
    cmd.append(f"{username}@{host}")
    return cmd


def _openssh_interactive(
    *,
    host: str,
    username: str,
    password: str | None,
    commands: list[str],
    port: int = 22,
    key_filename: str | None = None,
    timeout: int = 90,
) -> dict[str, Any]:
    if not password and not key_filename:
        raise DeviceAccessError("OpenSSH fallback requires password or key_filename")

    askpass = None
    env = os.environ.copy()
    env.setdefault("TERM", "vt100")
    try:
        cmd = _openssh_base_cmd(
            host=host, username=username, port=port, key_filename=key_filename
        )
        cmd[1:1] = ["-tt"]
        if password:
            askpass = _build_askpass(password)
            env["SSH_ASKPASS"] = askpass
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = env.get("DISPLAY") or "none:0"
            cmd_prefix = ["setsid"] if shutil.which("setsid") else []
        else:
            cmd_prefix = []

        stdin_data = "\n".join(["terminal length 0", *commands, "exit"]) + "\n"
        proc = subprocess.run(  # noqa: S603
            [*cmd_prefix, *cmd],
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        if proc.returncode != 0 and not (proc.stdout or "").strip():
            err = (proc.stderr or proc.stdout or "").strip() or f"exit {proc.returncode}"
            raise DeviceAccessError(f"OpenSSH to {host} failed: {err[:500]}")

        headers = "".join(f"\n--- {c} ---\n" for c in ["terminal length 0", *commands])
        result = {
            "host": host,
            "ok": True,
            "ssh_mode": "openssh",
            "transcript": headers + (proc.stdout or ""),
            "commands": commands,
            "stderr": (proc.stderr or "")[:2000],
        }
        _remember_mode(host, "openssh")
        return result
    finally:
        if askpass:
            try:
                os.unlink(askpass)
            except OSError:
                pass


def _drain_until_prompt(chan: Any, max_wait: float = 8.0, poll: float = 0.05) -> str:
    """Read Paramiko shell output until an NX-OS prompt (or max_wait)."""
    out = ""
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        if chan.recv_ready():
            out += chan.recv(65535).decode("utf-8", errors="replace")
            lines = [ln for ln in out.splitlines() if ln.strip()]
            if lines and _PROMPT_TAIL.search(lines[-1]):
                time.sleep(poll)
                if chan.recv_ready():
                    continue
                return out
            continue
        time.sleep(poll)
    return out


def _paramiko_interactive(
    *,
    host: str,
    username: str,
    password: str | None,
    commands: list[str],
    key_filename: str | None,
    port: int,
    timeout: int,
) -> dict[str, Any]:
    client = _connect_paramiko(
        host=host,
        port=port,
        username=username,
        password=password,
        key_filename=key_filename,
        timeout=timeout,
    )
    try:
        chan = client.invoke_shell()
        _drain_until_prompt(chan, max_wait=2.0)
        chan.send("terminal length 0\n")
        _drain_until_prompt(chan, max_wait=2.0)
        transcript: list[str] = []
        for cmd in commands:
            chan.send(cmd + "\n")
            chunk = _drain_until_prompt(chan, max_wait=8.0)
            transcript.append(f"\n--- {cmd} ---\n{chunk}")
        _remember_mode(host, "paramiko")
        return {
            "host": host,
            "ok": True,
            "ssh_mode": "paramiko",
            "transcript": "".join(transcript),
            "commands": commands,
        }
    finally:
        client.close()


def interactive_nxos_commands(
    *,
    host: str,
    username: str,
    commands: list[str],
    password: str | None = None,
    key_filename: str | None = None,
    port: int = 22,
    timeout: int = 45,
) -> dict[str, Any]:
    """Run commands in an NX-OS interactive shell (Paramiko, then OpenSSH)."""
    if not host or not username:
        raise DeviceAccessError("host and username are required")
    if not password and not key_filename:
        raise DeviceAccessError("Provide password or key_filename for SSH")

    preferred = _HOST_MODE_CACHE.get(host)
    if preferred == "openssh":
        return _openssh_interactive(
            host=host,
            username=username,
            password=password,
            commands=commands,
            port=port,
            key_filename=key_filename,
            timeout=max(timeout, 90),
        )

    paramiko_err: Exception | None = None
    try:
        return _paramiko_interactive(
            host=host,
            username=username,
            password=password,
            commands=commands,
            key_filename=key_filename,
            port=port,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        paramiko_err = exc

    try:
        return _openssh_interactive(
            host=host,
            username=username,
            password=password,
            commands=commands,
            port=port,
            key_filename=key_filename,
            timeout=max(timeout, 90),
        )
    except Exception as openssh_exc:  # noqa: BLE001
        raise DeviceAccessError(
            f"Interactive SSH to {host} failed (paramiko + openssh): {openssh_exc} "
            f"(paramiko error: {paramiko_err})"
        ) from openssh_exc


def parse_nxos_show_version(text: str) -> dict[str, Any]:
    """Extract hostname / version / chassis hints from show version."""
    hostname = None
    version = None
    m = re.search(r"(?im)^\s*Device name:\s*(\S+)", text)
    if m:
        hostname = m.group(1)
    m = re.search(r"(?im)^\s*hostname\s+(\S+)", text)
    if m:
        hostname = hostname or m.group(1)
    m = re.search(r"(?im)NXOS:\s*version\s+([^\s,]+)", text)
    if m:
        version = m.group(1)
    if not version:
        m = re.search(r"(?im)system:\s*version\s+([^\s,]+)", text)
        if m:
            version = m.group(1)
    if not version:
        m = re.search(r"(?im)^version\s+([^\s]+)", text)
        if m:
            version = m.group(1)
    chassis = None
    m = re.search(r"(?im)cisco\s+(Nexus\S*|N9K\S*|N3K\S*)[^\n]*", text)
    if m:
        chassis = m.group(0).strip()
    return {
        "hostname": hostname,
        "version": version,
        "platform_hint": chassis,
        "nos": "nxos" if version or "NXOS" in text.upper() or "Nexus" in text else None,
        "raw_excerpt": text[:2000],
    }


def fetch_live_device_state(
    *,
    host: str,
    username: str,
    password: str | None = None,
    key_filename: str | None = None,
    port: int = 22,
    include_running_config: bool = True,
) -> dict[str, Any]:
    """Pull show version (+ optional show running-config) from a live switch."""
    commands = ["show version"]
    if include_running_config:
        commands.append("show running-config")
    result = interactive_nxos_commands(
        host=host,
        username=username,
        password=password,
        key_filename=key_filename,
        port=port,
        commands=commands,
    )
    transcript = result["transcript"]
    parsed = parse_nxos_show_version(transcript)
    running = ""
    if include_running_config and "--- show running-config ---" in transcript:
        running = transcript.split("--- show running-config ---")[-1]
    elif include_running_config:
        running = transcript
    return {
        "host": host,
        "ok": True,
        "parsed": parsed,
        "running_config": running,
        "transcript": transcript,
        "source": "ssh_live",
        "ssh_mode": result.get("ssh_mode"),
    }


_PANOS_PROMPT = re.compile(r"[#>]\s*$")


def _drain_until_panos_prompt(chan: Any, max_wait: float = 10.0, poll: float = 0.05) -> str:
    """Read Paramiko shell until a PAN-OS-like prompt."""
    out = ""
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        if chan.recv_ready():
            out += chan.recv(65535).decode("utf-8", errors="replace")
            lines = [ln for ln in out.splitlines() if ln.strip()]
            if lines and _PANOS_PROMPT.search(lines[-1]):
                time.sleep(poll)
                if chan.recv_ready():
                    continue
                return out
            continue
        time.sleep(poll)
    return out


def interactive_panos_commands(
    *,
    host: str,
    username: str,
    commands: list[str],
    password: str | None = None,
    key_filename: str | None = None,
    port: int = 22,
    timeout: int = 60,
) -> dict[str, Any]:
    """Run commands on a PAN-OS firewall interactive SSH shell."""
    if not host or not username:
        raise DeviceAccessError("host and username are required")
    if not password and not key_filename:
        raise DeviceAccessError("Provide password or key_filename for SSH")

    # Prefer Paramiko for PAN-OS; OpenSSH fallback for stubborn hosts
    preferred = _HOST_MODE_CACHE.get(host)
    if preferred == "openssh":
        return _openssh_interactive(
            host=host,
            username=username,
            password=password,
            commands=commands,
            port=port,
            key_filename=key_filename,
            timeout=max(timeout, 90),
        )

    client = None
    try:
        client = _connect_paramiko(
            host=host,
            port=port,
            username=username,
            password=password,
            key_filename=key_filename,
            timeout=timeout,
        )
        chan = client.invoke_shell()
        _drain_until_panos_prompt(chan, max_wait=3.0)
        # Reduce paging noise on PAN-OS
        chan.send("set cli pager off\n")
        _drain_until_panos_prompt(chan, max_wait=3.0)
        transcript: list[str] = []
        for cmd in commands:
            chan.send(cmd + "\n")
            chunk = _drain_until_panos_prompt(chan, max_wait=15.0)
            transcript.append(f"\n--- {cmd} ---\n{chunk}")
        _remember_mode(host, "paramiko")
        return {
            "host": host,
            "ok": True,
            "ssh_mode": "paramiko",
            "transcript": "".join(transcript),
            "commands": commands,
        }
    except Exception as paramiko_err:  # noqa: BLE001
        try:
            return _openssh_interactive(
                host=host,
                username=username,
                password=password,
                commands=["set cli pager off", *commands],
                port=port,
                key_filename=key_filename,
                timeout=max(timeout, 90),
            )
        except Exception as openssh_exc:  # noqa: BLE001
            raise DeviceAccessError(
                f"PAN-OS SSH to {host} failed (paramiko + openssh): {openssh_exc} "
                f"(paramiko error: {paramiko_err})"
            ) from openssh_exc
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass


def parse_panos_system_info(text: str) -> dict[str, Any]:
    """Extract hostname / version / model from show system info."""
    hostname = None
    version = None
    model = None
    serial = None
    m = re.search(r"(?im)^\s*hostname:\s*(\S+)", text)
    if m:
        hostname = m.group(1)
    m = re.search(r"(?im)^\s*sw-version:\s*(\S+)", text)
    if m:
        version = m.group(1)
    if not version:
        m = re.search(r"(?im)^\s*version:\s*(\S+)", text)
        if m:
            version = m.group(1)
    m = re.search(r"(?im)^\s*model:\s*(\S+)", text)
    if m:
        model = m.group(1)
    m = re.search(r"(?im)^\s*serial:\s*(\S+)", text)
    if m:
        serial = m.group(1)
    return {
        "hostname": hostname,
        "version": version,
        "platform_hint": model,
        "serial": serial,
        "vendor": "paloalto",
        "nos": "panos" if version or "sw-version" in text.lower() else None,
        "raw_excerpt": text[:2000],
    }


def fetch_panos_live_state(
    *,
    host: str,
    username: str,
    password: str | None = None,
    key_filename: str | None = None,
    port: int = 22,
    include_running_config: bool = True,
) -> dict[str, Any]:
    """Pull show system info (+ optional show config running) from PAN-OS."""
    commands = ["show system info"]
    if include_running_config:
        commands.append("show config running")
    result = interactive_panos_commands(
        host=host,
        username=username,
        password=password,
        key_filename=key_filename,
        port=port,
        commands=commands,
    )
    transcript = result["transcript"]
    parsed = parse_panos_system_info(transcript)
    running = ""
    if include_running_config and "--- show config running ---" in transcript:
        running = transcript.split("--- show config running ---")[-1]
    elif include_running_config:
        running = transcript
    return {
        "host": host,
        "ok": True,
        "parsed": parsed,
        "running_config": running,
        "transcript": transcript,
        "source": "ssh_live_panos",
        "ssh_mode": result.get("ssh_mode"),
    }
