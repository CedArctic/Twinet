#!/usr/bin/env python3
"""Verify /etc/bash/twinet.sh and vtysh command reports on fd 73 without the gateway.

Starts `bash -i` in a read-only container with --tmpfs /tmp (no extra capabilities),
sets TWINET_COLLECTION_NONCE and redirects fd 73 to a file, drives the shell over a
PTY, and parses and asserts every OSC 777 report. When the image contains vtysh (or
--vtysh is passed), also verifies vtysh reports in and out of config mode and vtysh's
error message and exit code 125 when fd 73 is closed.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import struct
import subprocess
import sys
import termios
import time


OSC_RE = re.compile(rb"\x1b\]777;twinet=([0-9a-f]{32});([^\x07]*)\x07")
SH_DIRS = ("router", "host", "switch", "svc", "bird")


class ReportError(AssertionError):
    pass


def set_winsize(fd: int, rows: int = 40, cols: int = 160) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def parse_osc_reports_strict(raw: bytes, nonce: str) -> tuple[list[dict], list[dict]]:
    """Parse sh;1;... and app;1;... OSC 777 reports from raw fd 73 bytes."""
    shell_events: list[dict] = []
    app_fragments: dict[tuple[str, int], dict[int, bytes]] = {}
    app_events: list[dict] = []

    pos = 0
    for match in OSC_RE.finditer(raw):
        intervening = raw[pos:match.start()]
        if intervening.strip():
            raise ReportError(f"unexpected non-OSC bytes on fd 73: {intervening!r}")
        pos = match.end()
        got_nonce = match.group(1).decode("ascii")
        if got_nonce != nonce:
            raise ReportError(f"unexpected nonce: {got_nonce!r} != {nonce!r}")
        payload = match.group(2).decode("ascii")
        parts = payload.split(";")
        if parts[0] == "sh":
            if len(parts) < 5 or parts[1] != "1":
                raise ReportError(f"malformed sh report: {payload!r}")
            shell_id, kind = parts[2], parts[3]
            if kind == "ready":
                if len(parts) != 8:
                    raise ReportError(f"malformed ready report: {payload!r}")
                shell_events.append({
                    "kind": "ready",
                    "shell": shell_id,
                    "pid": int(parts[4]),
                    "ppid": int(parts[5]),
                    "shlvl": int(parts[6]),
                    "bash_version": parts[7],
                })
            elif kind == "start":
                if len(parts) != 7:
                    raise ReportError(f"malformed start report: {payload!r}")
                cmd_bytes = bytes.fromhex(parts[6])
                shell_events.append({
                    "kind": "start",
                    "shell": shell_id,
                    "histcmd": int(parts[4]),
                    "cwd": bytes.fromhex(parts[5]).decode("utf-8", errors="replace"),
                    "command": cmd_bytes.decode("utf-8", errors="replace"),
                    "command_bytes": cmd_bytes,
                })
            elif kind == "end":
                if len(parts) != 7:
                    raise ReportError(f"malformed end report: {payload!r}")
                shell_events.append({
                    "kind": "end",
                    "shell": shell_id,
                    "exit_code": int(parts[4]),
                    "pipestatus": parts[5],
                    "note": parts[6],
                })
            else:
                raise ReportError(f"unknown sh report kind: {payload!r}")
        elif parts[0] == "app":
            if len(parts) != 7 or parts[1] != "1":
                raise ReportError(f"malformed app report: {payload!r}")
            key = (parts[2], int(parts[3]))
            idx = int(parts[4])
            count = int(parts[5])
            chunk = bytes.fromhex(parts[6])
            app_fragments.setdefault(key, {})[idx] = chunk
            if len(app_fragments[key]) == count:
                joined = b"".join(app_fragments[key][i] for i in range(count))
                app_events.append(json.loads(joined.decode("utf-8")))
        else:
            raise ReportError(f"unknown report namespace: {payload!r}")
    trailing = raw[pos:]
    if trailing.strip():
        raise ReportError(f"unexpected trailing bytes on fd 73: {trailing!r}")
    return shell_events, app_events


def extract_block(text: str, marker: str) -> str:
    pattern = re.compile(rf"__TWINET_{marker}_BEGIN__\r*\n(.*?)__TWINET_{marker}_END__", re.S)
    m = pattern.search(text)
    if not m:
        raise ReportError(f"missing {marker} block in PTY output:\n{text[-1500:]}")
    return m.group(1)


def decode_b64_block(text: str, marker: str) -> bytes:
    raw = extract_block(text, marker)
    cleaned = re.sub(r"\s+", "", raw)
    if not cleaned:
        return b""
    return base64.b64decode(cleaned)


def run_pty(cmd: list[str], script_fn, timeout: float = 45.0) -> tuple[int, bytes]:
    """Run cmd attached to a PTY, call script_fn(master_fd, reader), return (rc, transcript)."""
    master, slave = pty.openpty()
    set_winsize(slave)
    # Disable echo on? No, keep normal PTY so interactive bash behaves like a real terminal.
    proc = subprocess.Popen(
        cmd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave)
    buf = bytearray()

    def read_until(pattern: bytes, deadline_s: float = 15.0) -> bytes:
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                if re.search(pattern, buf):
                    return bytes(buf)
            elif proc.poll() is not None:
                # Drain remaining
                while True:
                    r2, _, _ = select.select([master], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                break
        raise ReportError(f"timed out waiting for {pattern!r}; tail:\n{bytes(buf[-1200:])!r}")

    def send(data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(master, view)
            view = view[written:]

    try:
        script_fn(send, read_until)
        deadline = time.monotonic() + timeout
        while proc.poll() is None and time.monotonic() < deadline:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
        # Drain any trailing bytes
        while True:
            r, _, _ = select.select([master], [], [], 0.05)
            if not r:
                break
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        if proc.poll() is None:
            proc.kill()
        rc = proc.wait(timeout=5)
    finally:
        os.close(master)
    return rc, bytes(buf)


def container_cmd(runtime: str, image: str, name: str, shell_cmd: str, namespace: str,
                  for_frr: bool = False) -> list[str]:
    if runtime == "docker":
        cmd = [
            "docker", "run", "--rm", "-it",
            "--name", name,
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            "--entrypoint", "/bin/sh",
        ]
        if for_frr:
            cmd.extend([
                "--tmpfs", "/run/frr:rw,size=16m",
                "--tmpfs", "/var/tmp:rw,size=16m",
                "--tmpfs", "/var/log/frr:rw,size=16m",
                "--cap-add", "NET_ADMIN",
                "--cap-add", "NET_RAW",
                "--cap-add", "SYS_ADMIN",
            ])
        else:
            cmd.extend(["--cap-drop", "ALL"])
        cmd.extend([image, "-c", shell_cmd])
        return cmd
    if runtime == "containerd":
        cmd = [
            "sudo", "-n", "ctr", "-n", namespace,
            "run", "--rm", "-t",
            "--read-only",
            "--mount", "type=tmpfs,dst=/tmp,options=rw:noexec:nosuid:size=16m",
        ]
        if for_frr:
            cmd.extend([
                "--mount", "type=tmpfs,dst=/run/frr,options=rw:size=16m",
                "--mount", "type=tmpfs,dst=/var/tmp,options=rw:size=16m",
                "--mount", "type=tmpfs,dst=/var/log/frr,options=rw:size=16m",
                "--cap-add", "CAP_NET_ADMIN",
                "--cap-add", "CAP_NET_RAW",
                "--cap-add", "CAP_SYS_ADMIN",
                "--cap-add", "CAP_CHOWN",
                "--cap-add", "CAP_DAC_OVERRIDE",
                "--cap-add", "CAP_SETUID",
                "--cap-add", "CAP_SETGID",
                "--cap-add", "CAP_NET_BIND_SERVICE",
            ])
        cmd.extend([
            image, name,
            "/bin/sh", "-c", shell_cmd,
        ])
        return cmd
    raise ValueError(f"unsupported runtime: {runtime}")


def pair_events(events: list[dict]) -> tuple[list[tuple[dict, dict]], list[dict]]:
    """Pair start and end events per shell id, returning (pairs, unclosed_starts)."""
    open_start: dict[str, dict] = {}
    pairs: list[tuple[dict, dict]] = []
    for ev in events:
        sid = ev["shell"]
        if ev["kind"] == "start":
            if sid in open_start:
                raise ReportError(f"unclosed start event on shell {sid}: {open_start[sid]}")
            open_start[sid] = ev
        elif ev["kind"] == "end":
            st = open_start.pop(sid, None)
            if st is None:
                # Empty line or initial prompt before any command
                continue
            pairs.append((st, ev))
    return pairs, list(open_start.values())


def test_bash_hooks(runtime: str, image: str, namespace: str) -> dict:
    nonce = secrets.token_hex(16)
    cname = f"twinet-hook-bash-{secrets.token_hex(4)}"
    shell_cmd = (
        "exec 73>/tmp/twinet-reports; "
        f"export TWINET_COLLECTION_NONCE={nonce} TWINET_COLLECTION_FD=73; "
        "export PS1='TWINET_PROMPT$ '; "
        "bash --version | head -n 1; "
        "grep -q 'for f in /etc/bash/\\*\\.sh' /etc/bash/bashrc && echo BASHRC_OK || echo BASHRC_BAD; "
        "test -r /etc/bash/twinet.sh && echo HOOK_OK || echo HOOK_BAD; "
        "command -v flock >/dev/null 2>&1 && echo FLOCK_BIN=yes || echo FLOCK_BIN=no; "
        "bash -i; "
        "echo __TWINET_RC__=$?; "
        "echo __TWINET_REPORTS_BEGIN__; base64 /tmp/twinet-reports; echo __TWINET_REPORTS_END__; "
        "echo __TWINET_LOCK_BEGIN__; if [ -f /tmp/lock ]; then base64 /tmp/lock; fi; echo __TWINET_LOCK_END__"
    )
    prompt = rb"TWINET_PROMPT\$ "

    def drive(send, read_until):
        # Wait for the first interactive prompt.
        read_until(prompt)
        seen_prompts = [1]

        def wait_next_prompt(extra_sleep: float = 0.0) -> None:
            if extra_sleep:
                time.sleep(extra_sleep)
            target = seen_prompts[0] + 1
            # Regex matching `target` occurrences of prompt anywhere in transcript
            pat = rb"(?s)(?:" + prompt + rb".*?){" + str(target).encode() + rb"}"
            read_until(pat)
            seen_prompts[0] = target

        # 1. Pipeline: false | true -> exit 0, PIPESTATUS 1,0
        send(b"false | true\n")
        wait_next_prompt()

        # 2. Multi-line for loop
        send(b"for i in 1 2; do\n")
        read_until(rb"> ")
        send(b"echo loop:$i\n")
        read_until(rb"(?s)> .*> ")
        send(b"done\n")
        wait_next_prompt()

        # 3. Leading space
        send(b" echo leading_space_ok\n")
        wait_next_prompt()

        # 4. Non-ASCII UTF-8 text (exercises musl C-locale & 255 masking)
        send("echo 'café 日本語'\n".encode("utf-8"))
        wait_next_prompt()

        # 5. Ctrl-C (exit 130)
        send(b"sleep 30\n")
        time.sleep(0.35)
        send(b"\x03")
        wait_next_prompt()

        # 6. cd updating PWD for subsequent commands
        send(b"cd /tmp\n")
        wait_next_prompt()
        send(b"echo in_tmp_now\n")
        wait_next_prompt()

        # 7. Nested bash (its own ready report with SHLVL=2 and parent PID)
        send(b"bash -i\n")
        wait_next_prompt()
        send(b"echo inside_nested\n")
        wait_next_prompt()
        send(b"exit\n")
        wait_next_prompt()

        # 8. readonly guards blocking unset -f, PS0=, PROMPT_COMMAND=, HISTCONTROL=
        send(b"unset -f __twinet_start\n")
        wait_next_prompt()
        send(b"PS0=evil\n")
        wait_next_prompt()
        send(b"PROMPT_COMMAND=evil\n")
        wait_next_prompt()
        send(b"HISTCONTROL=ignorespace\n")
        wait_next_prompt()

        # 9. flock idiom on fd 9 must not hijack fd 73 reports
        send(b"( flock 9; echo hi ) 9>/tmp/lock\n")
        wait_next_prompt()

        # 10. set +o history reported as history_off
        send(b"set +o history\n")
        wait_next_prompt()
        send(b"echo after_history_off\n")
        wait_next_prompt()
        send(b"set -o history\n")
        wait_next_prompt()

        # Exit outer interactive bash
        send(b"exit\n")

    rc, transcript = run_pty(container_cmd(runtime, image, cname, shell_cmd, namespace), drive)
    text = transcript.decode("utf-8", errors="replace")
    if rc != 0:
        raise ReportError(f"container exited with {rc}:\n{text[-1500:]}")
    if "GNU bash, version 5.2" not in text:
        raise ReportError(f"expected bash 5.2 in {image}:\n{text[:500]}")
    if "BASHRC_OK" not in text or "HOOK_OK" not in text:
        raise ReportError(f"missing BASHRC_OK or HOOK_OK in {image}:\n{text[:600]}")

    # Confirm no OSC 777 report leaked to the PTY output itself.
    if b"\x1b]777;twinet=" in transcript:
        raise ReportError("OSC 777 report leaked into PTY stdout/stderr")

    # Confirm /tmp/lock received no OSC 777 reports.
    lock_bytes = decode_b64_block(text, "LOCK")
    if b"\x1b]777;" in lock_bytes:
        raise ReportError(f"fd 9 lock file captured report bytes: {lock_bytes!r}")

    report_bytes = decode_b64_block(text, "REPORTS")
    shell_events, app_events = parse_osc_reports_strict(report_bytes, nonce)
    if app_events:
        raise ReportError(f"unexpected app events during bash test: {app_events}")

    readies = [e for e in shell_events if e["kind"] == "ready"]
    if len(readies) != 2:
        raise ReportError(f"expected 2 ready reports (outer + nested), got {len(readies)}: {readies}")
    outer, nested = readies[0], readies[1]
    if outer["shell"] == nested["shell"]:
        raise ReportError("nested bash reused parent shell id")
    if nested["ppid"] != outer["pid"]:
        raise ReportError(f"nested ppid {nested['ppid']} != outer pid {outer['pid']}")
    if nested["shlvl"] != outer["shlvl"] + 1:
        raise ReportError(f"nested shlvl {nested['shlvl']} != outer {outer['shlvl']} + 1")

    pairs, unclosed = pair_events(shell_events)
    if any(u["command"] != "exit" for u in unclosed) or len(unclosed) != 2:
        raise ReportError(f"expected only outer and nested 'exit' unclosed, got: {unclosed}")
    outer_pairs = [(s, e) for s, e in pairs if s["shell"] == outer["shell"]]
    nested_pairs = [(s, e) for s, e in pairs if s["shell"] == nested["shell"]]

    def find_pair(plist, pred, desc):
        for s, e in plist:
            if pred(s, e):
                return s, e
        summary = [(s["command"], s["cwd"], e["exit_code"], e["pipestatus"], e["note"]) for s, e in plist]
        raise ReportError(f"missing {desc}; saw: {summary}")

    # 1. Pipeline
    s, e = find_pair(outer_pairs, lambda s, e: s["command"] == "false | true", "pipeline false | true")
    if e["exit_code"] != 0 or e["pipestatus"] != "1,0":
        raise ReportError(f"pipeline bad status: {e}")

    # 2. Multi-line for loop
    find_pair(outer_pairs, lambda s, e: "for i in 1 2; do" in s["command"] and "\n" in s["command"] and "done" in s["command"], "multi-line for loop")

    # 3. Leading space
    find_pair(outer_pairs, lambda s, e: s["command"] == " echo leading_space_ok" and e["exit_code"] == 0, "leading-space command")

    # 4. Non-ASCII UTF-8
    s, e = find_pair(outer_pairs, lambda s, e: "café 日本語" in s["command"], "non-ASCII command")
    if "café 日本語".encode("utf-8") not in s["command_bytes"]:
        raise ReportError(f"non-ASCII bytes corrupted: {s['command_bytes']!r}")

    # 5. Ctrl-C (130)
    s, e = find_pair(outer_pairs, lambda s, e: s["command"] == "sleep 30", "sleep 30 interrupted by Ctrl-C")
    if e["exit_code"] != 130:
        raise ReportError(f"Ctrl-C exit code expected 130, got {e['exit_code']}")

    # 6. cd updating cwd
    find_pair(outer_pairs, lambda s, e: s["command"] == "echo in_tmp_now" and s["cwd"] == "/tmp", "cwd updated to /tmp")

    # 7. Nested bash
    find_pair(nested_pairs, lambda s, e: s["command"] == "echo inside_nested" and e["exit_code"] == 0, "command inside nested bash")

    # 8. readonly guards (each must fail with non-zero exit code; PS0 and PROMPT_COMMAND still emit reports)
    for bad_cmd in ("unset -f __twinet_start", "PS0=evil", "PROMPT_COMMAND=evil", "HISTCONTROL=ignorespace"):
        s, e = find_pair(outer_pairs, lambda s, e, c=bad_cmd: s["command"] == c, f"readonly guard {bad_cmd}")
        if e["exit_code"] == 0:
            raise ReportError(f"readonly guard did not block {bad_cmd}: {e}")

    # 9. flock idiom on fd 9
    find_pair(outer_pairs, lambda s, e: s["command"] == "( flock 9; echo hi ) 9>/tmp/lock", "flock on fd 9")

    # 10. set +o history -> history_off note
    find_pair(outer_pairs, lambda s, e: "history_off" in e["note"].split(","), "history_off note after set +o history")

    # Confirm the readonly errors actually appeared in the terminal output.
    if text.count("readonly") < 3:
        raise ReportError(f"expected readonly error messages in PTY output, saw {text.count('readonly')}")

    return {
        "bash_version": outer["bash_version"],
        "outer_shell": outer["shell"],
        "nested_shell": nested["shell"],
        "outer_commands": len(outer_pairs),
        "nested_commands": len(nested_pairs),
        "raw_reports": len(shell_events),
    }


def test_vtysh_hooks(runtime: str, image: str, namespace: str) -> dict:
    nonce = secrets.token_hex(16)
    cname = f"twinet-hook-vtysh-{secrets.token_hex(4)}"
    shell_cmd = (
        "chown frr:frr /run/frr /var/tmp /var/log/frr; "
        "/usr/lib/frr/mgmtd -d >/dev/null 2>&1; "
        "/usr/lib/frr/zebra -d >/dev/null 2>&1; "
        "/usr/lib/frr/staticd -d >/dev/null 2>&1; "
        "i=0; until vtysh -c 'show version' >/dev/null 2>&1; do i=$((i+1)); [ $i -ge 50 ] && break; sleep 0.1; done; "
        "vtysh --twinet-collection-version; "
        "echo __CAP_RC__=$?; "
        "exec 73>/tmp/vtysh-reports; "
        f"export TWINET_COLLECTION_NONCE={nonce} TWINET_COLLECTION_FD=73; "
        "vtysh -c 'show version' >/dev/null 2>&1; "
        "echo __VTYSH_C_RC__=$?; "
        "vtysh; "
        "echo __VTYSH_INT_RC__=$?; "
        "echo __TWINET_REPORTS_BEGIN__; base64 /tmp/vtysh-reports; echo __TWINET_REPORTS_END__; "
        "exec 73>&-; "
        "echo __TWINET_CLOSED_BEGIN__; "
        "vtysh -c 'show version' 2>&1; "
        "echo __CLOSED_RC__=$?; "
        "echo __TWINET_CLOSED_END__; "
        "echo __TWINET_UNSET_BEGIN__; "
        "env -u TWINET_COLLECTION_FD vtysh -c 'show version' >/dev/null 2>&1; "
        "echo __UNSET_RC__=$?; "
        "echo __TWINET_UNSET_END__"
    )

    def drive(send, read_until):
        # Wait for interactive vtysh prompt (hostname# or hostname(config)#)
        prompt_re = rb"[^\r\n]+(?:\([^\r\n]*\))?# "
        read_until(prompt_re, deadline_s=20.0)
        seen = [1]

        def send_cmd(cmd: str) -> None:
            send((cmd + "\n").encode("utf-8"))
            target = seen[0] + 1
            pat = rb"(?s)(?:" + prompt_re + rb".*?){" + str(target).encode() + rb"}"
            read_until(pat, deadline_s=15.0)
            seen[0] = target

        send_cmd("configure terminal")
        send_cmd("interface lo")
        send_cmd("exit")
        send_cmd("end")
        send_cmd("definitely-invalid-command")
        send(b"exit\n")

    rc, transcript = run_pty(container_cmd(runtime, image, cname, shell_cmd, namespace, for_frr=True), drive)
    text = transcript.decode("utf-8", errors="replace")
    if rc != 0:
        raise ReportError(f"vtysh container exited with {rc}:\n{text[-1500:]}")
    if b"\x1b]777;twinet=" in transcript:
        raise ReportError("vtysh OSC 777 report leaked into PTY stdout/stderr")

    report_bytes = decode_b64_block(text, "REPORTS")
    shell_events, app_events = parse_osc_reports_strict(report_bytes, nonce)
    if shell_events:
        raise ReportError(f"unexpected shell events during vtysh test: {shell_events}")

    starts = [e for e in app_events if e["type"] == "command_start"]
    ends = [e for e in app_events if e["type"] == "command_end"]
    app_starts = [e for e in app_events if e["type"] == "application_start"]
    app_ends = [e for e in app_events if e["type"] == "application_end"]

    if len(app_starts) != 2 or len(app_ends) != 2:
        raise ReportError(f"expected 2 vtysh invocations (-c + interactive), got start={len(app_starts)} end={len(app_ends)}")

    by_id_start = {e["command_id"]: e for e in starts}
    by_id_end = {e["command_id"]: e for e in ends}
    if set(by_id_start) != set(by_id_end):
        raise ReportError(f"unpaired vtysh commands: starts={by_id_start.keys()} ends={by_id_end.keys()}")

    def find_cmd(name: str):
        for cid, st in by_id_start.items():
            if st["command"] == name:
                return st, by_id_end[cid]
        raise ReportError(f"missing vtysh command {name!r}; saw {[s['command'] for s in starts]}")

    # Check entering and leaving config mode.
    st_conf, en_conf = find_cmd("configure terminal")
    if st_conf["mode_before"] == en_conf["mode_after"] or "config" not in en_conf["mode_after"]:
        raise ReportError(f"configure terminal did not transition into config mode: before={st_conf['mode_before']} after={en_conf['mode_after']}")
    st_end, en_end = find_cmd("end")
    if en_end["mode_after"] != st_conf["mode_before"]:
        raise ReportError(f"end did not return to {st_conf['mode_before']}: {en_end}")
    # Check unknown command result code (2 in FRR).
    _, en_inv = find_cmd("definitely-invalid-command")
    if en_inv["result_code"] != 2:
        raise ReportError(f"expected FRR CMD_WARNING/ERR_NO_MATCH (2), got {en_inv}")

    # Check closed fd 73 behavior.
    closed_block = extract_block(text, "CLOSED")
    rc_match = re.search(r"__CLOSED_RC__=(\d+)", closed_block)
    if not rc_match or int(rc_match.group(1)) != 125:
        raise ReportError(f"expected exit code 125 when fd 73 is closed, got:\n{closed_block}")
    if "fd 73" not in closed_block or "TWINET_COLLECTION_FD" not in closed_block:
        raise ReportError(f"closed-fd error message missing fd 73 or TWINET_COLLECTION_FD hint:\n{closed_block}")

    unset_block = extract_block(text, "UNSET")
    unset_match = re.search(r"__UNSET_RC__=(\d+)", unset_block)
    if not unset_match or int(unset_match.group(1)) == 125:
        raise ReportError(f"unsetting TWINET_COLLECTION_FD should not exit 125, got:\n{unset_block}")

    return {
        "invocations": len(app_starts),
        "commands_reported": len(starts),
        "closed_fd_rc": int(rc_match.group(1)),
        "closed_fd_message": [ln.strip() for ln in closed_block.strip().splitlines() if not ln.startswith("__CLOSED_RC__=")],
        "unset_fd_rc": int(unset_match.group(1)),
        "modes": {
            "configure_terminal": [st_conf["mode_before"], en_conf["mode_after"]],
            "end": [st_end["mode_before"], en_end["mode_after"]],
        },
    }


def check_hook_copies(repo_root: Path) -> None:
    contents = {}
    for kind in SH_DIRS:
        path = repo_root / "images" / kind / "twinet.sh"
        if not path.is_file():
            raise ReportError(f"missing {path}")
        contents[kind] = path.read_bytes()
    unique = set(contents.values())
    if len(unique) != 1:
        raise ReportError("images/*/twinet.sh files are not byte-for-byte identical")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", choices=("docker", "containerd"), default="docker")
    parser.add_argument("--namespace", default="twinet", help="containerd namespace (for --runtime containerd)")
    parser.add_argument("--image", action="append", required=True, help="image reference to test (repeatable)")
    parser.add_argument("--vtysh-image", action="append", default=[], help="image reference that must pass vtysh tests")
    parser.add_argument("--check-copies", action="store_true", help="verify images/*/twinet.sh are identical")
    args = parser.parse_args()

    if args.check_copies:
        check_hook_copies(Path(__file__).resolve().parent.parent)
        print("OK   images/*/twinet.sh are byte-for-byte identical")

    results = {}
    for image in args.image:
        bash_res = test_bash_hooks(args.runtime, image, args.namespace)
        print(f"PASS bash  {image}: {json.dumps(bash_res)}")
        entry = {"bash": bash_res}
        if image in args.vtysh_image:
            vtysh_res = test_vtysh_hooks(args.runtime, image, args.namespace)
            print(f"PASS vtysh {image}: {json.dumps(vtysh_res)}")
            entry["vtysh"] = vtysh_res
        results[image] = entry
    return 0


if __name__ == "__main__":
    sys.exit(main())
