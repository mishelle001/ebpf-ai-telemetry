import asyncio
import json
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Literal
from mcp.server.fastmcp import FastMCP

DB_PATH = Path(__file__).resolve().parent / "telemetry.db"
IFACE_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")

mcp = FastMCP("linux-telemetry-mcp")


# --- DATABASE SETUP ---


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS retransmit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                process TEXT NOT NULL,
                dest_ip TEXT NOT NULL,
                dest_port INTEGER NOT NULL,
                count INTEGER NOT NULL
            )
            """
        )
        conn.commit()


def record_retransmits(rows: list[tuple[str, str, int, int]]) -> None:
    if not rows:
        return
    with sqlite3.connect(DB_PATH) as conn:
        conn.executemany(
            """
            INSERT INTO retransmit_history (process, dest_ip, dest_port, count)
            VALUES (?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()


# --- VALIDATION & PARSING HELPERS ---


def clamp_int(value: Any, default: int, min_val: int, max_val: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, num))


def validate_iface(iface: Any, default: str = "lo") -> str:
    if isinstance(iface, str) and IFACE_PATTERN.match(iface):
        return iface
    return default


def normalize_port(raw_port: Any) -> int:
    try:
        port = int(str(raw_port).strip())
    except (TypeError, ValueError):
        return 0
    if port > 65535:
        port = ((port & 0xFF) << 8) | ((port >> 8) & 0xFF)
    return port if 0 <= port <= 65535 else 0


def parse_bpftrace_map(raw_map: Any) -> list[dict[str, Any]]:
    parsed: list[dict[str, Any]] = []
    if not isinstance(raw_map, dict):
        return parsed

    for key, val in raw_map.items():
        try:
            count = int(val)
        except (TypeError, ValueError):
            continue
        if count <= 0:
            continue

        if isinstance(key, str):
            parts = [p.strip() for p in key.split(",")]
            if len(parts) >= 3:
                proc_name = parts[0]
                dest_ip = parts[1]
                dest_port = normalize_port(parts[2])
            elif len(parts) == 2:
                proc_name = parts[0]
                dest_ip = parts[1]
                dest_port = 0
            else:
                proc_name = key
                dest_ip = "unknown"
                dest_port = 0

            parsed.append(
                {
                    "process": proc_name,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "destination": f"{dest_ip}:{dest_port}" if dest_port else dest_ip,
                    "retries": count,
                }
            )
    return parsed


def _run_cmd(args: list[str], timeout: int = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


# --- MCP TOOLS (v2) ---


@mcp.tool()
async def get_retransmit_spikes(window_sec: int = 10) -> str:
    """Get TCP retransmission spikes over a recent time window (1-60s). Returns process, destination IP:port, and retry counts."""
    window = clamp_int(window_sec, default=10, min_val=1, max_val=60)
    bpf_script = (
        f"tracepoint:tcp:tcp_retransmit_skb {{ "
        f"  @[comm, ntop(args->daddr), args->dport] = count(); "
        f"}} "
        f"interval:s:{window} {{ print(@); clear(@); exit(); }}"
    )
    cmd = ["sudo", "-n", "bpftrace", "-f", "json", "-e", bpf_script]

    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdout, stderr = await asyncio.to_thread(proc.communicate, None, window + 8)

        if proc.returncode not in (0, None) and not stdout.strip():
            err_msg = (stderr or "").strip() or f"bpftrace exited with code {proc.returncode}"
            return f"Failed to collect eBPF telemetry: {err_msg}"

        results: list[dict[str, Any]] = []
        db_rows: list[tuple[str, str, int, int]] = []

        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            raw_map = event.get("data", {}).get("@", {})
            for item in parse_bpftrace_map(raw_map):
                results.append(
                    {
                        "process": item["process"],
                        "destination": item["destination"],
                        "retries": item["retries"],
                    }
                )
                db_rows.append(
                    (
                        item["process"],
                        item["dest_ip"],
                        item["dest_port"],
                        item["retries"],
                    )
                )

        if db_rows:
            await asyncio.to_thread(record_retransmits, db_rows)

        if not results:
            return f"No TCP retransmissions detected in the last {window}s."

        return json.dumps(results, indent=2)

    except subprocess.TimeoutExpired:
        if proc is not None:
            proc.kill()
            await asyncio.to_thread(proc.communicate)
        return f"Timed out waiting for eBPF telemetry after {window + 8}s."
    except FileNotFoundError:
        return "Required command ('sudo' or 'bpftrace') was not found."
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            proc.kill()
        return f"Error collecting retransmission telemetry: {exc}"


@mcp.tool()
async def inspect_tcp_sockets(
    state: Literal["all", "retrans", "established", "listen"] = "all",
) -> str:
    """Inspect TCP sockets via ss. States: all, retrans, established, listen."""
    normalized = (state or "all").strip().lower()
    state_cmds: dict[str, list[str]] = {
        "retrans": ["ss", "-tan", "state", "retrans"],
        "established": ["ss", "-tan", "state", "established"],
        "listen": ["ss", "-tln"],
        "all": ["ss", "-tan"],
    }
    cmd = state_cmds.get(normalized, ["ss", "-tan"])

    try:
        res = await asyncio.to_thread(_run_cmd, cmd, 10)
        if res.returncode != 0:
            return f"ss failed: {(res.stderr or '').strip() or f'exit {res.returncode}'}"
        lines = res.stdout.splitlines()
        if len(lines) > 101:
            lines = lines[:101] + ["... (truncated to first 100 socket entries)"]
        return "\n".join(lines).strip() or "No sockets found."
    except subprocess.TimeoutExpired:
        return "ss command timed out."
    except FileNotFoundError:
        return "'ss' command not found (install iproute2)."


@mcp.tool()
async def check_interface_stats(iface: str = "lo") -> str:
    """Check network interface RX/TX statistics (bytes, packets, errors, drops)."""
    clean_iface = validate_iface(iface, default="lo")
    try:
        res = await asyncio.to_thread(_run_cmd, ["ip", "-s", "link", "show", "dev", clean_iface], 10)
        if res.returncode != 0:
            avail = await asyncio.to_thread(_run_cmd, ["ip", "-br", "link"], 5)
            avail_text = avail.stdout.strip() if avail.returncode == 0 else "unavailable"
            return f"Interface '{clean_iface}' not found. Available interfaces:\n{avail_text}"
        return res.stdout.strip()
    except subprocess.TimeoutExpired:
        return "ip command timed out."
    except FileNotFoundError:
        return "'ip' command not found (install iproute2)."


@mcp.tool()
async def query_retransmit_history(minutes: int = 15) -> str:
    """Query recent historical TCP retransmission events stored in SQLite (1 to 1440 minutes)."""
    mins = clamp_int(minutes, default=15, min_val=1, max_val=1440)
    try:
        def _query() -> list[tuple[Any, ...]]:
            with sqlite3.connect(DB_PATH) as conn:
                cur = conn.execute(
                    """
                    SELECT timestamp, process, dest_ip, dest_port, SUM(count) AS total_retries
                    FROM retransmit_history
                    WHERE timestamp >= datetime('now', ?)
                    GROUP BY timestamp, process, dest_ip, dest_port
                    ORDER BY timestamp DESC
                    LIMIT 50
                    """,
                    (f"-{mins} minutes",),
                )
                return cur.fetchall()

        rows = await asyncio.to_thread(_query)
        if not rows:
            return f"No recorded retransmissions in the last {mins} minutes."

        formatted = [
            {
                "timestamp": r[0],
                "process": r[1],
                "destination": f"{r[2]}:{r[3]}" if r[3] else r[2],
                "retries": r[4],
            }
            for r in rows
        ]
        return json.dumps(formatted, indent=2)
    except Exception as exc:
        return f"Failed to query history database: {exc}"


@mcp.tool()
async def simulate_loss_test(
    iface: str = "lo",
    loss_pct: int = 10,
    duration: int = 10,
    allow_non_loopback: bool = False,
) -> str:
    """Simulate packet loss using tc netem (1-50% loss, 1-30s duration; defaults to 'lo' and auto-cleans up)."""
    clean_iface = validate_iface(iface, default="lo")
    if clean_iface != "lo" and not allow_non_loopback:
        return (
            f"Refusing to apply tc netem loss on '{clean_iface}' without allow_non_loopback=True. "
            "Use 'lo' for safe isolated testing."
        )

    pct = clamp_int(loss_pct, default=10, min_val=1, max_val=50)
    secs = clamp_int(duration, default=10, min_val=1, max_val=30)

    added = False
    try:
        add_res = await asyncio.to_thread(
            _run_cmd,
            ["sudo", "-n", "tc", "qdisc", "replace", "dev", clean_iface, "root", "netem", "loss", f"{pct}%"],
            5,
        )
        if add_res.returncode != 0:
            err_msg = (add_res.stderr or "").strip() or f"exit {add_res.returncode}"
            return f"Failed to apply tc netem rule on {clean_iface}: {err_msg}"

        added = True
        await asyncio.sleep(secs)
        return f"Simulated {pct}% packet loss on {clean_iface} for {secs}s. Cleanup complete."

    except asyncio.CancelledError:
        raise
    except subprocess.TimeoutExpired:
        return "tc command timed out while applying or updating packet loss rule."
    except FileNotFoundError:
        return "Required command ('sudo' or 'tc') was not found."
    except Exception as exc:
        return f"Error during packet loss simulation: {exc}"
    finally:
        if added:
            await asyncio.to_thread(
                _run_cmd,
                ["sudo", "-n", "tc", "qdisc", "del", "dev", clean_iface, "root"],
                5,
            )


if __name__ == "__main__":
    init_db()
    mcp.run()
