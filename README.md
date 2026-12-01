# eBPF Semantic Packet Telemetry & MCP Server

This project connects low-level Linux kernel networking telemetry to AI assistants. It uses eBPF (via `bpftrace`) to monitor TCP retransmissions in real time and exposes those diagnostics through a Model Context Protocol (MCP) server over `stdio`.

It consists of two parts:
1. **Local AI Chat Script (`kernel_ai.py`):** A standalone Python script that feeds live kernel telemetry into a local Ollama model (`qwen2.5:1.5b`) for plain-English diagnostics.
2. **MCP Server (`telemetry_mcp_server.py`):** A `FastMCP` server over `stdio` that lets MCP clients—such as Claude Desktop or MCP Inspector—query live kernel and socket state on demand.

## Proof of Concept

### 1. Autonomous Diagnosis via Claude Desktop (MCP)
Claude Desktop connected to the MCP server, calling `get_retransmit_spikes` during simulated packet loss and recognizing that `swapper/0` represents the kernel's idle/timer context handling the TCP retransmission timer.

![Claude Desktop analyzing eBPF data](mcpdemo3.png)

### 2. MCP Inspector UI
The server exposes five diagnostic tools (`get_retransmit_spikes`, `inspect_tcp_sockets`, `check_interface_stats`, `query_retransmit_history`, and `simulate_loss_test`) for interactive browser testing.

![MCP Inspector Tools](mcpdemo1.png)

### 3. Local AI Chat Loop
A local loop using Ollama (`qwen2.5:1.5b`) to summarize and explain live kernel retransmission events.

![Local AI Chat](AIDemo1.png)

## Prerequisites

- **Linux** (tested on Debian)
- `bpftrace`, `ss`, `ip` (`iproute2`), `tc` (`netem` support), and `socat` (for triggering test retransmissions)
- `python3` and `python3-venv`
- **Ollama** with the `qwen2.5:1.5b` model pulled (for the local chat script)

### Passwordless `sudo` Setup
Because the MCP server runs non-interactively over `stdio` without a TTY, configure passwordless `sudo` (`sudo -n`) for the required binaries via `sudo visudo`:

```text
yourusername ALL=(ALL) NOPASSWD: /usr/bin/bpftrace, /usr/sbin/tc, /usr/bin/ss, /usr/bin/ip
## How to Run

### Step 1: Create the Project Directory and Virtual Environment
```bash
mkdir -p ~/mcp-telemetry && cd ~/mcp-telemetry
python3 -m venv venv
source venv/bin/activate
```

### Step 2: Create `requirements.txt` and Install Dependencies
```bash
nano requirements.txt
```

Add the following line, then save and exit (`Ctrl+O`, `Enter`, `Ctrl+X`):

```text
mcp<2.0.0
```

Install the dependency into the virtual environment:

```bash
pip install -r requirements.txt
```

### Part 1: The MCP Server (`telemetry_mcp_server.py`)
1. Test interactively with **MCP Inspector**:
   ```bash
   npx @modelcontextprotocol/inspector /path/to/your/venv/bin/python3 /path/to/your/telemetry_mcp_server.py
   ```
2. Or add the server to your Claude Desktop config (`~/.config/Claude/claude_desktop_config.json`):
   ```json
   {
     "mcpServers": {
       "linux-telemetry": {
         "command": "/path/to/your/venv/bin/python3",
         "args": ["/path/to/your/telemetry_mcp_server.py"]
       }
     }
   }
   ```

### Part 2: The Local AI Chat Script (Ollama)
1. Make sure Ollama is running and `qwen2.5:1.5b` is pulled (`ollama pull qwen2.5:1.5b`), then start the script:
   ```bash
   python3 kernel_ai.py
   ```
2. Force a TCP retransmission in another terminal to test detection:
   ```bash
   socat - TCP:10.255.255.1:80
   ```

## Security and Safety Notes
- **Targeted `sudo` instead of root:** This project requires `sudo` privileges to attach eBPF probes and manage `tc` rules. Avoid running the full script or server as `root`; use scoped passwordless `sudo` rules for the specific binaries needed.
- **Loopback-first fault injection:** `simulate_loss_test` defaults to `lo`, clamps loss percentage and duration, and cleans up `tc` rules in a `finally` block. Keep `allow_non_loopback=False` unless deliberately testing another interface.
- **Read-only inspection:** Socket lookups (`ss`), interface counters (`ip -s link`), retransmission tracing (`bpftrace`), and SQLite history queries (`telemetry.db`) only read telemetry and do not modify network state.
