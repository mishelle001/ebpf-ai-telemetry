import subprocess
import json
import urllib.request

# 1. Start bpftrace emitting JSON every 5 seconds
bpf_cmd = [
    "sudo", "bpftrace", "-f", "json", "-e",
    # Use args->saddr and args->daddr directly! 
    "tracepoint:tcp:tcp_retransmit_skb { @[comm, ntop(args->daddr)] = count(); } interval:s:5 { print(@); clear(@); }"
]

def ask_local_ai(summary_text):
    prompt = (
        f"You are a concise network assistant. In the last 5 seconds, Linux kernel TCP "
        f"retransmissions occurred for these processes: {summary_text}. "
        f"In 2 short sentences, explain what this likely means in plain English."
    )
    req = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=json.dumps({"model": "qwen2.5:1.5b", "prompt": prompt, "stream": False,
            "options": {
                "temperature": 0.1,  # Pro-tip: Lower temperature = more factual, less creative
                "num_predict": 50    # Pro-tip: Keep the answer short and punchy
            }
}).encode(),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())["response"].strip()

print("Listening to kernel TCP retries (Ctrl+C to stop)...")
proc = subprocess.Popen(bpf_cmd, stdout=subprocess.PIPE, text=True)

for line in proc.stdout:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        # bpftrace JSON output puts map data under "data" -> "@"
        counts = event.get("data", {}).get("@", {})
        total_retries = sum(counts.values())

        if total_retries >= 3:
            print(f"\n[Spike detected] {counts}")
            explanation = ask_local_ai(json.dumps(counts))
            print(f"[AI Insight] {explanation}")
    except Exception:
        pass
try:
    proc.wait()
except KeyboardInterrupt:
    print("\nStopping capture and shutting down...")
    proc.terminate() # Kills the bpftrace process cleanly
