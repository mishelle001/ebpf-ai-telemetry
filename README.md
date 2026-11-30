![Telemetry Demo](demo.png)
#  eBPF-Powered Semantic Packet Telemetry

This project bridges the gap between low-level Linux kernel networking and modern Local AI (SLMs). It uses `bpftrace` to hook into TCP retransmissions in real-time, feeds the metadata to a local AI model (via Ollama), and generates a plain-English hypothesis about network anomalies.

##  How it Works
1. **Fast Path (Kernel):** An eBPF script hooks `tcp:tcp_retransmit_skb` and counts retransmissions per process and destination IP every 5 seconds.
2. **Decision Logic (Python):** A Python script parses the JSON output. If it detects a spike (>= 3 retries), it formats the data.
3. **Slow Path (AI):** It sends the structured data to a local quantized model (`qwen2.5:1.5b`) running on Ollama, asking for a concise, plain-English explanation of the anomaly.

##  Prerequisites
You must have the following installed on your Linux machine:
* `bpftrace` (`sudo apt install bpftrace`)
* `ollama` (with the `qwen2.5:1.5b` model pulled)

##  How to Run
1. Cache your sudo password:
   ```bash
   sudo -v

2.Run the script:

bash
python3 kernel_ai.py
In a new terminal, force some packet loss to trigger the AI:

bash
curl -o /dev/null http://speedtest.tele2.net/100MB.zip
(Or use tc to artificially drop packets).
Example Output
text
 [Spike detected!] Total Retries: 8
   - curl -> 195.67.21.10: 8 retries
 Asking AI for analysis...
 [AI Insight] The curl process is experiencing TCP retransmissions to a remote web server. This suggests packet loss on the local Wi-Fi connection, likely due to network congestion or a weak signal.
