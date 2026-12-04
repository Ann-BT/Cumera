from datetime import datetime


def pkt_log(src: str, dst: str, proto: str, summary: str, **kv) -> str:
    """Format and print a single tshark-style packet line."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    tail = " | " + " ".join(f"{k}={v}" for k, v in kv.items() if v is not None) if kv else ""
    line = f"{ts} {src} -> {dst} {proto} {summary}{tail}"
    print(line, flush=True)
    return line


def verdict_log(passed: bool, summary: str) -> str:
    """Format and print the final [PASS]/[FAIL] verdict line."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    tag = "[PASS]" if passed else "[FAIL]"
    line = f"{ts} {tag} {summary}"
    print(line, flush=True)
    return line
