# Kernel Visualizer

Browser canvas (React Flow + three.js) that animates kernel flows and fires probe requests at a
MoreInLaw host. No build step: dependencies load from esm.sh, so the browser needs internet access.

Lives only on the `kernel-with-visualizer` branch; it is never merged to `main` or published
to crates.io.

## Run

Requires Python 3 (standard library only).

```bash
python3 visualizer/serve.py          # port 8080
python3 visualizer/serve.py 9000     # another port
```

Open the `Local` URL it prints (or the `LAN` URL from another device on the same network).
Stop with Ctrl+C.

`serve.py` serves this folder and forwards `/proxy/<path>` to the test server
`https://34-82-219-36.sslip.io` so live calls avoid CORS. To target another host, set its URL in
the page's host field; it is sent as the `X-Target-Host` header.

## Modes

- **SIM**: responses come from `kernel-sim.js`, which mirrors the kernel's `src/` rules.
- **LIVE**: real HTTP responses from the target host, labelled with status and latency.

Opening `index.html` directly from disk does not work: ES modules and the proxy need the server.
