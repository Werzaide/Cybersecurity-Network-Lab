# Dashboard

Install Node.js with npm, then build the React interface while internet access is temporarily available:

```bash
npm --prefix frontend install
npm --prefix frontend run build
```

Disable the lab's NAT connection before security exercises. Start the API with the existing database configuration:

```bash
python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 in the VM's browser. The dashboard reads real stored summaries, protocol counts, capture details and alerts. Use Refresh after importing additional captures. The charts are cumulative imported-capture counts, not time-series measurements. The dashboard does not capture packets or provide real-time detection yet.

Swagger UI assets are copied into the frontend build, so /docs also works offline. Without a frontend build, the root and documentation pages show local build instructions and the JSON API remains available.

Use only loopback; the read-only local API has no authentication. No remote fonts, analytics or CDN scripts are used.
