# Dashboard

Install Node.js with npm, then build the Vue interface while internet access is temporarily available:

```bash
npm --prefix frontend install
npm --prefix frontend run build
```

Disable the lab's NAT connection before security exercises. Start the API with the existing database configuration:

```bash
python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 in the VM's browser. The dashboard reads real stored summaries, protocol counts, capture details and alerts. The dashboard refreshes automatically about every three seconds when enabled. The charts are cumulative stored-report counts, not time-series measurements. New live detections display in-app toasts after the initial load; desktop notifications are independent of the browser. See [Snort](snort.md). Live capture is performed by a separate [sensor](live.md), not the browser; auto-refresh is not evidence that the sensor is running.

Swagger UI assets are copied into the frontend build, so /docs also works offline. Without a frontend build, the root and documentation pages show local build instructions and the JSON API remains available.

Use only loopback; the local API has no authentication. No remote fonts, analytics or CDN scripts are used.

See [SOC workflow](soc.md) for sensor heartbeats, traffic and review states.
