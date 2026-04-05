# Port Scanning Tool (Flask)

A production-minded Flask web app that performs TCP port scanning similar to basic Nmap connect scans.

## Features

- Scan target IP or domain
- Custom port range scanning
- Port state classification: open, closed, filtered
- Service detection for common ports + system lookup fallback
- Optional banner grabbing for open ports
- Multi-threaded scanning for speed
- Input validation and restricted/internal target blocking
- Rate limiting on scan endpoint
- Export scan report as CSV/TXT
- Scan history logging (`scan_history.log`)

## Project Structure

- `app.py` - Flask routes, validation, rate limits, exports
- `scanner.py` - Socket-based scanning logic
- `templates/` - HTML templates
- `static/` - CSS/JS assets

## Setup and Run (Windows PowerShell)

1. Open terminal in project folder:

```powershell
cd "c:\Users\anike\OneDrive\Desktop\Data\Port Scanning System"
```

2. Create virtual environment:

```powershell
python -m venv .venv
```

3. Activate environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

4. Install dependencies:

```powershell
pip install -r requirements.txt
```

5. Run the app:

```powershell
python app.py
```

6. Open browser:

- `http://127.0.0.1:5000`

## Security Notes

- The app blocks scanning private, loopback, link-local, multicast, reserved, and unspecified IPs.
- Scans are rate limited and port range span is capped.
- Use only on systems you own or are authorized to test.

## Interview Talking Points

- TCP connect scanning using `socket.connect_ex`
- Thread pools for concurrent I/O-bound work
- Tradeoffs in classifying closed vs filtered states
- Safe-guarding scanner abuse through validation/rate limits
- Export/audit trail implementation for operational usability
