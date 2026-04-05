import csv
import io
import json
import os
from datetime import datetime, timezone

from flask import Flask, flash, redirect, render_template, request, session, url_for, Response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from scanner import resolve_target, is_restricted_target, scan_ports


app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-only-change-this-secret")

# Keep scans bounded so the app cannot be used as a high-volume scanner.
MAX_PORT_SPAN = 4096
MIN_PORT = 1
MAX_PORT = 65535

# In-memory rate limiter: sufficient for local/demo deployment.
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["30 per hour", "10 per minute"],
    app=app,
)


def parse_port(value: str, field_name: str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field_name} must be a number.")

    if port < MIN_PORT or port > MAX_PORT:
        raise ValueError(f"{field_name} must be between {MIN_PORT} and {MAX_PORT}.")

    return port


def log_scan_history(record: dict) -> None:
    """Append minimal JSONL history records for audit and demonstration."""
    log_path = os.path.join(app.root_path, "scan_history.log")
    with open(log_path, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(record) + "\n")


@app.route("/", methods=["GET"])
def home():
    return render_template("home.html")


@app.route("/scan", methods=["POST"])
@limiter.limit("5 per minute")
def scan():
    target = request.form.get("target", "").strip()
    start_port_raw = request.form.get("start_port", "")
    end_port_raw = request.form.get("end_port", "")
    enable_banner = request.form.get("banner") == "on"

    if not target:
        flash("Target IP/domain is required.", "danger")
        return redirect(url_for("home"))

    try:
        start_port = parse_port(start_port_raw, "Start port")
        end_port = parse_port(end_port_raw, "End port")
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("home"))

    if start_port > end_port:
        flash("Start port cannot be greater than end port.", "danger")
        return redirect(url_for("home"))

    if (end_port - start_port + 1) > MAX_PORT_SPAN:
        flash(f"Port range too large. Max {MAX_PORT_SPAN} ports per scan.", "danger")
        return redirect(url_for("home"))

    normalized_target, resolved_ip, resolve_error = resolve_target(target)
    if resolve_error:
        flash(resolve_error, "danger")
        return redirect(url_for("home"))

    if is_restricted_target(resolved_ip):
        flash("Scanning internal or restricted IP addresses is not allowed.", "danger")
        return redirect(url_for("home"))

    scan_output = scan_ports(
        ip=resolved_ip,
        start_port=start_port,
        end_port=end_port,
        max_threads=300,
        timeout=0.8,
        banner_grab=enable_banner,
    )

    result_payload = {
        "target": normalized_target,
        "target_ip": scan_output["target_ip"],
        "start_port": scan_output["start_port"],
        "end_port": scan_output["end_port"],
        "total_ports": scan_output["total_ports"],
        "open_count": scan_output["open_count"],
        "closed_count": scan_output["closed_count"],
        "filtered_count": scan_output["filtered_count"],
        "duration_seconds": scan_output["duration_seconds"],
        "results": scan_output["results"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    session["scan_result"] = result_payload

    log_scan_history(
        {
            "timestamp": result_payload["created_at"],
            "client_ip": get_remote_address(),
            "target": result_payload["target"],
            "resolved_ip": result_payload["target_ip"],
            "start_port": start_port,
            "end_port": end_port,
            "open_count": result_payload["open_count"],
            "duration_seconds": result_payload["duration_seconds"],
        }
    )

    return redirect(url_for("results"))


@app.route("/results", methods=["GET"])
def results():
    data = session.get("scan_result")
    if not data:
        flash("No scan results found. Run a scan first.", "warning")
        return redirect(url_for("home"))

    return render_template("results.html", scan=data)


@app.route("/export/<fmt>", methods=["GET"])
def export_results(fmt: str):
    data = session.get("scan_result")
    if not data:
        flash("No scan result available to export.", "warning")
        return redirect(url_for("home"))

    fmt = fmt.lower().strip()
    if fmt not in {"csv", "txt"}:
        flash("Unsupported export format.", "danger")
        return redirect(url_for("results"))

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Port", "Status", "Service", "Banner"])
        for item in data["results"]:
            writer.writerow([item["port"], item["status"], item["service"], item.get("banner", "")])

        file_name = "scan_results.csv"
        mimetype = "text/csv"
        body = output.getvalue()
    else:
        lines = [
            f"Target: {data['target']} ({data['target_ip']})",
            f"Range: {data['start_port']} - {data['end_port']}",
            f"Total: {data['total_ports']} | Open: {data['open_count']} | Closed: {data['closed_count']} | Filtered: {data['filtered_count']}",
            f"Duration: {data['duration_seconds']} seconds",
            "",
            "PORT\tSTATUS\tSERVICE\tBANNER",
        ]
        for item in data["results"]:
            lines.append(
                f"{item['port']}\t{item['status']}\t{item['service']}\t{item.get('banner', '')}"
            )

        file_name = "scan_results.txt"
        mimetype = "text/plain"
        body = "\n".join(lines)

    response = Response(body, mimetype=mimetype)
    response.headers["Content-Disposition"] = f"attachment; filename={file_name}"
    return response


@app.errorhandler(429)
def ratelimit_handler(_):
    flash("Rate limit exceeded. Please wait before scanning again.", "danger")
    return redirect(url_for("home")), 429


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
