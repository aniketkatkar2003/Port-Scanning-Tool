import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# Limit worker count to avoid exhausting local resources.
DEFAULT_MAX_THREADS = 200
DEFAULT_TIMEOUT = 0.8

# Common TCP services for friendly display.
COMMON_SERVICES = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}

HOSTNAME_PATTERN = re.compile(r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}\\.)*[A-Za-z0-9-]{1,63}$")


def is_valid_hostname(hostname: str) -> bool:
    """Validate hostname with a conservative RFC-style pattern."""
    if not hostname:
        return False
    if hostname.endswith("."):
        hostname = hostname[:-1]
    return bool(HOSTNAME_PATTERN.match(hostname))


def resolve_target(target: str):
    """Resolve a target domain/IP into a normalized target and IPv4/IPv6 string."""
    value = (target or "").strip()
    if not value:
        return None, None, "Target is required."

    try:
        ip_obj = ipaddress.ip_address(value)
        return value, str(ip_obj), None
    except ValueError:
        pass

    if not is_valid_hostname(value):
        return None, None, "Invalid domain name format."

    try:
        # gethostbyname resolves to IPv4 for simpler TCP scanning behavior.
        resolved_ip = socket.gethostbyname(value)
        return value, resolved_ip, None
    except socket.gaierror:
        return None, None, "Could not resolve domain to an IP address."


def is_restricted_target(ip_str: str) -> bool:
    """Block common internal/special-use address spaces from being scanned."""
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def identify_service(port: int) -> str:
    """Best effort service name lookup."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "Unknown"


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """Try to read a service banner from an open socket."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            try:
                sock.sendall(b"\\r\\n")
            except OSError:
                # Some services do not accept immediate writes.
                pass
            data = sock.recv(256)
            if data:
                text = data.decode("utf-8", errors="replace").strip()
                return text[:200]
    except OSError:
        return ""
    return ""


def scan_port(ip: str, port: int, timeout: float, banner_grab: bool):
    """Scan one TCP port and classify state based on socket behavior."""
    status = "filtered"
    service = "Unknown"
    banner = ""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))

            if result == 0:
                status = "open"
                service = identify_service(port)
            elif result in {10061, 111, 61}:
                status = "closed"
            elif result in {10060, 110}:
                status = "filtered"
            else:
                # Unknown codes are typically timeout/firewall-ish from scanner perspective.
                status = "filtered"

        if status == "open" and banner_grab:
            banner = grab_banner(ip, port, timeout)

    except socket.timeout:
        status = "filtered"
    except OSError:
        status = "closed"

    return {
        "port": port,
        "status": status,
        "service": service,
        "banner": banner,
    }


def scan_ports(
    ip: str,
    start_port: int,
    end_port: int,
    max_threads: int = DEFAULT_MAX_THREADS,
    timeout: float = DEFAULT_TIMEOUT,
    banner_grab: bool = False,
):
    """Run a threaded TCP connect scan and return detailed structured results."""
    started_at = time.perf_counter()
    ports = range(start_port, end_port + 1)
    total_ports = (end_port - start_port) + 1

    workers = min(max_threads, total_ports)
    scan_results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(scan_port, ip, port, timeout, banner_grab): port
            for port in ports
        }

        for future in as_completed(future_map):
            scan_results.append(future.result())

    scan_results.sort(key=lambda item: item["port"])

    open_ports = [item for item in scan_results if item["status"] == "open"]
    closed_count = sum(1 for item in scan_results if item["status"] == "closed")
    filtered_count = sum(1 for item in scan_results if item["status"] == "filtered")
    duration = round(time.perf_counter() - started_at, 3)

    return {
        "target_ip": ip,
        "start_port": start_port,
        "end_port": end_port,
        "total_ports": total_ports,
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "filtered_count": filtered_count,
        "duration_seconds": duration,
        "results": scan_results,
        "open_ports": open_ports,
    }
