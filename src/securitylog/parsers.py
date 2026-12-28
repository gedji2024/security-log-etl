"""Turn raw text lines into typed rows. A line that breaks a rule raises RejectedLine."""

import re
from datetime import datetime, timedelta
from typing import NamedTuple


class RejectedLine(ValueError):
    """The line cannot be loaded; the message is stored as the reason."""


class LogEvent(NamedTuple):
    event_time: datetime
    event_code: str
    address: str | None
    user_name: str | None
    process_name: str | None
    process_id: int | None
    repeat_count: int


class NetFlow(NamedTuple):
    start_time: datetime
    duration_s: float
    protocol: str
    src_address: str
    src_port: int | None
    dst_address: str
    dst_port: int | None
    state: str
    total_packets: int
    total_bytes: int
    src_bytes: int
    label: str


SYSLOG = re.compile(
    r"(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ "
    r"(?:(?P<process>[^\s:\[]+(?: [\d.]+)?)(?:\[(?P<pid>\d+)\])?: ?)?(?P<message>.*)"
)
REPEATED = re.compile(r"message repeated (\d+) times: \[ (.*)\]$")
APACHE = re.compile(r"\[(\w{3} \w{3} \d\d \d\d:\d\d:\d\d \d{4})\] \[\w+\] (?:\[client ([^\]]+)\] )?")

# First match wins. (code, pattern); groups "user" and "host" are optional.
MESSAGE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (code, re.compile(pattern))
    for code, pattern in [
        ("ssh_failed_password",
         r"Failed (?:password|none) for (?:invalid user )?(?P<user>.*) from (?P<host>\S+) port \d+"),
        ("ssh_accepted", r"Accepted \S+ for (?P<user>.*) from (?P<host>\S+) port \d+"),
        ("ssh_invalid_user", r"Invalid user (?P<user>.*) from (?P<host>\S+)$"),
        ("pam_auth_failure",
         r"(?:pam_unix\(sshd:auth\): authentication failure|PAM \d+ more authentication failures?);"
         r".* rhost=(?P<host>\S*)(?:\s+user=(?P<user>.*))?"),
        ("legacy_auth_failure",
         r"authentication failure;.* rhost=(?P<host>\S*)(?:\s+user=(?P<user>.*))?"),
        ("ssh_reverse_dns", r"reverse mapping checking getaddrinfo for .* \[(?P<host>[^\]]+)\] failed"),
        ("ssh_reverse_dns", r"Address (?P<host>\S+) maps to .* POSSIBLE BREAK-IN ATTEMPT"),
        ("ssh_disconnect", r"Connection closed by (?P<host>\S+)"),
        ("ssh_disconnect", r"(?:error: )?Received disconnect from (?P<host>[^\s:]+): "),
        ("session_opened", r"(?:pam_unix\(\S+\): )?session opened for user (?P<user>\S+)"),
        ("session_closed", r"(?:pam_unix\(\S+\): )?session closed for user (?P<user>\S+)"),
        ("ftp_connection", r"connection from (?P<host>\d+\.\d+\.\d+\.\d+)"),
    ]
]


def syslog_time(text: str, start_year: int, previous: datetime | None) -> datetime:
    """Syslog has no year: choose the year that puts the line closest to the previous one."""
    year = previous.year if previous else start_year
    try:
        result = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        if previous and previous - result > timedelta(days=180):
            result = result.replace(year=year + 1)
        elif previous and result - previous > timedelta(days=180):  # late line from last December
            result = result.replace(year=year - 1)
    except ValueError as error:
        raise RejectedLine("invalid timestamp") from error
    return result


def parse_syslog(line: str, start_year: int, previous: datetime | None) -> LogEvent:
    header = SYSLOG.fullmatch(line)
    if header is None:
        raise RejectedLine("no syslog header")
    event_time = syslog_time(header["time"], start_year, previous)
    message, repeat_count = header["message"], 1
    if repeated := REPEATED.match(message):
        repeat_count, message = int(repeated[1]), repeated[2]
        if repeat_count < 1:
            raise RejectedLine("invalid repeat count")
    process = header["process"]
    pid = int(header["pid"]) if header["pid"] else None
    code, host, user = "other", None, None
    for rule_code, pattern in MESSAGE_RULES:
        if match := pattern.match(message):
            fields = match.groupdict()
            code = rule_code
            host = fields.get("host") or None
            user = (fields.get("user") or "").strip() or None
            break
    # su, login, etc. also write "authentication failure": only the sshd one is a remote login.
    if code == "legacy_auth_failure" and process != "sshd(pam_unix)":
        code = "other"
    return LogEvent(event_time, code, _short(host), _short(user), process and process[:60], pid, repeat_count)


def parse_apache(line: str) -> LogEvent:
    match = APACHE.match(line)
    if match is None:
        raise RejectedLine("no Apache timestamp")
    try:
        event_time = datetime.strptime(match[1], "%a %b %d %H:%M:%S %Y")
    except ValueError as error:
        raise RejectedLine("invalid timestamp") from error
    code = "http_client_error" if match[2] else "http_server_message"
    return LogEvent(event_time, code, _short(match[2]), None, "httpd", None, 1)


def parse_flow(line: str) -> NetFlow:
    f = line.split(",")
    if len(f) != 15:
        raise RejectedLine("expected 15 columns")
    if f[0] == "StartTime":
        raise RejectedLine("header line")
    try:
        flow = NetFlow(
            datetime.strptime(f[0], "%Y/%m/%d %H:%M:%S.%f"), float(f[1]), f[2], f[3], _port(f[4]),
            f[6], _port(f[7]), f[8], int(f[11]), int(f[12]), int(f[13]), f[14].removeprefix("flow="),
        )
    except ValueError as error:
        raise RejectedLine("invalid number or timestamp") from error
    if not (flow.src_address and flow.dst_address and flow.label):
        raise RejectedLine("missing address or label")
    return flow


def _port(text: str) -> int | None:
    """Argus writes ICMP type/code in hexadecimal in the port columns."""
    text = text.strip()
    if not text:
        return None
    return int(text, 16) if text.startswith("0x") else int(text)


def _short(value: str | None) -> str | None:
    return value[:255] if value else None
