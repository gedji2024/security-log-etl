"""Unit tests. The log lines are SYNTHETIC: same format as the real files, documentation addresses."""

from datetime import datetime

import pytest

from securitylog.parsers import RejectedLine, parse_apache, parse_flow, parse_syslog


def syslog(message: str, time: str = "Dec 10 06:55:46", process: str = "sshd[42]", previous=None):
    return parse_syslog(f"{time} host1 {process}: {message}", 2017, previous)


@pytest.mark.parametrize(("message", "code", "address", "user", "count"), [
    ("Failed password for root from 192.0.2.1 port 22 ssh2", "ssh_failed_password", "192.0.2.1", "root", 1),
    ("Failed password for invalid user bob from 192.0.2.1 port 22 ssh2", "ssh_failed_password", "192.0.2.1", "bob", 1),
    ("message repeated 5 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
     "ssh_failed_password", "192.0.2.1", "root", 5),
    ("Accepted password for amy from 192.0.2.7 port 22 ssh2", "ssh_accepted", "192.0.2.7", "amy", 1),
    ("Invalid user  from 192.0.2.1", "ssh_invalid_user", "192.0.2.1", None, 1),
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1  user=root",
     "pam_auth_failure", "192.0.2.1", "root", 1),
    ("Received disconnect from 192.0.2.1: 11: Bye Bye [preauth]", "ssh_disconnect", "192.0.2.1", None, 1),
    ("something new", "other", None, None, 1),
])
def test_ssh_messages(message, code, address, user, count):
    row = syslog(message)
    assert (row.event_code, row.address, row.user_name, row.repeat_count) == (code, address, user, count)
    assert row.process_id == 42


def test_user_name_cannot_forge_the_address():
    row = syslog("Failed password for invalid user x from 203.0.113.9 port 1 from 192.0.2.1 port 22 ssh2")
    assert row.address == "192.0.2.1"


def test_only_sshd_counts_as_a_legacy_failed_login():
    message = "authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=192.0.2.1  user=root"
    assert syslog(message, process="sshd(pam_unix)[7]").event_code == "legacy_auth_failure"
    assert syslog(message, process="su(pam_unix)[7]").event_code == "other"


def test_line_without_process_is_valid():
    row = parse_syslog("Sep 28 09:08:56 host1 last message repeated 2 times", 2005, None)
    assert (row.event_code, row.process_name) == ("other", None)


@pytest.mark.parametrize(("text", "previous", "year"), [
    ("Dec 10 06:55:46", None, 2017),
    ("Jan  1 00:00:01", datetime(2017, 12, 31, 23, 59), 2018),
    ("Dec 31 23:59:59", datetime(2018, 1, 1), 2017),  # line written late
    ("Jan  2 00:00:00", datetime(2018, 1, 1), 2018),
])
def test_year_is_inferred(text, previous, year):
    assert syslog("x", time=text, previous=previous).event_time.year == year


@pytest.mark.parametrize("line", ["", "no header", "Feb 31 00:00:00 host1 sshd[1]: x"])
def test_bad_syslog_is_rejected(line):
    with pytest.raises(RejectedLine):
        parse_syslog(line, 2017, None)


def test_apache():
    row = parse_apache("[Thu Jun 09 06:07:04 2005] [error] [client 192.0.2.5] File does not exist: /x")
    assert (row.event_time, row.event_code, row.address) == (
        datetime(2005, 6, 9, 6, 7, 4), "http_client_error", "192.0.2.5")
    with pytest.raises(RejectedLine):
        parse_apache("script not found or unable to stat")


FLOW = "2011/08/15 16:43:20.931208,1.5,icmp,192.0.2.1,0x0008,  <->,192.0.2.2,,ECO,0,0,2,120,60,flow=From-Botnet-X"


def test_flow():
    row = parse_flow(FLOW)
    assert (row.src_port, row.dst_port, row.total_bytes, row.label) == (8, None, 120, "From-Botnet-X")


@pytest.mark.parametrize("line", ["a,b", "StartTime" + "," * 14, FLOW.replace("120", "many"), FLOW.replace("192.0.2.2", "")])
def test_bad_flow_is_rejected(line):
    with pytest.raises(RejectedLine):
        parse_flow(line)
