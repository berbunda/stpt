"""Check RL002 occurrence coverage against the sibling PL006 index and local results."""
import csv
import hashlib
import itertools
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs_en"
PROTOCOL = ROOT.parent / "stpt-protocol" / "docs_en"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify_matrix(result, folder, platforms, cells):
    observed = [(r["client"], r["server"], r["profile"]) for r in result["matrix"]]
    check(sorted(observed) == sorted(cells), "Missing or duplicate pairing")
    for row in result["matrix"]:
        check(row["cli"] == "PASS", row)
    if "--logs" not in sys.argv:
        return
    for name, digest in result["tools_sha256"].items():
        check(hashlib.sha256((ROOT / "tools" / name).read_bytes()).hexdigest() == digest, name)
    for name, digest in result["sha256"].items():
        with (folder / name).open("rb") as f:
            check(hashlib.file_digest(f, "sha256").hexdigest() == digest, name)
    for row in result["matrix"]:
        log = (folder / row["log"]).read_text(encoding="utf-8-sig").splitlines()
        for os, binary in zip(platforms, ("stpt.exe", "stpt")):
            check(f"{os} stpt {result['version']} {result['sha256'][binary]}" in log, binary)
        for marker in ("START", "PASS"):
            check(log.count(marker + " {profile} {client} -> {server}".format(**row)) == 1, row)


def verify_firewall(result, folder):
    firewall = result["firewall"]
    tags = ["before", "Windows-baseline", "Windows-enhanced", "Debian-baseline",
            "Debian-enhanced", "after"]
    expected = {f"fw-{tag}.json" for tag in tags} | {"fw-events.json", "udp-live.json"}
    check(expected <= result["sha256"].keys(), "Incomplete firewall evidence")
    if "--logs" not in sys.argv:
        return
    stamps = {}
    events = json.loads((folder / "fw-events.json").read_text(encoding="utf-8-sig"))
    live = json.loads((folder / "udp-live.json").read_text(encoding="utf-8-sig"))
    for tag in tags:
        name = f"fw-{tag}.json"
        snap = json.loads((folder / name).read_text(encoding="utf-8-sig"))
        check(events["exe"] == live["exe"] == snap["exe"], "Unexpected firewall program")
        check(PureWindowsPath(snap["exe"]).as_posix().endswith("/target/rl002/bin22/stpt.exe"), name)
        check(snap["sha256"] == result["sha256"]["stpt.exe"], name)
        stamp = datetime.fromisoformat(snap["time"])
        check(not stamps or stamp > max(stamps.values()), name)
        stamps[tag] = stamp
        for key in ("service", "networks", "profiles", "rules"):
            check(snap[key] == firewall[key], f"{name} {key}")
    for key, tag in (("start", "before"), ("end", "after")):
        check(events[key] == firewall[key] and datetime.fromisoformat(events[key]) == stamps[tag],
              "Firewall event window mismatch")
    check(len(events["events"]) == events["count"] == firewall["matching_events"], "Event count")
    check(stamps["before"] < datetime.fromisoformat(live["time"]) < stamps["Windows-baseline"],
          "Unexpected UDP sample time")
    check(any(s["LocalAddress"] == "127.0.0.1" and s["OwningProcess"] in live["ids"]
              for s in live["udp"]), "Missing loopback socket")


def verify_followup(history, folder):
    logs = history["followup"]["logs"]
    expected = {"clean-win.log", "clean-win-extra.log", "l-clean21.log"}
    expected.update(f"{prefix}-{suffix}.log"
                    for prefix in ("w", "l", "combined-w", "suite-l")
                    for suffix in ("base", "plus"))
    check(set(logs) == expected, "Incomplete followup inventory")
    for name, entry in logs.items():
        data = (folder / name).read_bytes()
        check(hashlib.sha256(data).hexdigest() == entry["sha256"], name)
        log = data.decode("utf-8-sig")
        summaries = re.findall(r"^test result: (.*)$", log, re.M)
        if name == "clean-win.log":
            # Two child processes report before the parent suite finishes.
            check(len(summaries) == 3 and all(
                line.startswith("ok. 1 passed; 0 failed; 0 ignored;") for line in summaries[:2]
            ), f"{name} child runs")
            summaries = summaries[2:]
        check(summaries and len(summaries) == len(entry["runs"]), f"{name} run count")
        for summary, run in zip(summaries, entry["runs"]):
            check(summary.startswith("ok. {passed} passed; 0 failed; {ignored} ignored;".format(**run)),
                  f"{name} summary")
        if name.endswith(("-base.log", "-plus.log")):
            profile = "Baseline" if name.endswith("-base.log") else "Enhanced"
            check(entry["profile"] == profile, f"{name} profile")
            passed = re.findall(r"^test (\S+) \.\.\. ok\r?$", log, re.M)
            check(len(passed) == sum(run["passed"] for run in entry["runs"])
                  and Counter(passed) == Counter(entry["tests"]), f"{name} tests")
    for section, count in (("reattach", 2), ("joint_native_cli", 6)):
        digests = history[section]["logs_sha256"]
        check(len(digests) == count, f"{section} log count")
        for name, digest in digests.items():
            check(hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, name)


def integration_results(log):
    targets = {"auth", "binding_prototype", "certificates", "cli_reference", "config",
               "fido_cli", "forwarding", "fs", "logging", "roles", "terminal", "trust"}
    # Cargo writes target headers to stderr. In a merged Docker log the next
    # header can precede the previous stdout summary, before the next test run.
    log = re.sub(r"^( +Running tests/\w+\.rs [^\n]*\n)(\n*test result: [^\n]*\n)"
                 r"(?=\n*running \d+ tests?\n)", r"\2\1", log, flags=re.M)
    parts = re.split(r"^ +Running tests/(\w+)\.rs .*?$", log, flags=re.M)
    names = parts[1::2]
    check(len(names) == len(targets) and set(names) == targets, "Integration target inventory")
    failures = re.findall(r"^error: test failed, to rerun pass `--test (\w+)`$", log, re.M)
    if failures:
        listed = re.findall(r"^ +`--test (\w+)`$", log, re.M)
        noun = "target" if len(failures) == 1 else "targets"
        check(sorted(failures) == sorted(listed) and set(failures) <= targets and
              f"error: {len(failures)} {noun} failed:" in log and "RL002_INTEGRATION_OK" not in log,
              "Incomplete integration failure report")
    else:
        check(log.rstrip().endswith("RL002_INTEGRATION_OK") and "error:" not in log,
              "Missing successful script exit")
    results = {}
    for name, section in zip(names, parts[2::2]):
        if name in {"binding_prototype", "fido_cli"}:
            if name == "binding_prototype" and name not in failures:
                for role in ("server-isolation", "scenario"):
                    check(f"RJ001: {role} passed" in section, role)
            results[name] = "FAILED" if name in failures else "PASS"
            continue
        summaries = re.findall(
            r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
            section, re.M)
        check(len(summaries) == 1, f"{name} summary count")
        status, passed, failed, ignored = summaries[0]
        check((status == "FAILED") == (name in failures) == (int(failed) > 0),
              f"{name} status mismatch")
        results[name] = dict(passed=int(passed), failed=int(failed), ignored=int(ignored))
    return results


def verify_linux(history, rows):
    result = history["linux_22"]
    check(result["version"] == history["handshake_22"]["version"], "Linux revision")
    check(result["sha256"]["source.tar"] == history["handshake_22"]["sha256"]["source.tar"],
          "Linux source archive")
    expected = {"L441.1": "SHARED", "L448.1": "SAMPLE", "L502.1": "SHARED",
                "L502.2": "SHARED", "L666.1": "SHARED", "L666.2": "SAMPLE"}
    check({r[0]: r[7] for r in rows if r[0] in expected} == result["occurrences"] == expected,
          "Linux HELLO ledger mismatch")
    forwarding = {"L1636.1": "SAMPLE", "L1636.2": "SOURCE",
                  "L1638.1": "SOURCE", "L1638.2": "SAMPLE", "L1638.3": "SHARED"}
    reviewed = {r[0]: r for r in rows if r[0] in forwarding}
    check({key: row[7] for key, row in reviewed.items()} == forwarding,
          "Linux capability ledger mismatch")
    suites = {"clean.log", "debian.log", "audit-root.log", "nonroot.log",
              "extra.log", "native.log", "hello.log"}
    check(set(result["suites"]) == suites and
          suites | {"source.tar", "rl002-hello.rs", "packages.log"} <= result["sha256"].keys(),
          "Incomplete Debian suite inventory")
    if "--logs" not in sys.argv:
        return
    folder = ROOT / "target/rl002/linux22"
    initial = result["integration"]
    check(initial["log"] == "integration.log" and initial["log"] in result["sha256"],
          "Missing original integration log")
    original = integration_results((folder / initial["log"]).read_text(encoding="utf-8-sig"))
    check(original == initial["targets"] and initial["failed_targets"] ==
          sum(v == "FAILED" if isinstance(v, str) else v["failed"] > 0 for v in original.values()),
          "Original integration result mismatch")
    passed = set(re.findall(r"^test (\S+) \.\.\. ok$",
                            (folder / "nonroot.log").read_text(encoding="utf-8"), re.M))
    tests = {
        "L1636.1": "forwarding::tests::negotiation_does_not_widen_authority",
        "L1638.2": "forwarding::runtime::review::live_rule_and_flow_limits_are_enforced_at_connection_account_and_global_scope",
        "L1638.3": "forwarding::runtime::review::stream_credit_starvation_is_bounded_and_rule_cancel_releases_listener",
    }
    for key, test in tests.items():
        check(test in passed and reviewed[key][9] == test.split("::")[-1],
              f"{key} missing forwarding test {test}")
    for name, digest in result["sha256"].items():
        check(hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, name)
    check((ROOT / "tools/rl002-hello.rs").read_bytes() == (folder / "rl002-hello.rs").read_bytes(),
          "HELLO fixture mismatch")
    for name, summary in result["suites"].items():
        check(name in result["sha256"], name)
        log = (folder / name).read_text(encoding="utf-8")
        summaries = re.findall(r"^test result: (.+)$", log, re.M)
        check(summaries and summaries[-1].startswith(
            "{status}. {passed} passed; {failed} failed; {ignored} ignored;".format(**summary)), name)
        if summary["failed"]:
            check("rh001_authenticated_event_review ... FAILED" in log and "Reset(7)" in log, name)
        if name == "hello.log":
            check("1024 offers, 2048 answers, largest payload 57" in log, name)
            for test in ("version_width", "grease_only", "offer_subsets", "announced_limits"):
                check(f"test hello::rl002_hello::{test} ... " in log, test)
    print("Verified Debian -22 suites, root audit failure and HELLO evidence")


def verify_recheck(result, rows, platforms, cells):
    folder = ROOT / "target/rl002/recheck23"
    check(result["version"] == "0.7.33-23", "Unexpected recheck revision")
    verify_matrix(result, folder, platforms, cells)
    tests = {"L783.1": "client_locale_allowlist", "L787.1": "client_locale_allowlist",
             "L813.2": "pty_eof_is_in_band"}
    for row in rows:
        if row[0] in tests:
            check(row[3:8] == ["PASS", "PASS", "-", "-", "SHARED"] and
                  row[9] == tests[row[0]], f"Client evidence mismatch: {row[0]}")
    check(set(result["integration"]) == {"debian.log", "clean.log"}, "Integration runs")
    initial, clean = (result["integration"][n] for n in ("debian.log", "clean.log"))
    check(len(clean) == 12 and initial.keys() == clean.keys() and
          {k for k in clean if initial[k] != clean[k]} == {"forwarding"},
          "Unexpected changes between integration runs")
    check(initial["forwarding"] == dict(passed=7, failed=1, ignored=1) and
          clean["forwarding"] == dict(passed=8, failed=0, ignored=1),
          "Unexpected forwarding results")
    totals = [sum(v[key] for v in clean.values() if isinstance(v, dict))
              for key in ("passed", "failed", "ignored")]
    check(totals == [119, 0, 16] and clean["binding_prototype"] == clean["fido_cli"] == "PASS",
          "Incomplete clean integration run")
    check({"rl002.py", "rl002_client.py", "rl002-terminal.rs", "rl002-integration.sh"}
          <= result["tools_sha256"].keys(), "Missing fixture digest")
    check({"source.tar", "windows.log", "linux.log", "debian.log", "clean.log",
           "windows-integration.log"} |
          {r["log"] for r in result["matrix"]} <= result["sha256"].keys(), "Missing log digest")
    if "--logs" not in sys.argv:
        return
    win = (folder / "windows-integration.log").read_text(encoding="utf-8-sig")
    targets = re.findall(r"^ +Running tests[\\/](\w+)\.rs ", win, re.M)
    passed = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", win, re.M)
    check(len(targets) == len(passed) == 6 and
          dict(zip(targets, map(int, passed))) == result["windows_integration"] and
          "test explicit_ports_required ... ok" in win, "Windows integration results")
    for name, targets in result["integration"].items():
        log = (folder / name).read_text(encoding="utf-8-sig")
        check(integration_results(log) == targets, name)
        if name == "clean.log":
            check("RL002_INTEGRATION_OK" in log and
                  "test socks_server_dns_and_policy_refusal ... ok" in log, name)
        else:
            check("test socks_server_dns_and_policy_refusal ... FAILED" in log and
                  "error: 1 target failed:" in log, name)
    for name in ("windows.log", "linux.log"):
        log = (folder / name).read_text(encoding="utf-8-sig")
        check("test result: ok. 2 passed; 0 failed; 0 ignored;" in log, name)
        for test in set(tests.values()):
            check(f"test client::rl002_terminal::{test} ... ok" in log, name)
    print("Verified -23 CLI matrix, both integration runs and terminal probes")


def native_mount_results(log):
    """Parse both native runs, including cleanup and the controls for isolation."""
    profiles = re.split(r"^(baseline|enhanced)$", log, flags=re.M)
    check(profiles[1::2] == ["baseline", "enhanced"], "G4 profile order")
    for name in ("input.tar.gz", "debug/stpt", "baseline", "enhanced"):
        check(f"{name}: OK" in profiles[0], f"G4 checksum: {name}")
    check("stpt 0.7.33-23" in profiles[0] and log.rstrip().endswith("RL002_VM_CLEAN"),
          "G4 version or VM cleanup")
    results = {}
    for profile, section in zip(profiles[1::2], profiles[2::2]):
        events = re.findall(r"native FUSE lifecycle: (\w+)", section)
        check(events == "account denied abandoned local detach takeover session connection "
              "helper pending server".split(), f"G4 lifecycle: {profile}")
        check(section.count("test result: ok. 2 passed; 0 failed; 0 ignored;") == 1
              and "fuse_mount_revokes_an_open_descriptor_and_preserves_session_isolation" in section
              and "service_loss_releases_two_live_fuse_mounts" in section, profile)
        neighbors = re.findall(r"^(\w+): target (\S+) removed; neighbor PID \d+ "
                               r"read fresh data through (\S+)$", section, re.M)
        check([n for n, _, _ in neighbors] == ["local", "detach", "session"] and
              all(target != other for _, target, other in neighbors), f"G4 isolation: {profile}")
        losses = re.findall(r"(broker|authorization): both mounts, controls and kernel "
                            r"connections removed, (\d+) tracked PIDs gone, replacement "
                            r"authenticated on 127\.0\.0\.1:\d+", section)
        check([role for role, _ in losses] == ["broker", "authorization"], profile)
        results[profile] = dict(lifecycle=events, neighbors=[n for n, _, _ in neighbors],
                                processes={role: int(count) for role, count in losses})
    return results


def verify_native_mounts(history, rows):
    result = history["native_g4_23"]
    check(result["version"] == history["recheck_23"]["version"], "G4 revision mismatch")
    check(result["sha256"]["stpt-baseline"] == result["sha256"]["stpt-enhanced"] ==
          history["recheck_23"]["sha256"]["stpt"], "Native G4 binary mismatch")
    expected = {"L1580.1": "BOTH", "L1580.2": "SAMPLE", "L1608.1": "BOTH",
                "L1608.2": "SAMPLE", "L1610.3": "BOTH", "L1610.4": "SAMPLE"}
    check({r[0]: r[7] for r in rows if r[0] in expected} == result["occurrences"] == expected,
          "G4 scope mismatch")
    check(set(result["profiles"]) == {"baseline", "enhanced"} and
          all(p["processes"] == {"broker": 14, "authorization": 14}
              for p in result["profiles"].values()), "G4 service loss evidence")
    check({"source.tar", "baseline", "enhanced", "native.log", "payload.tar.gz"}
          <= result["sha256"].keys(), "G4 input digests")
    if "--logs" not in sys.argv:
        return
    folder = ROOT / "target/rl002/g4-23"
    for name, digest in result["sha256"].items():
        with (folder / name).open("rb") as stream:
            check(hashlib.file_digest(stream, "sha256").hexdigest() == digest, name)
    check(hashlib.sha256((ROOT / "tools/rl002-g4.patch").read_bytes()).hexdigest() ==
          result["patch_sha256"], "G4 fixture")
    log = (folder / "native.log").read_text(encoding="utf-8-sig")
    check(native_mount_results(log) == result["profiles"], "Native G4 results mismatch")
    print("Verified native Debian G4 lifecycle and service loss on -23 in both profiles")


def verify_mount_hello(history, rows):
    result = history["mount_hello_23"]
    expected = {"L1574.1": ["PASS", "PASS", "-", "-", "BOTH"],
                "L1574.2": ["-", "-", "PASS", "PASS", "BOTH"]}
    check(result["occurrences"] == list(expected) and
          {r[0]: r[3:8] for r in rows if r[0] in expected} == expected,
          "Mount HELLO ledger mismatch")
    check(result["version"] == history["native_g4_23"]["version"], "Mount HELLO version")
    folder = ROOT / "target/rl002/mount23"
    hashes = result["sha256"]
    profiles = ("baseline", "enhanced")
    for template in ("test-{}", "{}.exe"):
        check(len({hashes[template.format(p)] for p in profiles}) == 2, "Reused profile build")
    for name in ("rl002-mount.patch", "rl002-mount-enhanced.patch"):
        check(hashlib.sha256((ROOT / "tools" / name).read_bytes()).hexdigest() ==
              result["fixtures"][name], name)
    if "--logs" not in sys.argv:
        return
    for name in ("source.tar", "native.log", *(pattern.format(p) for p in profiles
                  for pattern in ("test-{}", "{}.exe", "win-{}.log", "{}.tar"))):
        with (folder / name).open("rb") as stream:
            check(hashlib.file_digest(stream, "sha256").hexdigest() == hashes[name], name)
    native = (folder / "native.log").read_text(encoding="utf-8")
    check(native.endswith("RL002_VM_CLEAN\n") and native.count("profile=") == 2,
          "Incomplete native mount run")
    for profile in profiles:
        check(f"test-{profile}: OK" in native, profile)
        section = native.split(f"profile={profile}\n")[1].split("profile=")[0]
        normal, restricted = section.split("no-sys-admin\n")
        for case in restricted.split("no-device\n"):
            check("selection backend=false cases=30" in case and
                  "test result: ok. 1 passed; 0 failed" in case, profile)
        check("no-device\n" in restricted, profile)
        windows = (folder / f"win-{profile}.log").read_text(encoding="utf-8-sig")
        for log, mount in ((windows, "false"), (normal, "true")):
            check("offer consent=false access=false mount=false" in log and
                  f"offer consent=true access=true mount={mount}" in log and
                  f"selection backend={mount} cases=30" in log and
                  "test result: ok. 2 passed; 0 failed" in log, profile)
    print("Verified mount HELLO on Windows and native Debian in both profiles")


def main():
    subprocess.run([sys.executable, PROTOCOL / "check_pl006.py"], check=True)
    index = (PROTOCOL / "PL006_INDEX.md").read_text(encoding="utf-8")
    expected = []
    for line, section, marks in re.findall(
            r"^\| \[(\d+)\]\([^)]*\) \| (\S+) \| ([MN ]+) \|", index, re.M):
        for ordinal, mark in enumerate(marks.split(), 1):
            expected.append([f"L{line}.{ordinal}", mark, section])
    with (DOCS / "RL002_PL006.csv").open(encoding="utf-8", newline="") as stream:
        header, *rows = csv.reader(stream)
    check(header == "id mark section C_baseline C_enhanced S_baseline S_enhanced evidence source test_or_route".split(),
          "Unexpected columns")
    check([row[:3] for row in rows] == expected and len(rows) == 446, "PL006 occurrence mismatch")
    counts = Counter()
    for row in rows:
        key = row[0]
        check(len(row) == 10 and all(row), key)
        scope = row[7]
        check(scope in {"ROUTE", "SOURCE", "SAMPLE", "V1", "SHARED", "BOTH"}, key)
        verdict = "PASS" if scope in {"SHARED", "BOTH"} else "BLOCKED"
        check(set(row[3:7]) <= {"-", verdict} and verdict in row[3:7], key)
        for start in (3, 5):
            check(row[start] == row[start + 1], key)
        counts[scope] += 1
    print(dict(counts))
    history = json.loads((DOCS / "RL002_RESULTS.json").read_text(encoding="utf-8"))
    results = history["rerun_21"]
    handshake = history["handshake_22"]
    reviewed = {row[0]: row[7] for row in rows
                if row[0].split(".")[0] in {"L178", "L181", "L182", "L186", "L188", "L192"}
                or row[0] in {"L174.1", "L514.2", "L514.3"}}
    check(len(reviewed) == 15 and reviewed == handshake["occurrences"], "Handshake ledger mismatch")
    platforms = ("Windows", "Debian")
    cells = list(itertools.product(platforms, platforms, ("baseline", "enhanced")))
    current = history["rerun_22"]
    check(current["version"] == handshake["version"] == "0.7.33-22", "Revision mismatch")
    check(current["sha256"]["source.tar"] == handshake["sha256"]["source.tar"], "Source mismatch")
    verify_matrix(results, ROOT / "target/rl002/bin21", platforms, cells)
    verify_matrix(current, ROOT / "target/rl002/bin22", platforms, cells)
    verify_firewall(current, ROOT / "target/rl002/bin22")
    verify_linux(history, rows)
    verify_recheck(history["recheck_23"], rows, platforms, cells)
    verify_native_mounts(history, rows)
    verify_mount_hello(history, rows)
    if "--logs" in sys.argv:
        verify_followup(history, ROOT / "target/rl002")
        print("Verified 11 followup logs and 8 reattach and joint_native_cli digests")
        folder = ROOT / "target/rl002/bin21"
        for name, count in results["tests"].items():
            check(f"test result: ok. {count} passed; 0 failed; 0 ignored;" in
                  (folder / name).read_text(encoding="utf-8"), name)
        print("Verified local hashes, both 8-cell CLI matrices, firewall snapshots and 6 test summaries")
        folder = ROOT / "target/rl002/auth22"
        for name, digest in handshake["sha256"].items():
            with (folder / name).open("rb") as f:
                check(hashlib.file_digest(f, "sha256").hexdigest() == digest, name)
        for name, digest in handshake["tools_sha256"].items():
            check(hashlib.sha256((ROOT / "tools" / name).read_bytes()).hexdigest() == digest, name)
        for name, count in handshake["tests"].items():
            log = (folder / name).read_text(encoding="utf-8")
            check(f"test result: ok. {count} passed; 0 failed;" in log, name)
            if name in ("wfinal.log", "lfinal.log"):
                for profile in ("Baseline", "Enhanced"):
                    check(f"{profile} 4 full TLS handshakes" in log, name)
                    check(f"{profile} trust, two logins, five refusals" in log, name)
        red = (folder / "red2.log").read_text(encoding="utf-8")
        check("left: Some(NoError)" in red and "right: Some(ProtocolViolation)" in red,
              "Missing -21 regression")
        print("Verified -21 regression and -22 handshake evidence")


if __name__ == "__main__":
    main()
