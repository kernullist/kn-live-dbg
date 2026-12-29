"""Check a bounded owned-process probe without loading a driver or accepting global support claims."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def decode(data):
    def distinct(pairs):
        result = dict(pairs)
        assert len(result) == len(pairs), "duplicate field"
        return result

    def reject(number):
        raise AssertionError(f"invalid JSON number {number}")

    return json.loads(data, object_pairs_hook=distinct, parse_constant=reject)


def exact(actual, expected):
    def canonical(item):
        return json.dumps(item, sort_keys=True, allow_nan=False, separators=(",", ":"))

    assert canonical(actual) == canonical(expected), "mismatched native observation"


def unsigned(value, bits=32):
    assert type(value) is int and 0 <= value < (1 << bits)
    return value


def control_reply(call, fields):
    assert set(call) == {"delivered", "win32_status", "returned_bytes", "reply"}
    delivered = call["delivered"]
    assert delivered is (unsigned(call["win32_status"]) == 0)
    returned = unsigned(call["returned_bytes"])
    reply = call["reply"]
    if not delivered or returned != 24:
        assert reply is None
        return None
    assert set(reply) == set(fields)
    for value in reply.values():
        unsigned(value)
    return reply


def check_connection(probe, restricted=False):
    """Reconstruct the qualification from the raw, fixed-size replies."""
    pid = unsigned(probe["process_id"])
    assert pid > 0 and probe["native_raw_status_available"] is False
    assert probe["native_probe_attempted"] is (not restricted)
    epoch = unsigned(probe["native_source_epoch"], 64)
    receipt = probe["native_connection"]
    rejection = None
    version = None
    action = []
    if restricted:
        assert receipt is None and not epoch
        opened = qualified = accepted = False
    else:
        assert set(receipt) == {"schema", "open_win32_status", "version_query", "session_query", "rejection"}
        assert receipt["schema"] == "kn.native_connection_probe.v1"
        opened = unsigned(receipt["open_win32_status"]) == 0
        version_call, session_call = receipt["version_query"], receipt["session_query"]
        if not opened:
            assert epoch == 0 and version_call is None
            rejection = "open_failed"
        elif not epoch:
            assert version_call is None
            rejection = "missing_connection_epoch"
        else:
            version = control_reply(version_call, ("size", "abi", "major", "minor", "max_transfer_bytes", "flags"))
            if not version_call["delivered"]:
                rejection = "version_transport_failed"
            elif version is None or version["size"] != 24:
                rejection = "version_size_mismatch"
            elif version["abi"] != 17:
                rejection = "version_abi_mismatch"
            elif not version["flags"] & 4:
                rejection = "default_write_denial_missing"
            elif not version["flags"] & 1:
                rejection = "single_controller_missing"
        qualified = rejection is None
        if not qualified:
            assert session_call is None
        else:
            session = control_reply(session_call, ("size", "flags", "owner_pid", "current_pid", "open_handle_count", "reserved"))
            if not session_call["delivered"]:
                rejection = "session_transport_failed"
            elif session is None or session["size"] != 24:
                rejection = "session_size_mismatch"
            elif session["reserved"] or session["flags"] > 3:
                rejection = "session_unknown_fields"
            elif session["flags"] & 2:
                rejection = "session_write_enabled"
            elif session["flags"] != 1 or session["open_handle_count"] == 0:
                rejection = "session_owner_inactive"
            elif session["owner_pid"] != pid or session["current_pid"] != pid:
                rejection = "session_process_mismatch"
        accepted = rejection is None
        assert receipt["rejection"] == rejection
        action.append("existing_native_device_open_and_status" if qualified else
                      "existing_native_device_open_and_version" if version_call else "existing_native_device_open_attempt")
    assert probe["native_source_opened"] is opened and probe["native_contract_passed"] is qualified
    assert probe["native_session_passed"] is accepted
    exact(probe["native_virtual_address_bits"], (57 if version["flags"] & 2 else 48) if qualified else None)
    for field, mask in (("native_read_observation_contract", 8), ("native_translation_observation_contract", 256)):
        assert probe[field] is (bool(version["flags"] & mask) if qualified else None)
    close = probe["native_close_win32_status"]
    if opened:
        assert probe["native_close_succeeded"] is (unsigned(close) == 0)
    else:
        assert close is None and probe["native_close_succeeded"] is None
    matched = unsigned(probe["process_handles_acquired"], 64) == unsigned(probe["process_handles_closed"], 64)
    assert probe["probe_handles_closed"] is (matched and (not opened or close == 0))
    if probe["process_handle_attempted"]:
        action.insert(0, "owned_process_handle_and_read" if probe["process_read_attempted"] else "owned_process_handle_attempt")
    exact(probe["observer_actions"], action)
    return accepted


def check_controls(exe):
    controls = subprocess.check_output([str(exe), "--probe-controls-json"], timeout=30)
    rows = [decode(line) for line in controls.splitlines()]
    cases = ("absent", "busy", "no_epoch", "version_failure", "short_version", "excess_version", "version_size",
             "abi", "no_denial", "no_owner_contract", "session_failure", "short_session", "excess_session",
             "session_size", "reserved", "flags", "write", "inactive", "no_handle", "other_owner", "other_caller",
             "other_process", "legacy", "extended", "close_failure")
    assert tuple(row["case"] for row in rows) == cases
    for index, row in enumerate(rows):
        name, probe = row["case"], row["probe"]
        assert set(row) == {"case", "probe"} and probe["process_id"] == 701
        assert check_connection(probe) is (index >= cases.index("legacy"))
        assert probe["probe_handles_closed"] is (name != "close_failure")
        assert probe["native_source_epoch"] == (0 if index < 3 else 17)
        receipt = probe["native_connection"]
        exact(receipt["open_win32_status"], {"absent": 2, "busy": 170}.get(name, 0))
        version = dict(size=24, abi=17, major=0, minor=6, max_transfer_bytes=1048576, flags=5)
        version.update({"version_size": {"size": 0}, "abi": {"abi": 16}, "no_denial": {"flags": 1},
                        "no_owner_contract": {"flags": 4}, "extended": {"flags": 0x8000010f}}.get(name, {}))
        session = dict(size=24, flags=1, owner_pid=701, current_pid=701, open_handle_count=1, reserved=0)
        session.update({"session_size": {"size": 4}, "reserved": {"reserved": 1}, "flags": {"flags": 5},
                        "write": {"flags": 3}, "inactive": {"flags": 0}, "no_handle": {"open_handle_count": 0},
                        "other_owner": {"owner_pid": 702}, "other_caller": {"current_pid": 702},
                        "other_process": {"owner_pid": 702, "current_pid": 702},
                        "extended": {"open_handle_count": 2}}.get(name, {}))
        for stage, first, reply in (("version", 3, version), ("session", 10, session)):
            error = (234 if stage == "version" else 5) if name == stage + "_failure" else 0
            length = {"version_failure": 8, "short_" + stage: 23, "excess_" + stage: 25}.get(name, 24)
            expected = dict(delivered=not error, win32_status=error, returned_bytes=length,
                            reply=reply if not error and length == 24 else None)
            exact(receipt[stage + "_query"], expected if index >= first else None)
        exact(probe["native_close_win32_status"], None if index < 2 else 6 if name == "close_failure" else 0)
    print(f"Connection probe oracle passed: {len(rows)} controls")


def check_product(data, expected="any", restricted=False):
    assert data["schema"] == "kn.capabilities.v1" and unsigned(data["driver_abi"]) == 17
    assert data["scope"] == "runtime_probe" and data["target_probed"] is True
    assert data["inventory_complete"] is False
    probe = data["probe"]
    ready = check_connection(probe, restricted)
    assert probe["scope"] == ("owned_process_range_only" if restricted else "owned_process_range_and_native_connection_only")
    assert probe["probe_handles_closed"] is True and probe["driver_load_requested"] is False
    assert probe["mutation_requested"] is False and probe["symbol_network_requested"] is False
    if expected in ("absent", "busy"):
        assert probe["native_connection"]["open_win32_status"] == (2 if expected == "absent" else 170)
    elif expected in ("legacy", "extended"):
        assert ready and probe["native_read_observation_contract"] is True
        assert probe["native_translation_observation_contract"] is (expected == "extended")
    rows = [r for r in data["capabilities"] if r["backend"] == "native"]
    assert rows and {r["implementation"] == "unsupported" for r in rows} == {True, False}
    for row in rows:
        unsupported = row["implementation"] == "unsupported"
        availability = "partial" if ready else "unavailable"
        assert row["availability"] == ("unsupported" if unsupported else "blocked_by_policy" if restricted else availability)
        assert row["availability_scope"] == ("launch_policy" if restricted else "not_probed" if unsupported else "connection_contract_only")
        source = "passed" if probe["native_source_opened"] else "failed"
        exact(row["probe_stages"], dict(source_opened="not_probed" if restricted or unsupported else source,
              sample_read="not_probed", layout_qualified="not_probed", semantic_validation="not_probed",
              environment_regression="not_performed"))
    return ready


def check_rows(compiled, data):
    def contract(row):
        return {k: v for k, v in row.items() if k not in (
            "availability", "availability_scope", "probe_stages", "probe_contract")}

    exact([contract(c) for c in data["capabilities"]], [contract(c) for c in compiled["capabilities"]])


def check_sample(data):
    probe = data["probe"]
    assert probe["process_id"] > 0 and int(probe["process_create_time"]) > 0
    assert unsigned(probe["started_ms"], 64) <= unsigned(probe["finished_ms"], 64)
    assert probe["process_handle_attempted"] is True and probe["process_read_attempted"] is True
    assert probe["process_handles_acquired"] > 0
    assert probe["driver_load_requested"] is False and probe["mutation_requested"] is False
    assert probe["symbol_network_requested"] is False and probe["probe_handles_closed"] is True
    assert probe["process_source_opened"] is True and probe["sample_bytes_matched"] is True
    sample = probe["process_read"]
    assert sample["address_domain"] == "virtual" and sample["physical_address_bits"] is None
    exact(sample["virtual_address_bits"], 48)
    assert sample["status"] == "complete" and sample["identity_revalidated"] is True
    assert sample["native_status_domain"] == "win32" and sample["native_status"] == 0
    assert sample["requested_bytes"] == 32 and len(sample["spans"]) == 1
    assert bytes.fromhex(sample["spans"][0]["bytes_hex"]) == bytes(range(0x51, 0x71))
    read_set = probe["process_read_set"]
    assert read_set["schema"] == "kn.read_set.v1" and read_set["recording_complete"] is True
    assert read_set["attempts"] == read_set["receipts_saved"] == read_set["charged_source_calls"] == "1"
    assert read_set["charged_requested_bytes"] == read_set["stored_valid_bytes_with_repeats"] == "32"
    assert len(read_set["reads"]) == 1 and sample["read_receipt_id"] == "1"
    exact(read_set["reads"][0]["address_shape"], dict(virtual_bits="48", pointer_bytes="8", physical_bits=None,
          legacy_assumed=True, user_maximum="0", kernel_minimum="0"))
    exact(read_set["reads"][0]["read"], sample)
    assert read_set["operation_id"] == sample["operation_id"] and read_set["execution_observed"] is False
    for capability in data["capabilities"]:
        assert capability["validation"] == "not_performed_for_target_environment"
        stages = capability["probe_stages"]
        assert stages["layout_qualified"] == stages["semantic_validation"] == "not_probed"
        assert stages["environment_regression"] == "not_performed"
        if capability["backend"] == "native":
            continue  # Already checked per launch policy in check_product.
        if capability["implementation"] == "unsupported":
            assert capability["availability"] == "unsupported" and capability["availability_scope"] == "not_probed"
            assert stages["source_opened"] == stages["sample_read"] == "not_probed"
        elif capability["backend"] == "process_handle" and capability["domain"] == "memory" and capability["operation"] == "read_virtual":
            assert capability["availability"] == "available"
            assert capability["availability_scope"] == "owned_control_range_only"
            assert stages["source_opened"] == stages["sample_read"] == "passed"
        elif capability["backend"] == "process_handle":
            assert capability["availability"] == capability["availability_scope"] == "not_probed"
            assert stages["source_opened"] == stages["sample_read"] == "not_probed"
        else:
            assert capability["availability"] == "not_probed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if not __debug__:
        raise SystemExit("This check requires Python assertions.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--exe", type=Path)
    mode.add_argument("--controls-only", action="store_true")
    parser.add_argument("--expect-native", choices=("any", "absent", "busy", "legacy", "extended"), default="any")
    parser.add_argument("--policy-exe", type=Path, required=True)
    args = parser.parse_args()
    if args.controls_only and args.expect_native != "any":
        parser.error("--expect-native requires --exe")
    check_controls(args.policy_exe.resolve())
    fixture = decode(subprocess.check_output([str(args.policy_exe.resolve()), "--native-connection-json"], timeout=30))
    assert check_product(fixture)
    if args.controls_only:
        return
    exe = str(args.exe.resolve())
    compiled = decode(subprocess.check_output([exe, "--capabilities"], timeout=30))
    assert compiled["scope"] == "compiled_contract" and compiled["target_probed"] is False
    check_rows(compiled, fixture)
    run = subprocess.run([exe, "--capabilities", "--probe"], check=True,
                         capture_output=True, text=True, encoding="utf-8", timeout=30)
    data = decode(run.stdout)
    native_ready = check_product(data, args.expect_native)
    restricted = decode(subprocess.check_output(
        [exe, "--mode", "observe", "--capabilities", "--probe", "--allow-residency"], timeout=30))
    assert not check_product(restricted, restricted=True)
    for result in (data, restricted):
        check_rows(compiled, result)
        check_sample(result)
    for extra in (("--probe", "unexpected"), ("--probe-other",), ("--probe", "--probe")):
        invalid = subprocess.run([exe, "--capabilities", *extra], capture_output=True, text=True, timeout=30)
        assert invalid.returncode != 0 and not invalid.stdout.strip()
    spec = importlib.util.spec_from_file_location("matrix", Path(__file__).with_name("generate-support-matrix.py"))
    matrix = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(matrix)
    try:
        matrix.render(data)
    except ValueError:
        pass
    else:
        raise AssertionError("runtime observations must never generate public support documentation")
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / "matrix.md"
        command = [sys.executable, str(Path(matrix.__file__)), "--exe", exe, "--output", str(output)]
        subprocess.run(command, check=True, capture_output=True, timeout=30)
        subprocess.run([*command, "--check"], check=True, capture_output=True, timeout=30)
        output.write_text("stale", encoding="utf-8")
        stale = subprocess.run([*command, "--check"], capture_output=True, timeout=30)
        assert stale.returncode != 0 and output.read_text(encoding="utf-8") == "stale"
        policy_exe = str(args.policy_exe.resolve())
        unicode_result = subprocess.run([policy_exe, "--unicode-json"], capture_output=True,
                                        text=True, encoding="utf-8", check=True, timeout=30)
        assert json.loads(unicode_result.stdout)["native_reason"] == '\ud55c\uae00 \U0001f512 "quoted"\n'
        with output.open("rb") as read_only_output:
            failed_write = subprocess.run([policy_exe, "--unicode-json"], stdout=read_only_output,
                                          stderr=subprocess.PIPE, timeout=30)
        assert failed_write.returncode == 2 and output.read_text(encoding="utf-8") == "stale"
    print(f"Native connection check passed: expected={args.expect_native} session={native_ready} restricted=blocked")
    print("Runtime capability probe passed: owned read, conservative native state, no validation promotion, matrix drift")


if __name__ == "__main__":
    main()
