"""Exercise the console fixture's timing checks without running the controller."""

from pathlib import Path
import runpy
import unittest


check_timing = runpy.run_path(str(Path(__file__).with_name("test-console-fixture-isolation.py")))["check_timing"]

INITIAL = (
    b"[kmon.pipeline] reference=initial outcome=loaded state=taken setup_us=7 lookup_us=25 wait_us=15 "
    b"before_queue_us=4 queue_us=1 worker_us=5 publish_us=0 ready_to_take_us=12 after_take_us=3 "
    b"sample_lag_us=0 recheck=skipped prepare_us=3 open_us=-1 identity_us=-1 close_us=-1 reset_us=-1 "
    b"submit_us=1 to_wait_us=6"
)
RELOAD = (
    b"[kmon.pipeline] reference=reload outcome=loaded state=taken setup_us=7 lookup_us=35 wait_us=15 "
    b"before_queue_us=14 queue_us=1 worker_us=5 publish_us=0 ready_to_take_us=12 after_take_us=3 "
    b"sample_lag_us=0 recheck=different prepare_us=1 open_us=4 identity_us=0 close_us=2 reset_us=5 "
    b"submit_us=2 to_wait_us=6"
)


class ReferenceTiming(unittest.TestCase):
    def test_missing_and_zero_are_distinct(self):
        check_timing(INITIAL, "initial")
        check_timing(RELOAD, "reload")
        for name in (b"open", b"identity", b"close", b"reset"):
            field = name + b"_us="
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unexpected initial"):
                check_timing(INITIAL.replace(field + b"-1", field + b"0"), "initial")
        with self.assertRaisesRegex(ValueError, "invalid reload identity"):
            check_timing(RELOAD.replace(b"identity_us=0", b"identity_us=-1"), "reload")

    def test_loaded_after_failed_recheck_is_insufficient(self):
        for reason in (b"open_failed", b"unavailable", b"close_failed", b"same", b"skipped"):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "identity check"):
                check_timing(RELOAD.replace(b"different", reason), "reload")
        with self.assertRaisesRegex(ValueError, "identity check"):
            check_timing(INITIAL.replace(b"skipped", b"different"), "initial")

    def test_independent_interval_sums(self):
        for old, new, message in (
            (b"open_us=4", b"open_us=5", "admission"),
            (b"submit_us=2", b"submit_us=1", "admission"),
            (b"worker_us=5", b"worker_us=6", "intervals"),
            (b"to_wait_us=6", b"to_wait_us=5", "wait"),
        ):
            with self.subTest(field=old), self.assertRaisesRegex(ValueError, message):
                check_timing(RELOAD.replace(old, new), "reload")
        # Preserve the total but move the start of polling past collection.
        late = RELOAD.replace(b"wait_us=15", b"wait_us=2").replace(b"to_wait_us=6", b"to_wait_us=19")
        with self.assertRaisesRegex(ValueError, "wait"):
            check_timing(late, "reload")
        with self.assertRaisesRegex(ValueError, "admission"):
            check_timing(INITIAL.replace(b"prepare_us=3", b"prepare_us=2"), "initial")

    def test_incomplete_or_ambiguous_records(self):
        for line in (
            INITIAL, RELOAD.replace(b"taken", b"ready"), RELOAD.replace(b"loaded", b"timeout"),
            RELOAD.replace(b"submit_us=2 ", b""), RELOAD + b" submit_us=2",
            RELOAD.replace(b"close_us", b"identity_us"), RELOAD.replace(b"reset_us=5", b"reset_us=05"),
            RELOAD.replace(b"setup_us=7", b"setup_us=9223372036854775808"),
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                check_timing(line, "reload")


if __name__ == "__main__":
    unittest.main()
