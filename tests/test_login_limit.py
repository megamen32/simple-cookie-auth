"""Password attempt limit: pure decisions and the small store, no network."""
import sys
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import login_limit


class AddressTests(unittest.TestCase):
    def test_own_proxies_are_skipped_from_the_right(self):
        proxies = {"192.168.2.75", "192.168.2.1"}
        self.assertEqual(
            "203.0.113.9",
            login_limit.visitor_address(
                "192.168.2.75", "203.0.113.9, 192.168.2.1", proxies
            ),
        )

    def test_ipv4_mapped_ipv6_counts_as_the_ipv4_address(self):
        self.assertEqual("203.0.113.9", str(login_limit.parse_address("::ffff:203.0.113.9")))
        self.assertEqual("203.0.113.9", login_limit.bucket("::ffff:203.0.113.9"))

    def test_garbage_header_falls_back_to_the_peer(self):
        self.assertIsNone(login_limit.parse_address("not-an-address"))
        self.assertEqual("192.168.2.75", login_limit.visitor_address("192.168.2.75", "oops", {"192.168.2.75"}))

    def test_header_is_ignored_for_strangers(self):
        self.assertEqual("198.51.100.4", login_limit.visitor_address("198.51.100.4", "203.0.113.9", {"192.168.2.75"}))

    def test_one_ipv6_subscriber_is_one_bucket(self):
        self.assertEqual(
            login_limit.bucket("2001:db8:1:2::1"), login_limit.bucket("2001:db8:1:2:ffff:ffff:ffff:ffff")
        )
        self.assertNotEqual(login_limit.bucket("2001:db8:1:2::1"), login_limit.bucket("2001:db8:1:3::1"))


class AttemptStoreTests(unittest.TestCase):
    def test_three_failures_then_a_pause_of_up_to_fifteen_minutes(self):
        now = [1000.0]
        store = login_limit.AttemptStore(clock=lambda: now[0])
        self.assertEqual([0, 0, 0], [store.begin("203.0.113.9") for _ in range(3)])
        wait = store.begin("203.0.113.9")
        self.assertEqual(login_limit.WINDOW_SECONDS, wait)
        now[0] += 60
        self.assertEqual(login_limit.WINDOW_SECONDS - 60, store.begin("203.0.113.9"))

    def test_a_successful_sign_in_forgets_the_failures(self):
        store = login_limit.AttemptStore(clock=lambda: 5.0)
        for _ in range(3):
            store.begin("203.0.113.9")
        store.succeed("203.0.113.9")
        self.assertEqual(0, store.begin("203.0.113.9"))

    def test_one_account_success_does_not_free_another_accounts_failures(self):
        store = login_limit.AttemptStore(clock=lambda: 5.0)
        for _ in range(3):
            store.begin("203.0.113.9", "victim")
        store.succeed("203.0.113.9", "attacker")
        self.assertGreater(store.begin("203.0.113.9", "victim"), 0)
        store.succeed("203.0.113.9", "victim")
        self.assertEqual(0, store.begin("203.0.113.9", "victim"))

    def test_failures_of_every_account_count_toward_the_address_pause(self):
        store = login_limit.AttemptStore(clock=lambda: 5.0)
        store.begin("203.0.113.9", "a")
        store.begin("203.0.113.9", "b")
        self.assertEqual(0, store.begin("203.0.113.9", "c"))
        self.assertGreater(store.begin("203.0.113.9", "a"), 0)
        store.succeed("203.0.113.9", "c")
        self.assertEqual(0, store.begin("203.0.113.9", "a"))

    def test_one_visitor_does_not_pause_another(self):
        store = login_limit.AttemptStore(clock=lambda: 5.0)
        for _ in range(3):
            store.begin("203.0.113.9")
        self.assertEqual(0, store.begin("203.0.113.10"))

    def test_old_attempts_expire(self):
        now = [5.0 - login_limit.WINDOW_SECONDS]
        store = login_limit.AttemptStore(clock=lambda: now[0])
        for _ in range(3):
            store.begin("203.0.113.9")
        now[0] = 5.0
        self.assertEqual(0, store.begin("203.0.113.9"))

    def test_the_pause_ends_when_the_oldest_attempt_expires(self):
        now = [100.0]
        store = login_limit.AttemptStore(clock=lambda: now[0])
        store.begin("203.0.113.9", "u")
        now[0] += 60
        store.begin("203.0.113.9", "u")
        now[0] += 60
        store.begin("203.0.113.9", "u")
        wait = store.begin("203.0.113.9", "u")
        self.assertEqual(int(login_limit.WINDOW_SECONDS - 120 + 0.999), wait)


if __name__ == "__main__":
    unittest.main()
