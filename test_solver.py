"""solver.py 的离线单元测试：不访问真实打码平台。"""

import unittest

from solver import CapsolverSolver, JfbymSolver, SolverError, build_solver


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


class FakeSession:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def post(self, url, json, timeout):
        self.calls.append((url, json))
        return FakeResponse(self.replies.pop(0))


class BuildSolverTest(unittest.TestCase):
    def test_empty_key_disables_solver(self):
        self.assertIsNone(build_solver("jfbym", ""))

    def test_unknown_provider_rejected(self):
        with self.assertRaises(SolverError):
            build_solver("unknown", "key")

    def test_supported_providers(self):
        self.assertIsInstance(build_solver("jfbym", "key"), JfbymSolver)
        self.assertIsInstance(build_solver("capsolver", "key"), CapsolverSolver)


class JfbymSolverTest(unittest.TestCase):
    def test_submit_payload_and_poll_token(self):
        solver = JfbymSolver("secret", poll_interval=0, max_polls=1)
        solver.session = FakeSession([
            {"code": "10000", "data": {"captchaId": "cid", "recordId": "rid"}},
            {"code": "10001", "data": [{"data": "turnstile-token"}]},
        ])

        token = solver.solve(
            "site-key",
            "https://glados.cloud/console/checkin",
            action="checkin",
            cdata="nonce-1",
            user_agent="ua",
        )

        self.assertEqual(token, "turnstile-token")
        url, payload = solver.session.calls[0]
        self.assertTrue(url.startswith("https://"))
        self.assertEqual(payload["type"], "40012")
        self.assertEqual(payload["sitekey"], "site-key")
        self.assertEqual(payload["pageurl"], "https://glados.cloud/console/checkin")
        self.assertEqual(payload["action"], "checkin")
        self.assertEqual(payload["data"], "nonce-1")
        self.assertEqual(payload["userAgent"], "ua")

    def test_submit_error_raises(self):
        solver = JfbymSolver("secret", poll_interval=0, max_polls=1)
        solver.session = FakeSession([
            {"code": "10001", "msg": "缺少token参数", "data": []},
        ])
        with self.assertRaisesRegex(SolverError, "缺少token"):
            solver.solve("site-key", "https://glados.cloud/console/checkin")


class CapsolverSolverTest(unittest.TestCase):
    def test_turnstile_metadata_payload(self):
        solver = CapsolverSolver("secret", poll_interval=0, max_polls=1)
        solver.session = FakeSession([
            {"errorId": 0, "taskId": "task-id"},
            {"errorId": 0, "status": "ready", "solution": {"token": "turnstile-token"}},
        ])

        token = solver.solve(
            "site-key",
            "https://glados.cloud/console/checkin",
            action="checkin",
            cdata="nonce-1",
        )

        self.assertEqual(token, "turnstile-token")
        task = solver.session.calls[0][1]["task"]
        self.assertEqual(task["type"], "AntiTurnstileTaskProxyLess")
        self.assertEqual(task["websiteURL"], "https://glados.cloud/console/checkin")
        self.assertEqual(task["websiteKey"], "site-key")
        self.assertEqual(task["metadata"], {"action": "checkin", "cdata": "nonce-1"})


if __name__ == "__main__":
    unittest.main()
