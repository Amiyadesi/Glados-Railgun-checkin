"""solver.py 的离线单元测试：不访问真实打码平台。"""

import unittest

from solver import CapsolverSolver, JfbymSolver, SelfHostedSolver, SolverError, build_solver


class FakeResponse:
    def __init__(self, data, status_code=200):
        self.data = data
        self.status_code = status_code
        self.ok = 200 <= status_code < 300

    def json(self):
        return self.data


class FakeSession:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def post(self, url, json, timeout, headers=None, **kwargs):
        self.calls.append((url, json, headers, kwargs))
        reply = self.replies.pop(0)
        return reply if isinstance(reply, FakeResponse) else FakeResponse(reply)

    def get(self, url, params=None, timeout=None, headers=None, **kwargs):
        self.calls.append(("GET", url, params, headers, kwargs))
        reply = self.replies.pop(0)
        return reply if isinstance(reply, FakeResponse) else FakeResponse(reply)


class BuildSolverTest(unittest.TestCase):
    def test_empty_key_disables_solver(self):
        self.assertIsNone(build_solver("jfbym", ""))

    def test_unknown_provider_rejected(self):
        with self.assertRaises(SolverError):
            build_solver("unknown", "key")

    def test_supported_providers(self):
        self.assertIsInstance(build_solver("jfbym", "key"), JfbymSolver)
        self.assertIsInstance(build_solver("capsolver", "key"), CapsolverSolver)
        self.assertIsInstance(build_solver("selfhosted", "key", url="https://solver.example/solve"), SelfHostedSolver)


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
        url, payload, _headers, _kwargs = solver.session.calls[0]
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


class SelfHostedSolverTest(unittest.TestCase):
    def test_compatible_payload_and_auth_headers(self):
        solver = SelfHostedSolver("secret", "https://solver.example/turnstile")
        solver.session = FakeSession([{"token": "turnstile-token", "elapsed": 3.2}])

        token = solver.solve(
            "site-key",
            "https://glados.cloud/console/checkin",
            action="checkin",
            cdata="nonce-1",
        )

        self.assertEqual(token, "turnstile-token")
        url, payload, headers, kwargs = solver.session.calls[0]
        self.assertEqual(url, "https://solver.example/turnstile")
        self.assertEqual(payload["url"], "https://glados.cloud/console/checkin")
        self.assertEqual(payload["siteurl"], "https://glados.cloud/console/checkin")
        self.assertEqual(payload["action"], "checkin")
        self.assertEqual(payload["cdata"], "nonce-1")
        self.assertEqual(headers["X-API-Key"], "secret")
        self.assertFalse(kwargs["allow_redirects"])

    def test_async_task_result_flow(self):
        solver = SelfHostedSolver("secret", "https://solver.example/api/turnstile", poll_interval=0)
        solver.session = FakeSession([
            {"errorId": 0, "taskId": "task-id"},
            {"errorId": 0, "status": "processing"},
            {"errorId": 0, "status": "ready", "solution": {"token": "async-token"}},
        ])

        token = solver.solve("site-key", "https://glados.cloud/console/checkin", action="checkin", cdata="nonce-1")

        self.assertEqual(token, "async-token")
        method, url, params, headers, kwargs = solver.session.calls[1]
        self.assertEqual(method, "GET")
        self.assertEqual(url, "https://solver.example/api/result")
        self.assertEqual(params, {"id": "task-id"})
        self.assertEqual(headers["X-API-Key"], "secret")
        self.assertFalse(kwargs["allow_redirects"])

    def test_trailing_slash_is_preserved(self):
        solver = SelfHostedSolver("secret", "https://solver.example/turnstile/")
        self.assertEqual(solver.url, "https://solver.example/turnstile/")
        self.assertEqual(solver._result_url(), "https://solver.example/result")

    def test_direct_token_preferred_over_data_metadata(self):
        solver = SelfHostedSolver("secret", "https://solver.example/solve")
        solver.session = FakeSession([{"token": "turnstile-token", "data": "metadata"}])
        self.assertEqual(solver.solve("site-key", "https://glados.cloud/console/checkin"), "turnstile-token")

    def test_http_endpoint_rejected(self):
        with self.assertRaises(SolverError):
            build_solver("selfhosted", "key", url="http://solver.example/turnstile")

    def test_loopback_http_endpoint_allowed(self):
        solver = build_solver("selfhosted", "key", url="http://127.0.0.1:407/turnstile")
        self.assertIsInstance(solver, SelfHostedSolver)
        self.assertFalse(solver.session.trust_env)

    def test_remote_https_uses_environment_network_settings(self):
        solver = build_solver("selfhosted", "key", url="https://solver.example/turnstile")
        self.assertTrue(solver.session.trust_env)
        self.assertIsNone(solver.session.get_netrc_auth("https://solver.example/turnstile"))

    def test_malformed_and_hostless_endpoints_rejected(self):
        for url in ("http://[::1/turnstile", "https:solver.example/turnstile"):
            with self.subTest(url=url), self.assertRaises(SolverError):
                build_solver("selfhosted", "key", url=url)


if __name__ == "__main__":
    unittest.main()
