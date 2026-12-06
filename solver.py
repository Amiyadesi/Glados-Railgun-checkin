"""Cloudflare Turnstile 打码平台客户端。

GLaDOS 自 2026-11-12 起要求签到请求携带 Turnstile token，纯 HTTP 请求产生不了
token。这里把「出 token」这一步外包给打码平台：平台用真实浏览器算出 token，
调用方只负责把它拼进签到请求体。

token 与 challenge 是一对一的（Turnstile 的 cData 就是 nonce），所以必须先取
challenge 再打码，不能复用旧 token。

支持的平台（通过 CAPTCHA_SOLVER_PROVIDER 选择）：

- ``jfbym``（云码，默认）：0.02 元/次，不支持指定代理
- ``capsolver``：支持传入自己的代理，需要 token 与签到同 IP 时用它

本模块不打印日志，也不吞异常：失败抛 ``SolverError``，由调用方决定如何处理。
"""

import time
from typing import Dict, Optional
from urllib.parse import urlparse, urlsplit, urlunsplit

import requests


class SolverError(RuntimeError):
    """打码失败：余额不足、sitekey 不支持、平台报错等。"""


def _code(value: object) -> int:
    """云码部分错误响应会把 code 序列化成字符串。"""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return -1


class JfbymSolver:
    """云码 Turnstile 识别（type=40012）。"""

    name = "jfbym"
    SUBMIT_URL = "https://api.jfbym.com/api/YmServer/funnelApi"
    RESULT_URL = "https://api.jfbym.com/api/YmServer/funnelApiResult"

    SUBMIT_OK = 10000
    RESULT_READY = 10001
    RESULT_FATAL = frozenset({10002, 10003, 10006, 10007, 10010})

    def __init__(
        self,
        key: str,
        captcha_type: str = "40012",
        timeout: float = 25.0,
        poll_interval: float = 3.0,
        max_polls: int = 40,
        max_duration: float = 120.0,
    ):
        self.key = key
        self.captcha_type = captcha_type
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.max_polls = max_polls
        self.max_duration = max_duration
        self.session = requests.Session()

    def solve(
        self,
        sitekey: str,
        page_url: str,
        action: str = "checkin",
        cdata: str = "",
        user_agent: str = "",
    ) -> str:
        payload = {
            "token": self.key,
            "type": self.captcha_type,
            "sitekey": sitekey,
            "pageurl": page_url,
            "action": action,
            "data": cdata,
            "userAgent": user_agent,
        }
        try:
            reply = self.session.post(self.SUBMIT_URL, json=payload, timeout=self.timeout).json()
        except (requests.RequestException, ValueError) as e:
            raise SolverError(f"提交打码任务失败：{e.__class__.__name__}") from e

        if _code(reply.get("code")) != self.SUBMIT_OK:
            raise SolverError(f"打码平台拒绝任务：{reply.get('msg')}（{reply.get('code')}）")

        data = reply.get("data") or {}
        if not isinstance(data, dict):
            raise SolverError("打码平台任务响应格式异常")
        captcha_id, record_id = data.get("captchaId"), data.get("recordId")
        if not captcha_id or not record_id:
            raise SolverError("打码平台未返回任务 ID")

        deadline = time.monotonic() + self.max_duration
        for _ in range(self.max_polls):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))
            try:
                poll = self.session.post(
                    self.RESULT_URL,
                    json={"token": self.key, "captchaId": captcha_id, "recordId": record_id},
                    timeout=min(self.timeout, max(1.0, deadline - time.monotonic())),
                ).json()
            except (requests.RequestException, ValueError):
                continue  # 单次轮询抖动不算失败，继续等

            code = _code(poll.get("code"))
            if code == self.RESULT_READY:
                token = _pick_token(poll.get("data"))
                if token:
                    return token
                continue
            if code in self.RESULT_FATAL:
                raise SolverError(f"打码失败：{poll.get('msg')}（{code}）")

        raise SolverError(f"打码超时（等待超过 {self.max_duration:.0f} 秒仍未出结果）")


class CapsolverSolver:
    """CapSolver Turnstile 识别。

    与云码的区别是支持传入代理：token 里绑定的出口 IP 与签到请求一致时，
    服务端做 remoteip 校验的站点也能通过。
    """

    name = "capsolver"
    BASE_URL = "https://api.capsolver.com"
    READY = "ready"

    def __init__(
        self,
        key: str,
        proxy: str = "",
        timeout: float = 25.0,
        poll_interval: float = 2.0,
        max_polls: int = 40,
        max_duration: float = 120.0,
    ):
        self.key = key
        self.proxy = proxy.strip()
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.max_polls = max_polls
        self.max_duration = max_duration
        self.session = requests.Session()

    def solve(
        self,
        sitekey: str,
        page_url: str,
        action: str = "checkin",
        cdata: str = "",
        user_agent: str = "",
    ) -> str:
        task: Dict[str, str] = {
            "type": "AntiTurnstileTask" if self.proxy else "AntiTurnstileTaskProxyLess",
            "websiteURL": page_url,
            "websiteKey": sitekey,
        }
        if self.proxy:
            task["proxy"] = self.proxy
        if action or cdata:
            task["metadata"] = {"action": action, "cdata": cdata}

        try:
            reply = self.session.post(
                f"{self.BASE_URL}/createTask",
                json={"clientKey": self.key, "task": task},
                timeout=self.timeout,
            ).json()
        except (requests.RequestException, ValueError) as e:
            raise SolverError(f"提交打码任务失败：{e.__class__.__name__}") from e

        if reply.get("errorId"):
            raise SolverError(f"打码平台拒绝任务：{reply.get('errorDescription')}")

        task_id = reply.get("taskId")
        if not task_id:
            raise SolverError("打码平台未返回 taskId")

        deadline = time.monotonic() + self.max_duration
        for _ in range(self.max_polls):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))
            try:
                poll = self.session.post(
                    f"{self.BASE_URL}/getTaskResult",
                    json={"clientKey": self.key, "taskId": task_id},
                    timeout=min(self.timeout, max(1.0, deadline - time.monotonic())),
                ).json()
            except (requests.RequestException, ValueError):
                continue
            if poll.get("errorId"):
                raise SolverError(f"打码失败：{poll.get('errorDescription')}")
            if poll.get("status") == self.READY:
                token = (poll.get("solution") or {}).get("token")
                if token:
                    return token
                raise SolverError("打码平台返回空 token")

        raise SolverError(f"打码超时（等待超过 {self.max_duration:.0f} 秒仍未出结果）")


class _NoNetrcSession(requests.Session):
    def get_netrc_auth(self, url, raise_errors=False):
        return None


class SelfHostedSolver:
    """自托管 Turnstile solver：兼容同步返回 token 的接口和异步 taskId/result 接口。"""

    name = "selfhosted"

    def __init__(self, key: str, url: str, timeout: float = 90.0, poll_interval: float = 1.0):
        self.key = key
        self.url = url.strip()
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.session = _NoNetrcSession()
        self.session.trust_env = not _loopback_http(url)

    def solve(
        self,
        sitekey: str,
        page_url: str,
        action: str = "checkin",
        cdata: str = "",
        user_agent: str = "",
    ) -> str:
        payload = {
            "sitekey": sitekey,
            "siteurl": page_url,
            "url": page_url,
            "action": action,
            "cdata": cdata,
            "timeout": 45,
        }
        headers = {"X-API-Key": self.key, "Authorization": f"Bearer {self.key}"}
        deadline = time.monotonic() + self.timeout
        try:
            response = self.session.post(self.url, json=payload, headers=headers, timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as e:
            raise SolverError(f"请求自托管打码服务失败：{e.__class__.__name__}") from e
        data = self._json(response)
        token = self._token(data)
        if response.ok and token:
            return token
        task_id = str(data.get("taskId") or "") if isinstance(data, dict) else ""
        if response.ok and task_id and not data.get("errorId"):
            return self._poll(task_id, headers, deadline)
        raise SolverError(f"自托管打码失败：{self._message(data, response.status_code)}")

    def _poll(self, task_id: str, headers: Dict[str, str], deadline: float) -> str:
        result_url = self._result_url()
        while time.monotonic() < deadline:
            if self.poll_interval:
                time.sleep(self.poll_interval)
            remaining = max(1.0, deadline - time.monotonic())
            try:
                response = self.session.get(
                    result_url,
                    params={"id": task_id},
                    headers=headers,
                    timeout=min(15.0, remaining),
                    allow_redirects=False,
                )
            except requests.RequestException as e:
                raise SolverError(f"查询自托管打码结果失败：{e.__class__.__name__}") from e
            data = self._json(response)
            if isinstance(data, dict) and data.get("status") == "processing" and not data.get("errorId"):
                continue
            token = self._token(data)
            if response.ok and token and not data.get("errorId"):
                return token
            raise SolverError(f"自托管打码失败：{self._message(data, response.status_code)}")
        raise SolverError("自托管打码超时")

    def _result_url(self) -> str:
        parts = urlsplit(self.url)
        path = parts.path.rstrip("/")
        if not path:
            path = "/result"
        else:
            path = f"{path.rsplit('/', 1)[0]}/result"
        return urlunsplit((parts.scheme, parts.netloc, path, "", ""))

    @staticmethod
    def _json(response: requests.Response) -> object:
        try:
            return response.json()
        except ValueError as e:
            raise SolverError(f"自托管打码服务返回非 JSON（HTTP {response.status_code}）") from e

    @staticmethod
    def _token(data: object) -> str:
        if isinstance(data, dict):
            if isinstance(data.get("token"), str) and data["token"]:
                return data["token"]
            solution = data.get("solution")
            if isinstance(solution, dict) and solution.get("token"):
                return str(solution["token"])
        return _pick_token(data)

    @staticmethod
    def _message(data: object, status_code: int) -> str:
        if isinstance(data, dict):
            detail = data.get("errorDescription") or data.get("error") or data.get("message")
            code = data.get("errorCode")
            if detail and code:
                return f"{code}: {detail}"
            if detail:
                return str(detail)
        return f"HTTP {status_code}"


def _loopback_http(url: str) -> bool:
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    return parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}


PROVIDERS = {"jfbym": JfbymSolver, "capsolver": CapsolverSolver, "selfhosted": SelfHostedSolver}


def build_solver(provider: str, key: str, proxy: str = "", url: str = "") -> Optional[object]:
    """按配置构造打码客户端；未配置密钥时返回 None（保持原有行为）。"""
    provider = (provider or "jfbym").strip().lower()
    key = (key or "").strip()
    if not key:
        return None
    solver_class = PROVIDERS.get(provider)
    if solver_class is None:
        raise SolverError(f"不支持的打码平台：{provider}（可选 {'/'.join(PROVIDERS)}）")
    if solver_class is CapsolverSolver:
        return solver_class(key, proxy=proxy)
    if solver_class is SelfHostedSolver:
        endpoint = url.strip()
        try:
            parsed = urlparse(endpoint)
        except ValueError as e:
            raise SolverError("自托管打码服务 URL 格式无效") from e
        localhost = _loopback_http(endpoint)
        if not parsed.hostname or (parsed.scheme != "https" and not localhost):
            raise SolverError("自托管打码服务需要配置 CAPTCHA_SOLVER_URL（必须是 https 完整地址；本机 solver 可用 http://localhost 或 http://127.0.0.1）")
        return solver_class(key, url)
    return solver_class(key)


def _pick_token(data: object) -> str:
    """云码的返回体在不同版本里有 list / dict 两种形态。"""
    if isinstance(data, list):
        data = data[0] if data else None
    if isinstance(data, dict):
        for key in ("data", "token"):
            value = data.get(key)
            if isinstance(value, str) and value:
                return value
        return ""
    return data if isinstance(data, str) else ""
