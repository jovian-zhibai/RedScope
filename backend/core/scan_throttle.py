"""出站扫描限速。

注意别和 backend/core/rate_limiter.py 搞混：
  那个是「入站」——限制外部调用我们的 API（防爆破、防压测）。
  这个是「出站」——限制我们扫描目标站点的速度。

为什么必须做：
  扫描器全速跑会把客户生产系统打挂，或者触发 WAF 封 IP。
  靶场打不坏，客户系统会。这是「功能都正常、用起来出事」的典型，
  也是客户敢不敢让你上生产的关键。

设计：
  - 令牌桶，按「目标主机」分别计数
    同一主机串行节流；不同主机互不拖慢（一个客户多个站点时很关键）
  - 默认 10 req/s，突发 10 —— 普通业务系统能承受
  - 弱口令/爆破场景由调用方降速（rate=1, burst=1），否则会锁账号
  - 线程安全：celery 多 worker + 内置引擎线程池会并发调
  - 可整体关闭：靶场、演示、客户明确同意全速的场景设 unlimited，
    走 enabled=False 直接放行。保护生产是目的，不是给自己人添堵。
"""
import threading
import time


class TokenBucket:
    """单个主机的令牌桶。"""

    def __init__(self, rate: float = 10.0, burst: int = 10):
        self.rate = max(float(rate), 0.1)
        self.capacity = max(int(burst), 1)
        self.tokens = float(self.capacity)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, tokens: int = 1, timeout: float = 60.0) -> bool:
        """取令牌，不够就等到够。超时返回 False（由调用方决定是否继续）。"""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self.updated
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.updated = now
                if self.tokens >= tokens:
                    self.tokens -= tokens
                    return True
                wait = (tokens - self.tokens) / self.rate
            if time.monotonic() + wait > deadline:
                return False
            time.sleep(min(wait, 1.0))

    def retune(self, rate: float | None = None, burst: int | None = None):
        with self._lock:
            if rate:
                self.rate = max(float(rate), 0.1)
            if burst:
                self.capacity = max(int(burst), 1)
                self.tokens = min(self.tokens, float(self.capacity))


class ScanThrottle:
    """按目标主机分桶的出站限速器。"""

    def __init__(self, rate: float = 10.0, burst: int = 10, enabled: bool = True):
        self.rate = float(rate)
        self.burst = int(burst)
        self.enabled = enabled
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def bucket(self, host: str) -> TokenBucket:
        with self._lock:
            b = self._buckets.get(host)
            if b is None:
                b = TokenBucket(self.rate, self.burst)
                self._buckets[host] = b
            return b

    def acquire(self, host: str, tokens: int = 1) -> bool:
        if not self.enabled:
            return True
        return self.bucket(host).acquire(tokens)

    def configure(self, rate: float | None = None, burst: int | None = None,
                  enabled: bool | None = None):
        if enabled is not None:
            self.enabled = enabled
        if rate:
            self.rate = max(float(rate), 0.1)
        if burst:
            self.burst = max(int(burst), 1)
        with self._lock:
            for b in self._buckets.values():
                b.retune(rate, burst)


# 全局单例：所有引擎共用一份计数。
# 各引擎自己限速的话，param-fuzz 10/s + dirsearch 10/s + nuclei 10/s
# 叠起来就是 30/s，等于没限。
scan_throttle = ScanThrottle()


def attach(client, default_host: str = ""):
    """给 httpx.Client 装节流钩子，调用方不用改请求代码。

    按 request.url.host 动态取桶 —— 一个 client 打多个目标时，
    每个目标各自限速，不会把 A 站点的等待算到 B 站点头上。
    """
    def _hook(request):
        host = request.url.host or default_host
        scan_throttle.acquire(host)
        return request

    hooks = client.event_hooks
    hooks.setdefault("request", [])
    hooks["request"].append(_hook)
    return client