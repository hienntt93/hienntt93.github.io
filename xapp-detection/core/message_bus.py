"""
Internal RIC Message Bus
Topic-based pub/sub with priority queuing, filtering, rate limiting, and telemetry logging.
"""

import asyncio
import time
import logging
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


class MessagePriority(IntEnum):
    LOW = 0
    NORMAL = 1
    HIGH = 2
    CRITICAL = 3


@dataclass
class Message:
    topic: str
    payload: Any
    priority: MessagePriority = MessagePriority.NORMAL
    source: str = ""
    msg_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    ttl: float = 30.0  # seconds before expiry
    headers: Dict[str, str] = field(default_factory=dict)

    def is_expired(self) -> bool:
        return (time.time() - self.timestamp) > self.ttl

    def age(self) -> float:
        return time.time() - self.timestamp


@dataclass
class BusSubscription:
    sub_id: str
    topic_pattern: str  # exact or prefix with wildcard '*'
    callback: Callable[["Message"], Coroutine]
    subscriber_id: str
    filter_fn: Optional[Callable[["Message"], bool]] = None
    max_rate: float = 0.0  # messages/sec, 0 = unlimited
    priority_threshold: MessagePriority = MessagePriority.LOW
    created_at: float = field(default_factory=time.time)
    received_count: int = 0
    dropped_count: int = 0
    _last_delivery: float = field(default_factory=time.time)

    def matches_topic(self, topic: str) -> bool:
        if self.topic_pattern.endswith("*"):
            prefix = self.topic_pattern[:-1]
            return topic.startswith(prefix)
        return self.topic_pattern == topic

    def is_rate_limited(self) -> bool:
        if self.max_rate <= 0:
            return False
        elapsed = time.time() - self._last_delivery
        return elapsed < (1.0 / self.max_rate)

    def record_delivery(self) -> None:
        self._last_delivery = time.time()
        self.received_count += 1

    def record_drop(self) -> None:
        self.dropped_count += 1


@dataclass
class BusStats:
    total_published: int = 0
    total_delivered: int = 0
    total_dropped_ttl: int = 0
    total_dropped_rate: int = 0
    total_dropped_filter: int = 0
    queue_high_watermark: int = 0
    active_subscribers: int = 0
    topics_seen: Set[str] = field(default_factory=set)

    def to_dict(self) -> Dict:
        return {
            "total_published": self.total_published,
            "total_delivered": self.total_delivered,
            "total_dropped_ttl": self.total_dropped_ttl,
            "total_dropped_rate": self.total_dropped_rate,
            "total_dropped_filter": self.total_dropped_filter,
            "queue_high_watermark": self.queue_high_watermark,
            "active_subscribers": self.active_subscribers,
            "unique_topics": len(self.topics_seen),
        }


class RateLimiter:
    """Token bucket rate limiter for publisher-side limiting."""

    def __init__(self, rate: float, burst: int = 10):
        self.rate = rate
        self.burst = burst
        self._tokens: float = float(burst)
        self._last_refill = time.time()
        self._lock = asyncio.Lock()

    async def acquire(self) -> bool:
        async with self._lock:
            now = time.time()
            elapsed = now - self._last_refill
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
            self._last_refill = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


class TopicRouter:
    """
    Maintains a compact index mapping topic patterns to subscriber IDs.
    Supports exact match and prefix wildcard ('prefix.*' or 'prefix*').
    """

    def __init__(self):
        self._exact: Dict[str, List[str]] = defaultdict(list)    # exact_topic -> [sub_ids]
        self._prefix: List[Tuple[str, str]] = []                 # (prefix, sub_id)
        self._all_sub_ids: Set[str] = set()

    def add(self, sub_id: str, pattern: str) -> None:
        self._all_sub_ids.add(sub_id)
        if pattern.endswith("*"):
            self._prefix.append((pattern[:-1], sub_id))
        else:
            self._exact[pattern].append(sub_id)

    def remove(self, sub_id: str, pattern: str) -> None:
        self._all_sub_ids.discard(sub_id)
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            self._prefix = [(p, s) for p, s in self._prefix if not (p == prefix and s == sub_id)]
        else:
            lst = self._exact.get(pattern, [])
            if sub_id in lst:
                lst.remove(sub_id)

    def find(self, topic: str) -> List[str]:
        matched: List[str] = list(self._exact.get(topic, []))
        for prefix, sub_id in self._prefix:
            if topic.startswith(prefix) and sub_id not in matched:
                matched.append(sub_id)
        return matched


class DeadLetterQueue:
    """Stores messages that could not be delivered to any subscriber."""

    def __init__(self, maxsize: int = 500):
        self._queue: deque = deque(maxlen=maxsize)

    def put(self, message: Message, reason: str) -> None:
        self._queue.append({
            "msg_id": message.msg_id,
            "topic": message.topic,
            "source": message.source,
            "reason": reason,
            "ts": time.time(),
            "age_ms": round(message.age() * 1000, 2),
        })

    def drain(self, last_n: Optional[int] = None) -> List[Dict]:
        items = list(self._queue)
        if last_n is not None:
            return items[-last_n:]
        return items

    def __len__(self) -> int:
        return len(self._queue)


class MessageBus:
    """
    Asyncio-based internal RIC message bus.

    Provides topic pub/sub with:
    - Priority queuing (CRITICAL > HIGH > NORMAL > LOW)
    - Per-subscriber rate limiting
    - Per-subscriber message filtering
    - TTL-based message expiry
    - Per-publisher rate limiting
    - Dead letter queue for undeliverable messages
    - Message telemetry log for behavioral analysis
    - Wildcard topic routing
    """

    def __init__(
        self,
        max_queue_size: int = 4096,
        telemetry_window: int = 1000,
        dispatch_workers: int = 4,
    ):
        self._subscriptions: Dict[str, BusSubscription] = {}
        self._router = TopicRouter()
        # priority queue: list of (neg_priority, timestamp, message)
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=max_queue_size)
        self._publisher_limiters: Dict[str, RateLimiter] = {}
        self._stats = BusStats()
        self._telemetry_log: deque = deque(maxlen=telemetry_window)
        self._dlq = DeadLetterQueue()
        self._dispatch_workers = dispatch_workers
        self._worker_tasks: List[asyncio.Task] = []
        self._running = False
        self._lock = asyncio.Lock()
        # Per-topic delivery stats: topic -> {delivered, dropped}
        self._topic_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"delivered": 0, "dropped": 0, "published": 0})
        logger.info("MessageBus initialized (queue_size=%d, workers=%d)", max_queue_size, dispatch_workers)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        for i in range(self._dispatch_workers):
            task = asyncio.create_task(self._dispatch_worker(i), name=f"bus-worker-{i}")
            self._worker_tasks.append(task)
        logger.info("MessageBus started with %d dispatch workers", self._dispatch_workers)

    async def stop(self) -> None:
        self._running = False
        for task in self._worker_tasks:
            task.cancel()
        await asyncio.gather(*self._worker_tasks, return_exceptions=True)
        self._worker_tasks.clear()
        logger.info("MessageBus stopped. Stats: %s", self._stats.to_dict())

    async def subscribe(
        self,
        topic_pattern: str,
        callback: Callable[[Message], Coroutine],
        subscriber_id: str,
        filter_fn: Optional[Callable[[Message], bool]] = None,
        max_rate: float = 0.0,
        priority_threshold: MessagePriority = MessagePriority.LOW,
    ) -> str:
        sub_id = f"sub-{subscriber_id}-{uuid.uuid4().hex[:8]}"
        sub = BusSubscription(
            sub_id=sub_id,
            topic_pattern=topic_pattern,
            callback=callback,
            subscriber_id=subscriber_id,
            filter_fn=filter_fn,
            max_rate=max_rate,
            priority_threshold=priority_threshold,
        )
        async with self._lock:
            self._subscriptions[sub_id] = sub
            self._router.add(sub_id, topic_pattern)
            self._stats.active_subscribers = len(self._subscriptions)
        logger.debug("Subscription registered: %s -> %s (pattern=%s)", subscriber_id, sub_id, topic_pattern)
        return sub_id

    async def unsubscribe(self, sub_id: str) -> bool:
        async with self._lock:
            sub = self._subscriptions.pop(sub_id, None)
            if sub is None:
                return False
            self._router.remove(sub_id, sub.topic_pattern)
            self._stats.active_subscribers = len(self._subscriptions)
        logger.debug("Subscription removed: %s", sub_id)
        return True

    def set_publisher_rate_limit(self, source: str, rate: float, burst: int = 10) -> None:
        self._publisher_limiters[source] = RateLimiter(rate, burst)

    async def publish(self, message: Message) -> bool:
        if message.source and message.source in self._publisher_limiters:
            allowed = await self._publisher_limiters[message.source].acquire()
            if not allowed:
                self._stats.total_dropped_rate += 1
                self._topic_stats[message.topic]["dropped"] += 1
                logger.debug("Message dropped (pub rate limit): source=%s topic=%s", message.source, message.topic)
                return False

        self._stats.total_published += 1
        self._stats.topics_seen.add(message.topic)
        self._topic_stats[message.topic]["published"] += 1

        # Priority queue uses (neg_priority, timestamp) as sort key so higher priority goes first
        try:
            self._queue.put_nowait((-message.priority.value, message.timestamp, message))
            qsize = self._queue.qsize()
            if qsize > self._stats.queue_high_watermark:
                self._stats.queue_high_watermark = qsize
        except asyncio.QueueFull:
            self._stats.total_dropped_rate += 1
            self._dlq.put(message, "queue_full")
            logger.warning("Message bus queue full, dropping message topic=%s", message.topic)
            return False

        self._record_telemetry("publish", message)
        return True

    async def publish_many(self, messages: List[Message]) -> int:
        sent = 0
        for msg in messages:
            if await self.publish(msg):
                sent += 1
        return sent

    async def request_reply(
        self,
        message: Message,
        timeout: float = 5.0,
    ) -> Optional[Message]:
        """
        Publish a message and wait for a reply on a generated reply topic.
        The reply topic is set in headers["reply_to"].
        """
        reply_topic = f"_reply.{message.msg_id}"
        reply_future: asyncio.Future = asyncio.get_event_loop().create_future()

        async def _reply_handler(msg: Message) -> None:
            if not reply_future.done():
                reply_future.set_result(msg)

        sub_id = await self.subscribe(reply_topic, _reply_handler, subscriber_id="_rpc_waiter")
        message.headers["reply_to"] = reply_topic
        try:
            await self.publish(message)
            return await asyncio.wait_for(reply_future, timeout=timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            await self.unsubscribe(sub_id)

    async def _dispatch_worker(self, worker_id: int) -> None:
        logger.debug("Dispatch worker %d started", worker_id)
        while self._running:
            try:
                try:
                    _priority, _ts, message = await asyncio.wait_for(
                        self._queue.get(), timeout=0.1
                    )
                except asyncio.TimeoutError:
                    continue

                if message.is_expired():
                    self._stats.total_dropped_ttl += 1
                    self._dlq.put(message, "ttl_expired")
                    self._queue.task_done()
                    continue

                await self._deliver(message)
                self._queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Dispatch worker %d error: %s", worker_id, exc, exc_info=True)

    async def _deliver(self, message: Message) -> None:
        sub_ids = self._router.find(message.topic)
        matched_subs = [self._subscriptions[sid] for sid in sub_ids if sid in self._subscriptions]

        if not matched_subs:
            self._dlq.put(message, "no_subscribers")
            return

        tasks = []
        delivered_count = 0
        for sub in matched_subs:
            if message.priority < sub.priority_threshold:
                sub.record_drop()
                self._stats.total_dropped_filter += 1
                continue
            if sub.is_rate_limited():
                sub.record_drop()
                self._stats.total_dropped_rate += 1
                continue
            if sub.filter_fn is not None:
                try:
                    if not sub.filter_fn(message):
                        sub.record_drop()
                        self._stats.total_dropped_filter += 1
                        continue
                except Exception as exc:
                    logger.warning("Filter function error for sub %s: %s", sub.sub_id, exc)
                    continue
            sub.record_delivery()
            self._stats.total_delivered += 1
            self._topic_stats[message.topic]["delivered"] += 1
            delivered_count += 1
            tasks.append(self._safe_invoke(sub, message))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
            self._record_telemetry("deliver", message, delivered_count)

    async def _safe_invoke(self, sub: BusSubscription, message: Message) -> None:
        try:
            await sub.callback(message)
        except Exception as exc:
            logger.error("Subscriber %s callback raised: %s", sub.subscriber_id, exc, exc_info=True)

    def _record_telemetry(self, event: str, message: Message, deliveries: int = 0) -> None:
        entry = {
            "ts": time.time(),
            "event": event,
            "topic": message.topic,
            "source": message.source,
            "priority": message.priority.name,
            "msg_id": message.msg_id,
            "deliveries": deliveries,
            "age_ms": round(message.age() * 1000, 2),
        }
        self._telemetry_log.append(entry)

    def get_telemetry_log(self, last_n: Optional[int] = None) -> List[Dict]:
        log = list(self._telemetry_log)
        if last_n is not None:
            return log[-last_n:]
        return log

    def get_stats(self) -> Dict:
        return self._stats.to_dict()

    def get_subscription_stats(self) -> List[Dict]:
        return [
            {
                "sub_id": s.sub_id,
                "subscriber_id": s.subscriber_id,
                "topic_pattern": s.topic_pattern,
                "received": s.received_count,
                "dropped": s.dropped_count,
                "age_s": round(time.time() - s.created_at, 1),
            }
            for s in self._subscriptions.values()
        ]

    def get_topic_stats(self) -> Dict[str, Dict]:
        return dict(self._topic_stats)

    def get_dlq(self, last_n: int = 50) -> List[Dict]:
        return self._dlq.drain(last_n)

    def get_active_topics(self) -> List[str]:
        return sorted(self._stats.topics_seen)

    def get_subscriber_ids(self) -> List[str]:
        return list({s.subscriber_id for s in self._subscriptions.values()})

    async def drain_queue(self, timeout: float = 2.0) -> int:
        """Wait for the queue to be fully processed, up to timeout seconds."""
        deadline = time.time() + timeout
        drained = 0
        while not self._queue.empty() and time.time() < deadline:
            await asyncio.sleep(0.01)
            drained += 1
        return drained
