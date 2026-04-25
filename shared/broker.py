"""
Thin async publish/subscribe wrapper over a message broker.

The abstract base class `AbstractBroker` defines the interface so that the
underlying transport (aio-pika / RabbitMQ by default) can be swapped without
changing any agent code.

Topic constants are defined at module level so every agent imports them from
a single source of truth.
"""

from __future__ import annotations

import abc
import json
import logging
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Topic constants
# ---------------------------------------------------------------------------

TOPIC_NORMALIZED_LOGS = "normalized.logs"
TOPIC_NETWORK_FLOWS = "network.flows"
TOPIC_IOC_UPDATES = "ioc.updates"
TOPIC_ALERTS = "alerts"
TOPIC_INCIDENTS = "incidents"
TOPIC_ACTION_OUTCOMES = "action.outcomes"
TOPIC_HEARTBEATS = "heartbeats"
TOPIC_DEAD_LETTER = "dead.letter"

ALL_TOPICS: tuple[str, ...] = (
    TOPIC_NORMALIZED_LOGS,
    TOPIC_NETWORK_FLOWS,
    TOPIC_IOC_UPDATES,
    TOPIC_ALERTS,
    TOPIC_INCIDENTS,
    TOPIC_ACTION_OUTCOMES,
    TOPIC_HEARTBEATS,
    TOPIC_DEAD_LETTER,
)

# Type alias for message handler coroutines
MessageHandler = Callable[[bytes], Coroutine[Any, Any, None]]


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class AbstractBroker(abc.ABC):
    """
    Minimal async publish/subscribe interface.

    Implementations must be used as async context managers::

        async with broker:
            await broker.publish(TOPIC_ALERTS, payload)
    """

    @abc.abstractmethod
    async def connect(self) -> None:
        """Establish the connection to the broker."""

    @abc.abstractmethod
    async def close(self) -> None:
        """Gracefully close the connection."""

    @abc.abstractmethod
    async def publish(self, topic: str, message: bytes) -> None:
        """
        Publish *message* to *topic*.

        The message is raw bytes; callers are responsible for serialisation.
        """

    @abc.abstractmethod
    async def subscribe(
        self,
        topic: str,
        handler: MessageHandler,
    ) -> None:
        """
        Register *handler* to be called for every message on *topic*.

        The handler receives the raw message bytes.  Implementations must
        call the handler in the same event loop.
        """

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    async def publish_json(self, topic: str, data: Any) -> None:
        """Serialise *data* to JSON and publish to *topic*."""
        await self.publish(topic, json.dumps(data).encode())

    async def __aenter__(self) -> "AbstractBroker":
        await self.connect()
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()


# ---------------------------------------------------------------------------
# aio-pika (RabbitMQ) implementation
# ---------------------------------------------------------------------------


class AioPikaBroker(AbstractBroker):
    """
    RabbitMQ broker backed by *aio-pika*.

    Each topic maps to a fanout exchange so that multiple consumers can
    independently subscribe to the same topic (e.g. both Threat_Hunter and
    Response_Agent subscribe to ``alerts``).

    Parameters
    ----------
    url:
        AMQP connection URL, e.g. ``amqp://guest:guest@localhost/``.
    """

    def __init__(self, url: str = "amqp://guest:guest@localhost/") -> None:
        self._url = url
        self._connection: Any = None
        self._channel: Any = None
        self._exchanges: dict[str, Any] = {}

    async def connect(self) -> None:
        import aio_pika  # type: ignore[import-untyped]

        self._connection = await aio_pika.connect_robust(self._url)
        self._channel = await self._connection.channel()
        logger.info("AioPikaBroker connected to %s", self._url)

    async def close(self) -> None:
        if self._connection is not None:
            await self._connection.close()
            logger.info("AioPikaBroker connection closed")

    async def _get_exchange(self, topic: str) -> Any:
        """Declare (or retrieve cached) a fanout exchange for *topic*."""
        import aio_pika  # type: ignore[import-untyped]

        if topic not in self._exchanges:
            exchange = await self._channel.declare_exchange(
                topic,
                aio_pika.ExchangeType.FANOUT,
                durable=True,
            )
            self._exchanges[topic] = exchange
        return self._exchanges[topic]

    async def publish(self, topic: str, message: bytes) -> None:
        import aio_pika  # type: ignore[import-untyped]

        exchange = await self._get_exchange(topic)
        await exchange.publish(
            aio_pika.Message(body=message, delivery_mode=aio_pika.DeliveryMode.PERSISTENT),
            routing_key="",
        )

    async def subscribe(self, topic: str, handler: MessageHandler) -> None:
        import aio_pika  # type: ignore[import-untyped]

        exchange = await self._get_exchange(topic)
        # Each subscriber gets its own exclusive queue bound to the exchange
        queue = await self._channel.declare_queue(exclusive=True)
        await queue.bind(exchange)

        async def _on_message(message: Any) -> None:
            async with message.process():
                await handler(message.body)

        await queue.consume(_on_message)
        logger.debug("Subscribed to topic '%s'", topic)


# ---------------------------------------------------------------------------
# In-memory broker (for unit tests — no external dependencies)
# ---------------------------------------------------------------------------


class InMemoryBroker(AbstractBroker):
    """
    Simple in-process pub/sub broker for unit and property-based tests.

    Messages are delivered synchronously within the same event loop iteration.
    """

    def __init__(self) -> None:
        self._handlers: dict[str, list[MessageHandler]] = {}
        self._published: dict[str, list[bytes]] = {}

    async def connect(self) -> None:
        pass  # nothing to connect

    async def close(self) -> None:
        pass  # nothing to close

    async def publish(self, topic: str, message: bytes) -> None:
        self._published.setdefault(topic, []).append(message)
        for handler in self._handlers.get(topic, []):
            await handler(message)

    async def subscribe(self, topic: str, handler: MessageHandler) -> None:
        self._handlers.setdefault(topic, []).append(handler)

    def get_published(self, topic: str) -> list[bytes]:
        """Return all messages published to *topic* (for test assertions)."""
        return list(self._published.get(topic, []))

    def clear(self) -> None:
        """Reset all published messages and subscriptions."""
        self._handlers.clear()
        self._published.clear()
