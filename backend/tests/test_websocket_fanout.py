import asyncio
import json

from app.api import routes


def test_broadcast_publishes_to_user_channel_and_delivers_locally(monkeypatch):
    class LocalConnection:
        def __init__(self):
            self.messages = []

        async def send_json(self, message):
            self.messages.append(message)

    class RedisClient:
        def __init__(self):
            self.publications = []
            self.closed = False

        async def publish(self, channel, message):
            self.publications.append((channel, message))

        async def aclose(self):
            self.closed = True

    client = RedisClient()

    class RedisFactory:
        @staticmethod
        def from_url(*_args, **_kwargs):
            return client

    monkeypatch.setattr("redis.asyncio.Redis", RedisFactory)
    user_id = 314159
    connection = LocalConnection()
    routes.active_connections[user_id] = {connection}
    message = {"type": "analysis.result", "analysis": {"domain": "example.com"}}

    try:
        asyncio.run(routes.broadcast_user(user_id, message))
    finally:
        routes.active_connections.pop(user_id, None)

    assert connection.messages == [message]
    assert client.closed is True
    assert len(client.publications) == 1
    channel, payload = client.publications[0]
    envelope = json.loads(payload)
    assert channel == f"nexus:ws:user:{user_id}"
    assert envelope == {"origin": routes.websocket_process_id, "message": message}


def test_redis_forwarding_suppresses_echo_and_preserves_delivery_order():
    class RedisPubSub:
        async def listen(self):
            events = [
                {"type": "message", "data": json.dumps({"origin": routes.websocket_process_id, "message": {"id": 0}})},
                {"type": "message", "data": json.dumps({"origin": "another-process", "message": {"id": 1}})},
                {"type": "message", "data": json.dumps({"origin": "another-process", "message": {"id": 2}})},
                {"type": "message", "data": "not-json"},
            ]
            for event in events:
                yield event

    class WebSocket:
        def __init__(self):
            self.messages = []

        async def send_json(self, message):
            self.messages.append(message)

    websocket = WebSocket()
    asyncio.run(routes.forward_redis_events(RedisPubSub(), websocket))
    assert websocket.messages == [{"id": 1}, {"id": 2}]


def test_redis_subscription_retries_after_connection_failure(monkeypatch):
    class RedisPubSub:
        def __init__(self, attempt):
            self.attempt = attempt

        async def subscribe(self, _channel):
            pass

        async def listen(self):
            if self.attempt == 1:
                raise ConnectionError("controlled interruption")
            yield {
                "type": "message",
                "data": json.dumps({"origin": "other-process", "message": {"id": "recovered"}}),
            }
            raise routes.WebSocketDisconnect()

        async def aclose(self):
            pass

    class RedisClient:
        def __init__(self, attempt):
            self.attempt = attempt

        def pubsub(self):
            return RedisPubSub(self.attempt)

        async def aclose(self):
            pass

    class RedisFactory:
        attempts = 0

        @classmethod
        def from_url(cls, *_args, **_kwargs):
            cls.attempts += 1
            return RedisClient(cls.attempts)

    class WebSocket:
        def __init__(self):
            self.messages = []

        async def send_json(self, message):
            self.messages.append(message)

    monkeypatch.setattr("redis.asyncio.Redis", RedisFactory)
    websocket = WebSocket()
    asyncio.run(routes.subscribe_user_events(123, websocket))

    assert RedisFactory.attempts == 2
    assert websocket.messages == [{"id": "recovered"}]
