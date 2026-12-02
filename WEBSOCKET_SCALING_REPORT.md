# WebSocket Scaling Report — Milestone 7

## Implementation

WebSocket notifications are sent to same-process sockets and published to Redis Pub/Sub on a per-user channel. Each API process subscribes for the authenticated user's channel. Process-origin envelopes prevent a process from delivering its own Redis echo a second time. The listener now recreates its Redis client and subscription with bounded exponential backoff when a connection drops. Redis unavailability preserves same-process delivery and emits a warning without logging message content or credentials.

## Validation

- Backend regression tests cover same-process delivery, per-user channel selection, origin envelope, cleanup, echo suppression, stream ordering, and retry after a mocked connection failure.
- A live isolated test ran two Uvicorn processes against one temporary SQLite database and a disposable Redis container bound to `127.0.0.1` only. It verified: an assessment sent through process A reached the same authenticated user on A and B; a second user's socket received nothing; each intended socket received one copy; Redis interruption preserved process-local delivery while remote delivery was unavailable; after restarting Redis, the existing subscriber recovered and subsequent events reached the intended sockets once.
- Test run output: all three live scenarios passed. The first attempted recovery run exposed that the pre-fix listener exited after a Redis interruption; the reconnection loop was added and the full interruption/recovery scenario then passed.
- Docker container, Uvicorn processes, and temporary database were cleaned up after the run. No external interface was published.

The test used real Redis and backend processes, not mocks. It does not measure throughput or prove ordering/delivery guarantees under load.

## Guarantees and limits

Pub/Sub is best effort, transient fan-out, not a durable queue. Message order is only the order Redis delivers on an active subscription; reconnects can miss events and there is no replay cursor or exactly-once guarantee. The browser extension retains its existing reconnect behavior and latest-result cache. Sensitive assessment events remain scoped to user-specific channels.
