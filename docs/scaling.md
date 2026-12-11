# Scaling and high availability (design)

Status: the single-server work below is built (P6); **several replicas are design only, not
implemented.** Armada today is one server process with SQLite and local files. This note records
what that handles, and what would change to run several replicas.

## What one server handles

- **Measured** (operations.md#capacity): 10,000 devices at the default 30-second heartbeat answer
  99% of check-ins within 15 ms using half a core. 25,000 run without errors; after the P6 changes
  below, 99% of check-ins answer within 21–626 ms over three runs (655–2,615 ms before).
- SQLite in WAL mode: **one writing connection** and 4 read-only ones. A check-in is a handful of
  small reads and two writes; the writes take the writer in turn. At 25,000 devices (833 check-ins
  a second) the queue for the writer is the limit, not the CPU.
- Push connections are cheap: one idle HTTP request per device (a goroutine, a socket, roughly
  50 KB measured).
- Artifacts stream from disk with range support. Delta updates cut transfer volume a lot.
- Recovery: `armadactl backup` nightly; restore into a fresh data directory. Devices retry with
  backoff and catch up when the server returns. Nothing on a device depends on the server being up,
  except receiving new work.

For most fleets the right first step is a bigger machine and a tested restore, not replicas.

**Before replicas, within one server** (built, P6):

1. **Device keys checked in memory.** A map from key hash to device, kept in step with rotation,
   retirement and deletion under one lock with their database write: a removed key stops working
   before the change returns. Keys it doesn't hold (new enrollments) are looked up in the
   database. This is security-sensitive; the tests force a key change between a lookup's read and
   its keeping what it read (`internal/store/keyindex_test.go`).
2. **Reads on their own connections.** A `SELECT` outside a transaction runs on one of 4
   read-only connections, which WAL lets run alongside the writer. Long dashboard reads no longer
   hold up check-ins. Writes keep the single connection.
3. **Fewer writes per check-in.** The heartbeat and health report are one `UPDATE`; the check-in
   count is one conditional `UPDATE` in the usual case; claiming actions first asks a read
   connection whether anything waits. Of the four writer uses every check-in made (count, device
   row, health, action claim), two remain, and its reads no longer use the writer at all.

Measured before and after (operations.md#capacity): at 25,000 devices the check-in p95 went from
18–558 ms to 6–12 ms and p99 from 655–2,615 ms to 21–626 ms, peak memory from 0.9–2.4 GB to under
450 MB. Most of the tail was not the database: a rollout stage that had just started was sized by
every check-in arriving before the first answer (hundreds at once, each copying every device). It
is now sized once.

What remains is the writer: every check-in still writes its device row and its count, one at a
time. Batching those writes (one transaction for many devices' check-ins) is the next step if a
single server must go further; then the replicas below.

## Running several replicas

| Piece | Today | With replicas |
|---|---|---|
| Database | SQLite (`internal/store`) | Postgres. The store is plain SQL behind one package. The schema needs `BIGINT` timestamps and `ON CONFLICT` upserts, which both support. |
| Artifacts and chunk indexes | Local `artifacts/` directory | Object storage (S3-compatible). Devices fetch through the server, which keeps authorization, or through short-lived signed URLs. |
| Signing and license keys | Files in the data directory | Same keys on every replica, loaded from a secret store. |
| Rollout engine (`Tick`) | Runs in the process | Exactly one replica runs it, chosen with a Postgres advisory lock. Its work is idempotent, so a short overlap after failover is harmless. |
| Push wake-ups | In-memory hub | A device's long-poll lands on one replica. A wake is published with Postgres `LISTEN/NOTIFY`, and the replica holding the connection answers it. Pending wakes go in a table. |
| Sign-in throttling | In memory | A table or Redis, so limits hold across replicas. |
| Alert notifications | In-memory queue | A table used as a queue, drained by the engine leader. |
| History rollups | Engine tick | The same as the engine leader. |

Load balancing needs no sticky sessions: dashboard sessions and device keys are checked in the
database on every request. Long-polls should go to a load balancer with an idle timeout above
`-push-hold`.

## Order of work

1. Move the store to an interface with SQLite and Postgres implementations, and run the existing
   test suite against both.
2. Put artifact storage behind an interface (local directory or S3).
3. Add leader election for the engine, and `LISTEN/NOTIFY` for wake-ups.
4. Move throttling into the database. (The alert notification outbox already is; with several
   servers, a send would also need a lease so only one claims it.)
