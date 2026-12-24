# Phase 15 — Performance Benchmark Report

**Date:** 2026-12-21
**Environment:** Single Linux host, 8 vCPU, 15 GiB RAM (≈6 GiB available during tests).
**Software:** Node.js 20.20.2, PostgreSQL 16.16, Redis 7.4.2, Go gateway (prebuilt release binary), Next.js dashboard build, local Go test origin.
**Result scope:** Local loopback only. These numbers describe behaviour and bottlenecks, **not** production capacity. No AWS, container, or multi-instance measurements were possible.

---

## 1. Method and caveats

- All traffic was generated on the same host as the services (loopback), so network latency is effectively zero and CPU is shared between client, gateway, API and databases.
- The control API ran from source/development mode, not a production-built artifact, and the gateway was a prebuilt binary started with local environment variables.
- Benchmarks used HTTP keep-alive with one connection per concurrency slot.
- Gateway tests used a synthetic `X-Forwarded-For` per request to avoid the bot-frequency block that a single client IP triggers; this exercises the full WAF/intel/abuse/proxy path with per-IP state.
- The origin is a trivial Go test server that returns a fixed page; it is not representative of a real customer application.
- Run-to-run variance on a shared desktop host is significant. Treat differences under ~15% as noise.
- No warm-up beyond the first seconds of each run; each scenario ran 10–15 s.

### Tools

| Tool | Version / source |
| --- | --- |
| `redis-benchmark` | 7.4.2 |
| `pgbench` | PostgreSQL 16.16 |
| Custom Node.js HTTP harness | V20.20.2, `http` keep-alive |
| `curl` | Ad-hoc functional probes |

`ab`, `wrk`, `hey`, `autocannon` and `vegeta` were unavailable.

---

## 2. Redis

`redis-benchmark -c 50 -n 50000 -t set,get,incr,lpush,rpop,lrange`

| Operation | Throughput (req/s) | p50 latency |
| --- | ---: | ---: |
| SET | 38,580 | 0.607 ms |
| GET | 48,780 | 0.455 ms |
| INCR | 45,086 | 0.495 ms |
| LPUSH | 49,554 | 0.455 ms |
| RPOP | 54,645 | 0.407 ms |
| LPUSH (LRANGE setup) | 48,216 | 0.439 ms |
| LRANGE 100 | 24,716 | 0.839 ms |
| LRANGE 300 | 11,891 | 1.863 ms |
| LRANGE 500 | 8,439 | 2.727 ms |
| LRANGE 600 | 6,944 | 3.319 ms |

**Interpretation.** Redis is not a throughput bottleneck for counter/rate-limit/dedup workloads at this scale. Large range reads degrade linearly with payload size, as expected. The event pipeline stores one stream entry per event; at >100k queued entries, memory and stream metadata become operationally relevant, but Redis command latency remained sub-millisecond in these tests.

---

## 3. PostgreSQL

Scale factor 5, 10 clients, 4 jobs, 15 seconds.

| Workload | TPS | Average latency | Failed |
| --- | ---: | ---: | ---: |
| Select-only (`-S`) | 31,562.6 | 0.317 ms | 0 |
| TPC-B-like (read/write) | 1,672.7 | 5.978 ms | 0 |

**Interpretation.** The local database can absorb far more read traffic than the control API generates. The TPC-B figure is dominated by commit latency on the single local instance; production RDS latency and IOPS will differ materially.

---

## 4. Control API

### 4.1 `GET /api/health/ready` (includes a database round-trip)

| Concurrency | RPS | p50 | p95 | p99 | Max | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 461.6 | 16.95 ms | 49.19 ms | 68.35 ms | 90.39 ms | 0 |
| 50 | 666.8 | 74.20 ms | 90.87 ms | 105.02 ms | 124.91 ms | 0 |
| 100 | 679.6 | 144.21 ms | 214.42 ms | 277.03 ms | 3,719.02 ms | 0 |

### 4.2 `GET /api/docs-json` (static JSON, no database)

| Concurrency | RPS | p50 | p95 | p99 | Max | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 399.7 | 22.00 ms | 43.23 ms | 55.70 ms | 86.12 ms | 0 |
| 50 | 441.9 | 108.82 ms | 143.13 ms | 217.90 ms | 1,936.40 ms | 0 |
| 100 | 419.2 | 203.12 ms | 309.12 ms | 558.79 ms | 8,032.06 ms | 0 |

**Interpretation.**

- The control API saturates around **650–700 RPS** for the readiness path and **400–440 RPS** for docs on this host. Adding concurrency beyond 50 increases latency almost linearly without increasing throughput, which indicates a saturated single Node process rather than a downstream limit.
- The long tail (3.7 s and 8.0 s maxima at concurrency 100) is consistent with event-loop pauses/GC and connection scheduling on a shared host. It must be re-measured on production hardware; p99 of 277–559 ms is already above a typical interactive SLO.
- Because `/docs-json` is also unthrottled (S-03), an attacker can hold the API near saturation with a trivial request mix.

---

## 5. Gateway

### 5.1 End-to-end through the gateway (WAF + abuse + intel + proxy)

| Concurrency | RPS | p50 | p95 | p99 | Max | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 373.8 | 19.97 ms | 67.66 ms | 104.20 ms | 161.32 ms | 0 |
| 50 | 389.6 | 125.90 ms | 205.61 ms | 234.87 ms | 308.66 ms | 0 |
| 100 | 434.4 | 227.07 ms | 352.47 ms | 432.22 ms | 529.47 ms | 0 |

### 5.2 Origin direct (same host, no gateway)

| Concurrency | RPS | p50 | p95 | p99 | Max | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 1,394.6 | 5.71 ms | 16.99 ms | 25.34 ms | 111.10 ms | 0 |
| 50 | 1,679.2 | 26.93 ms | 54.75 ms | 80.39 ms | 148.83 ms | 0 |
| 100 | 1,799.7 | 52.47 ms | 89.76 ms | 120.15 ms | 175.70 ms | 0 |

**Interpretation.**

- Gateway throughput is roughly **4× lower** than the origin at the same concurrency, and p50 is 3–4× higher. Each request passes WAF inspection, abuse/intel bookkeeping (Redis), policy lookup and proxying. The proxy overhead is the dominant cost on this host.
- The gateway did not error under any tested concurrency. Latency rose with concurrency but remained bounded (p99 432 ms at 100 concurrent).
- The earlier single-IP test hit the bot-frequency rule after a few thousand requests, which is the intended behaviour but makes naive loopback load tests misleading. Production capacity must be measured with realistic client-IP distribution or the bot threshold tuned.

---

## 6. Event ingestion

### 6.1 API acceptance throughput

Batch size 100, concurrency 4, 20 seconds, unique events.

| Metric | Value |
| --- | ---: |
| Events sent | 81,800 |
| Accepted (`202`) | 81,800 |
| Rejected (`429`) | 0 |
| Effective acceptance rate | **4,090 events/s** |
| Batches sent | 818 |

The documented per-minute limits are counted per **batch**, not per event (see S-11), so 818 batches in 20 s (≈2,454 batches/min) stayed below the 6,000/min global counter.

### 6.2 Limiter behaviour with single-event batches

Batch size 1, concurrency 50, 55 seconds.

| Metric | Value |
| --- | ---: |
| Accepted (`202`) | 5,228 |
| Rejected (`429`) | 6,434 |
| Accepted events/s | 95.1 |

The 429s began once the per-minute batch counter passed 6,000, confirming the limiter works but is denominated in requests.

### 6.3 Persistence and consumer lag

| Measurement | Observed |
| --- | ---: |
| Direct `processEvent` (dedup + DB + correlation) | 17–48 ms/event |
| Single-event ingest → PostgreSQL end-to-end | 5.27 s |
| Consumer drain with default 5 s block, backlog present | ≈0.1 events/s |
| Consumer drain with 1 s block, backlog present | ≈0.5–0.7 events/s |
| Backlog accumulated during 20 s ingest test | ≈159,000 stream entries |

**Interpretation.** Ingestion is effectively unbounded relative to consumption: the API accepts thousands of events per second, while one processor persisted single-digit events per second when recovering pending messages. This produces a growing queue, stale dashboards and an unbounded recovery time after an incident. Root cause and remediation are in S-09. The 5.27 s end-to-end figure is the observed latency for a single event under this local configuration; it is not a target.

---

## 7. Concurrency and connection behaviour

- No HTTP errors were recorded in any HTTP scenario, including 100 concurrent keep-alive connections.
- The control API and gateway both degrade by latency rather than failure up to 100 concurrent clients on this host.
- The local Redis and PostgreSQL instances accepted sustained load without connection errors.
- No test exceeded the host's file-descriptor limits; production limits and ALB idle timeouts still need verification.

---

## 8. Capacity model (estimates, not measurements)

These are planning estimates derived from the single-host numbers. They are **not** validated production capacities.

| Component | Local measured | Production planning note |
| --- | --- | --- |
| Control API | ~680 RPS (health), ~420 RPS (docs) | Scale horizontally behind the ALB; run a production build and set a global rate limit. Expect per-task throughput to depend mainly on DB round-trips and Node CPU. |
| Gateway | ~430 RPS with full inspection | Scale with ALB target count. Benchmark with production CPU and real origins; WAF inspection is CPU-bound. |
| Redis | ~40–50k ops/s | Adequate for counters/dedup; use a multi-AZ replication group and monitor evictions/memory. |
| PostgreSQL | ~31k read TPS / ~1.7k write TPS (local) | RDS class/IOPS will dominate. Add indexes for tenant/time queries and archive old events. |
| Event processor | 20–60 events/s direct; <1/s during recovery | Must be fixed and load-tested before production. Partition by tenant/shard and bulk-insert. |

---

## 9. Recommendations

1. Re-run every scenario against a production-built control API and gateway in AWS staging, with a realistic origin and client-IP distribution.
2. Fix S-09 (dedicated connection for blocking reads, bulk persistence) and demonstrate sustained ingest ≥ peak with bounded lag.
3. Add a global API rate limit before using these numbers for capacity planning; today any client can saturate the API.
4. Establish SLOs (e.g. gateway p99 < 250 ms, API p99 < 500 ms, ingest-to-visible p95 < 30 s) and alarm on them.
5. Benchmark Redis and RDS with production instance classes and network latency; local loopback flatters both.
6. Test at 2× expected peak for at least 30 minutes, including a processor restart and a Redis failover, and record lag recovery time.

---

## 10. Reproduction commands

```bash
# Redis
redis-benchmark -h 127.0.0.1 -p 6379 -q -c 50 -n 50000 \
  -t set,get,incr,lpush,rpop,lrange -r 100000

# PostgreSQL
pgbench -h 127.0.0.1 -p 55432 -U shieldx -i -s 5 shieldx_test
pgbench -h 127.0.0.1 -p 55432 -U shieldx -S -c 10 -j 4 -T 15 shieldx_test
pgbench -h 127.0.0.1 -p 55432 -U shieldx -c 10 -j 4 -T 15 shieldx_test

# HTTP harness (10 s per concurrency level)
node /tmp/opencode/bench.js
node /tmp/opencode/bench-gateway.js
node /tmp/opencode/bench-origin.js
```

The harnesses are throwaway local scripts, not part of the repository. Recreate them or promote them into `scripts/bench/` with environment-driven targets before the staging run.
