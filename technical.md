# Technical notes

## Issue 1: packets dropped instead of waiting when the tunnel's internal queue is full

**Status:** Will not fix at the moment

**Affects:** the wireguard tunnel type, on the side that sends the data (this client for uploads, the server for downloads).

### What happens

Inside the tunnel, a userspace TCP stack (gVisor) hands its packets to WireGuard through a queue of 512 packets (`queue.Write` in `tailscale.com/wgengine/netstack/link_endpoint.go`). When TCP produces packets faster than WireGuard can encrypt and send them, the queue fills and the extra packets are dropped. TCP notices a round trip later, sends them again, and slows down as if the network were congested.

Coder described the alternative in "How We Improved the Performance of a Userspace TCP Stack in Go by 5X" (https://coder.com/blog/delivering-5x-faster-throughput-in-coder-2-12-0): make a full queue wait for room. Nothing is lost and TCP does not slow down.

### History upstream

- 2025-02-07: Tailscale adopted the wait (commit `4903d6c80b`, "block link writes when full rather than drop", crediting Coder).
- 2026-10-13: Tailscale removed it (commit `3c0508fa28`, "avoid deadlocks on full outbound queues"). Waiting could freeze the tunnel: the code that empties the queue could itself be waiting on it, and closing could hang (tailscale/tailscale#21631, #21638).
- Checked on 2026-11-29: the version this project builds with (`tailscale.com v1.105.0-pre.0.20261118173401-6a92f86aceb2`), release v1.106.1 and the main branch all drop.

The two other optimisations of the article are in this project's build: larger TCP buffers (receive 1 MiB growing to 8 MiB, send 1 MiB growing to 6 MiB) and HyStart (gVisor, active with CUBIC).

### When it matters

Only when the sending machine encrypts more slowly than its line can carry, and the round trip is long. Measured on 2026-11-29 on a Mac (amd64, 12 cores) through an emulated path, 20 s per direction, in Mbit/s, upload / download:

| Path | Drop (this build) | Wait |
|---|---|---|
| 10 ms round trip, line faster than the Mac (~430 max) | 389 / 381 | 386 / 394 |
| 30 ms, same | 223 / 160 | 430 / 412 |
| 60 ms, same | 137 / 117 | 403 / 396 |
| 60 ms, 300 Mbit/s line | 214 / 247 | 256 / 256 |
| 60 ms, 100 Mbit/s line | 85 / 78 | 80 / 79 |
| 50 Mbit/s line, 20 or 60 ms | 45 / 45 | (no drops, queue never fills) |

So it costs something with a line over roughly 100 Mbit/s, the sender's CPU as the bottleneck, and a round trip of 30 ms or more.

On Linux the queue should rarely fill: there one slot can hold up to 64 KB (GSO). This was read in the code, not measured. macOS has no GSO, and Windows was not checked.

### Impact today

Measured on 2026-11-29 between a Mac in Montréal and the server in Lille (round trip about 110 to 120 ms), over the server's public address:

- Uploads: 45 Mbit/s for one connection, 47 Mbit/s for four, **0 packets dropped** at the client's queue. The Mac's line uploads 51 to 52 Mbit/s outside the tunnel, so the line is the limit.
- Downloads: about 200 Mbit/s steady for one connection, with no losses inside the tunnel after start-up. The limit there is the client's receive window (4 MB).

### Why it is not fixed

- No upstream version waits any more, and pinning an older one would bring back the freeze.
- The queue lives inside the dependency. This project's code cannot reach it without depending on the dependency's internals.

### When to look again

- After updating the tunnel library: read `queue.Write` in `wgengine/netstack/link_endpoint.go` again.
- When a client sends from a line much faster than about 100 Mbit/s over a round trip of 30 ms or more, for example uploads from gigabit fibre to the Lille server. The 60 ms row above suggests such uploads would stay well below the line speed.
