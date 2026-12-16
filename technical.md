# Technical notes

## Issue 1: packets dropped instead of waiting when the tunnel's internal queue is full

**Status:** Will not fix at the moment

**Affects:** the wireguard tunnel type, on the side that sends the data (this client for uploads, the server for downloads). Downloads meet a second limit, on the side that receives: see **The limit on downloads**.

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
- Downloads: about 200 Mbit/s steady for one connection, with no losses inside the tunnel after start-up. The limit there is the client's receive window (see **The limit on downloads**).

### The limit on downloads: the receive window

The server sends the downloads. On Linux its queue should rarely fill, and what holds a download back is a limit on the side that receives.

That side tells the sender how much it may have on the way: at most 4 MiB, half of a receive buffer that grows to 8 MiB (`tcpRXBufMaxSize` in `tailscale.com/wgengine/netstack/netstack_tcpbuf_default.go`; gVisor announces half of its buffer). One connection therefore carries at most 4 MiB per round trip, however fast the line. In Mbit/s, that is about 33,500 divided by the round trip in ms.

Measured with the Lille server, at 110 to 120 ms: about 200 Mbit/s for one download, where that rule gives 280 to 305, and 297 Mbit/s for four at once.

- Each connection has its own window, so several at once carry more.
- Uploads have the same limit, with the server's window, on every system. From a client that is not on Linux they meet the queue first.
- The window belongs to the tunnel's own TCP, inside the program, and no setting of the system reaches it. `net.core.rmem_max` and `net.core.wmem_max` are for the UDP sockets that carry the encrypted packets (README, **Socket Buffers**), which only count from about 1 Gbit/s.

### Measuring the round trip

The round trip that counts is the one between the user's machine and the host that the server runs on (the bastion), with the tunnel on its direct path: the client then prints `Path to the server: direct`. Through a relay the speed is the relay's, whatever the round trip: 22 Mbit/s through a public one on 2026-11-29.

From the user's machine, or from another one on the same network:

```
ping -c 10 <public address of the bastion>
```

The last line gives the average. On Windows the command is `ping -n 10`.

A bastion whose firewall lets no ping in gives no answer. There are two other ways then:

- From the same machine, `traceroute -n <public address of the bastion>` (`tracert -d` on Windows, `tracepath -n` on a Linux without `traceroute`). The routers on the way answer where the bastion does not. The last line that shows a time is a router next to the bastion; the lines after it show no time, and Ctrl-C ends the command.
- On the bastion, when the user's machine has an ssh connection to it: `ss -ti 'sport = :22'`, with the port that sshd listens on. Each connection has two lines: the first holds the address it comes from, the second `minrtt:`, the shortest round trip that the system has seen on it, in ms. The `rtt:` beside it runs high on a connection that is idle.

Checked on 2026-12-08 against a host that answers no ping: `minrtt` gave 75 to 78 ms, the last router of `traceroute` 78 to 83 ms.

### What to do, by round trip

The middle column is the rule above, calculated. The line speeds in the last column are a third below it, taken at the far end of each row: the one real measurement came out a third below.

| Round trip | One connection, at most | Recommendation |
|---|---|---|
| up to 30 ms | over 1.1 Gbit/s | Nothing to do: the line or the processor is the limit. |
| 30 to 60 ms | 1.1 Gbit/s to 560 Mbit/s | Nothing to do on a line up to about 350 Mbit/s. On a faster one, split large transfers over several connections. |
| 60 to 100 ms | 560 to 335 Mbit/s | The same, from a line of about 200 Mbit/s. |
| 100 to 150 ms | 335 to 225 Mbit/s | The same, from about 150 Mbit/s. |
| 150 to 250 ms | 225 to 135 Mbit/s | The same, from about 90 Mbit/s. If most users are this far and cannot split their transfers, ask the authors of the tunnel library for a setting (**Why it is not fixed**). |

The line is the slower of the two: the user's, or the server's.

Several connections are a matter for the program that transfers, not for the tunnel: the parallel jobs of `pg_dump` and `pg_restore` (`--jobs`), a download in several parts.

For uploads from a client that is not on Linux, the queue comes before this table: from 30 ms, on a line over about 100 Mbit/s (**When it matters**, not measured beyond 60 ms).

### Why it is not fixed

- No upstream version waits any more, and pinning an older one would bring back the freeze.
- The queue lives inside the dependency. This project's code cannot reach it without depending on the dependency's internals.
- The receive window is the same case. Its maximum is a constant of the dependency, and nothing sets it: no environment variable, no option of the tunnel library. The dependency can change it on a running stack (`SetTransportProtocolOption`), but the tunnel library keeps its stack to itself.
- A larger window on the client alone would gain one half at most. The server keeps at most 6 MiB per connection waiting to be acknowledged (`tcpTXBufMaxSize`, in the same file), so both ends would have to change. Read in the code, not measured.

### When to look again

- After updating the tunnel library: read `queue.Write` in `wgengine/netstack/link_endpoint.go` again, and the two maximums in `wgengine/netstack/netstack_tcpbuf_default.go`. See also whether the library has an option for them by then.
- When a client sends from a line much faster than about 100 Mbit/s over a round trip of 30 ms or more, for example uploads from gigabit fibre to the Lille server. The 60 ms row above suggests such uploads would stay well below the line speed.
- When most users are beyond 100 ms, on lines faster than the table names, with transfers that cannot be split.
