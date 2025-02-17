# Optimizing Local Socket Communication with eBPF SockHash and Aya-rs

When two processes on the same host communicate over TCP — think a web server
talking to a local database, or a sidecar proxy sitting in front of a service —
every message takes a round-trip through the full TCP/IP stack, even though the
data never leaves the machine.  This article shows how to use **eBPF sockops**
and **sk_msg** programs to short-circuit that path, redirecting messages
directly from one socket to another inside the kernel.

We implement everything in Rust using [Aya](https://aya-rs.dev), following the
project structure from the Aya book.

> **References**
>
> - [Optimizing Local Socket Communication: Sockmap and eBPF](https://medium.com/all-things-ebpf/optimizing-local-socket-communication-sockmap-and-ebpf-0edf1a1cea3c)
> - [Aya Book — Cgroup Programs](https://aya-rs.dev/book/programs/cgroup-skb.html)

---

## Table of Contents

1. [The Problem — Why the Normal Path is Slow](#1-the-problem)
2. [The Solution — Kernel-level Socket Redirect](#2-the-solution)
3. [SockHash vs SockMap](#3-sockhash-vs-sockmap)
4. [The eBPF Programs](#4-the-ebpf-programs)
   - [sockops — Populating the Map](#41-sockops--populating-the-map)
   - [sk_msg — Redirecting Messages](#42-sk_msg--redirecting-messages)
   - [The Cross-Mapping Trick](#43-the-cross-mapping-trick)
5. [The Userspace Loader](#5-the-userspace-loader)
6. [Building and Running](#6-building-and-running)
7. [How It All Fits Together](#7-how-it-all-fits-together)

---

## 1. The Problem

Even on loopback, a `send()` → `recv()` between two local sockets goes through:

```
 App A                                          App B
 send()                                         recv()
   │                                              ▲
   ▼                                              │
 TCP layer  →  IP layer  →  Netfilter  →  TCP layer  →  Socket buffer
   │                                              │
   └──────── full kernel network stack ───────────┘
```

Every packet is allocated, checksummed, passed through netfilter hooks, queued,
and finally delivered.  For local traffic this work is pure overhead — the data
never touches a NIC.

---

## 2. The Solution

With eBPF we can attach a program that intercepts messages *before* they enter
the TCP/IP stack and delivers them straight to the destination socket:

```
 App A                                          App B
 send()                                         recv()
   │                                              ▲
   ▼                                              │
 Socket  ──►  BPF sk_msg  ──►  Socket buffer ────┘
              redirect!

   (TCP/IP stack is completely bypassed)
```

This requires two eBPF programs working together:

| Program | Type | Attached to | Purpose |
|---------|------|------------|---------|
| `sock_ops_prog` | `BPF_PROG_TYPE_SOCK_OPS` | cgroup | Watches connection events, adds sockets to the map |
| `sk_msg_prog` | `BPF_PROG_TYPE_SK_MSG` | SockHash map | Intercepts `sendmsg()`, redirects to peer socket |

---

## 3. SockHash vs SockMap

The kernel offers two map types for holding socket references:

| | `BPF_MAP_TYPE_SOCKMAP` | `BPF_MAP_TYPE_SOCKHASH` |
|---|---|---|
| **Key type** | `u32` index (array-style) | Any fixed-size type |
| **Lookup** | `O(1)` array index | `O(1)` hash lookup |
| **Use case** | When you have a small, known set of sockets | When you want to look up by port, IP tuple, etc. |

We use **SockHash** because we want to look up sockets by their port number
directly, without maintaining a separate index.

```rust
// SockHash: port number → socket reference
#[map]
static SOCK_MAP: SockHash<u32> = SockHash::with_max_entries(65535, 0);
```

The map holds **weak references** — it does not keep sockets alive.  If a socket
closes, its entry becomes stale and lookups return an error.

---

## 4. The eBPF Programs

Both programs live in `sock-redirect-ebpf/src/main.rs`.

### 4.1 sockops — Populating the Map

The `#[sock_ops]` program is attached to a cgroup and fires on socket lifecycle
events for every socket belonging to a process in that cgroup.

```rust
#[sock_ops]
pub fn sock_ops_prog(ctx: SockOpsContext) -> u32 {
    match try_sock_ops(&ctx) {
        Ok(ret) => ret,
        Err(_) => SK_PASS,
    }
}

fn try_sock_ops(ctx: &SockOpsContext) -> Result<u32, i64> {
    let op = unsafe { (*ctx.ops).op };

    match op {
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB | BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB => {
            // remote_port is in network byte order → convert to host order
            let remote_port = u32::from_be(unsafe { (*ctx.ops).remote_port });

            SOCK_MAP
                .update(&remote_port, ctx.ops, BPF_ANY as u64)
                .map_err(|e| e)?;
        }
        _ => {}
    }

    Ok(SK_PASS)
}
```

We care about two operation types:

| Callback | Meaning |
|----------|---------|
| `ACTIVE_ESTABLISHED` | A `connect()` call completed — client side |
| `PASSIVE_ESTABLISHED` | An `accept()` returned — server side |

On both events we insert the socket into `SOCK_MAP` keyed by the **remote port**.

> **Byte order detail:** `bpf_sock_ops.remote_port` is stored in **network byte
> order** (big-endian), while `local_port` is in host byte order.  We convert
> with `u32::from_be()` so both sides of the cross-map use the same
> representation.

### 4.2 sk_msg — Redirecting Messages

The `#[sk_msg]` program is attached to `SOCK_MAP` and fires whenever
`sendmsg()` or `sendfile()` is called on a socket that lives in the map.

```rust
#[sk_msg]
pub fn sk_msg_prog(ctx: SkMsgContext) -> u32 {
    match try_sk_msg(&ctx) {
        Ok(ret) => ret,
        Err(_) => SK_PASS,
    }
}

fn try_sk_msg(ctx: &SkMsgContext) -> Result<u32, i64> {
    let local_port = unsafe { (*ctx.msg).local_port };

    SOCK_MAP
        .redirect_msg(ctx, &local_port, BPF_F_INGRESS)
        .map_err(|e| e)?;

    Ok(SK_PASS)
}
```

- `local_port` on the **sender** side equals the `remote_port` that sockops
  used as the key when storing the **receiver's** socket.
- `BPF_F_INGRESS` delivers the message into the target socket's receive queue.
- On error (socket not found) we return `SK_PASS` to fall back to the normal
  TCP/IP path — the connection still works, just without the optimization.

### 4.3 The Cross-Mapping Trick

This is the key insight that makes the whole scheme work:

```
Connection:  Client:54321 ◄═══════► Server:8080

sockops fires TWICE and stores by remote_port:

  ACTIVE_ESTABLISHED (client side):
    remote_port = 8080  → sock_map[8080]  = client_socket

  PASSIVE_ESTABLISHED (server side):
    remote_port = 54321 → sock_map[54321] = server_socket

sk_msg looks up by local_port:

  Client sends → local_port = 54321 → sock_map[54321] → server_socket ✓
  Server sends → local_port = 8080  → sock_map[8080]  → client_socket ✓
```

The sender's `local_port` always matches the receiver's entry in the map,
because `local_port(sender) == remote_port(receiver)`.

---

## 5. The Userspace Loader

The userspace program (`sock-redirect/src/main.rs`) does three things:

### 5.1 Create a cgroup

```rust
let cgroup_path = Path::new("/sys/fs/cgroup/test.slice");
if !cgroup_path.exists() {
    fs::create_dir_all(cgroup_path)?;
}
```

We create a dedicated cgroup (`test.slice`) so the BPF programs only affect
processes we explicitly move into it.

### 5.2 Attach sockops to the cgroup

```rust
let sockops: &mut SockOps = ebpf
    .program_mut("sock_ops_prog")
    .unwrap()
    .try_into()?;
sockops.load()?;

let cgroup_file = fs::File::open(cgroup_path)?;
sockops.attach(cgroup_file, CgroupAttachMode::Single)?;
```

`CgroupAttachMode::Single` means:
- Only one sockops program at this level — ours replaces any existing one.
- Child cgroups can override with their own program.
- Use `Multi` if you need to stack programs.

### 5.3 Attach sk_msg to the map

```rust
let sock_map: SockHash<_, u32> = SockHash::try_from(
    ebpf.take_map("SOCK_MAP")?,
)?;
let map_fd = sock_map.fd().try_clone()?;

let sk_msg: &mut SkMsg = ebpf
    .program_mut("sk_msg_prog")
    .unwrap()
    .try_into()?;
sk_msg.load()?;
sk_msg.attach(map_fd)?;
```

Note that sk_msg is attached to the **map**, not the cgroup.  The kernel invokes
it whenever `sendmsg()`/`sendfile()` is called on a socket inside `SOCK_MAP`.

---

## 6. Building and Running

```bash
# 1. Build the eBPF program (requires nightly + rust-src)
cargo xtask build-ebpf --release

# 2. Build and run the userspace loader (requires root for BPF + cgroup)
RUST_LOG=info cargo run --package sock-redirect --release

# 3. In another terminal, move your shell into the cgroup
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs

# 4. Any TCP connection from this shell will now be BPF-accelerated
# (see Article 2 for a full demo with netcat)
```

---

## 7. How It All Fits Together

```
                    ┌──────────────────────────────┐
                    │        Userspace Loader       │
                    │     (sock-redirect binary)    │
                    │                              │
                    │  1. Load eBPF ELF            │
                    │  2. Create test.slice cgroup  │
                    │  3. Attach sockops → cgroup   │
                    │  4. Attach sk_msg  → SOCK_MAP │
                    └──────────────┬───────────────┘
                                   │ loads
                    ┌──────────────▼───────────────┐
                    │           Kernel              │
                    │                              │
                    │  ┌────────────────────────┐  │
                    │  │  test.slice cgroup     │  │
                    │  │  sockops attached      │  │
                    │  │                        │  │
                    │  │  Process A  Process B  │  │
                    │  └────────┬───────────────┘  │
                    │           │                   │
                    │  ┌────────▼───────────────┐  │
                    │  │  SOCK_MAP (SockHash)   │  │
                    │  │  sk_msg attached       │  │
                    │  │                        │  │
                    │  │  port → socket_ref     │  │
                    │  │  port → socket_ref     │  │
                    │  └────────────────────────┘  │
                    │                              │
                    │  On send():                  │
                    │    sk_msg fires              │
                    │    → redirect_msg()          │
                    │    → data lands in peer's    │
                    │      recv buffer directly    │
                    │                              │
                    └──────────────────────────────┘
```

The beauty of this approach is that it's **transparent** — applications don't
need any code changes.  They use normal `send()`/`recv()` and the kernel handles
the shortcut behind the scenes.
