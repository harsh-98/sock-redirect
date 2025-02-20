# Demonstrating Socket-to-Socket Redirect with Network Namespaces

This article walks through setting up an isolated test environment using Linux
network namespaces and veth pairs, then demonstrates the eBPF socket redirect
in action.  We'll see messages fly directly from one socket to another, skipping
the TCP/IP stack entirely.

> **Prerequisites**
>
> - Linux with cgroup v2 and kernel ≥ 5.7 (for SockHash + sk_msg support)
> - Root access (for namespace/cgroup/BPF operations)
> - The `sock-redirect` binary built from [Article 1](./01-ebpf-sockops-guide.md)

---

## Table of Contents

1. [Network Namespaces — Isolated Network Stacks](#1-network-namespaces)
2. [Creating the Namespaces](#2-creating-the-namespaces)
3. [Creating the veth Pair](#3-creating-the-veth-pair)
4. [Assigning IPs and Bringing Interfaces Up](#4-assigning-ips)
5. [Starting the eBPF Redirect](#5-starting-the-ebpf-redirect)
6. [Demo — Server and Client](#6-demo--server-and-client)
7. [Verifying the Redirect](#7-verifying-the-redirect)
8. [Cleanup](#8-cleanup)

---

## 1. Network Namespaces

A network namespace is a complete, isolated copy of the network stack — its own
interfaces, routing table, iptables rules, and sockets.  Processes in different
namespaces cannot see each other's network traffic by default.

```
 Namespace A                          Namespace B
┌─────────────────────┐              ┌─────────────────────┐
│                     │              │                     │
│  Own interfaces     │              │  Own interfaces     │
│  Own routing table  │              │  Own routing table  │
│  Own iptables       │              │  Own iptables       │
│  Own sockets        │              │  Own sockets        │
│                     │              │                     │
└─────────────────────┘              └─────────────────────┘

        (completely isolated — no connectivity)
```

To connect them, we use a **veth pair** — a virtual Ethernet cable with two
ends, one placed in each namespace.

---

## 2. Creating the Namespaces

```bash
# Create two namespaces
sudo ip netns add A
sudo ip netns add B
```

At this point each namespace has only a loopback interface, and it's **DOWN**:

```
 Namespace A                          Namespace B
┌─────────────────────┐              ┌─────────────────────┐
│                     │              │                     │
│   lo (DOWN)         │              │   lo (DOWN)         │
│   No other ifaces   │              │   No other ifaces   │
│                     │              │                     │
└─────────────────────┘              └─────────────────────┘
```

Bring loopback up so `localhost` works inside each namespace:

```bash
sudo ip -n A link set dev lo up
sudo ip -n B link set dev lo up
```

```
 Namespace A                          Namespace B
┌─────────────────────┐              ┌─────────────────────┐
│                     │              │                     │
│   lo (UP)           │              │   lo (UP)           │
│   127.0.0.1  ↺      │              │   127.0.0.1  ↺      │
│                     │              │                     │
└─────────────────────┘              └─────────────────────┘

     (loopback works internally, but A and B still can't talk)
```

> **Why bring lo up?** Many applications expect `localhost` / `127.0.0.1` to be
> reachable.  Without `lo` up, even internal self-connections fail.

---

## 3. Creating the veth Pair

```bash
sudo ip -n A link add name veth0 type veth peer name veth0 netns B
```

Breaking this command down:

| Fragment | Meaning |
|----------|---------|
| `ip` | The iproute2 networking utility |
| `-n A` | Execute in namespace **A** |
| `link add` | Create a new network link |
| `name veth0` | Name the local end **veth0** (in A) |
| `type veth` | Virtual Ethernet pair |
| `peer name veth0` | Name the remote end **veth0** too |
| `netns B` | Place the peer end in namespace **B** |

Both ends can share the name `veth0` because they live in different namespaces.

```
 Namespace A                          Namespace B
┌─────────────────────┐              ┌─────────────────────┐
│                     │              │                     │
│   lo (UP)           │              │   lo (UP)           │
│   127.0.0.1  ↺      │              │   127.0.0.1  ↺      │
│                     │              │                     │
│   veth0 (DOWN) ●────┼──────────────┼────● veth0 (DOWN)  │
│                     │  virtual     │                     │
└─────────────────────┘  cable       └─────────────────────┘

          (veth pair created, but still DOWN — no traffic)
```

---

## 4. Assigning IPs

```bash
# Assign IP addresses
sudo ip -n A addr add 10.0.0.1/24 dev veth0
sudo ip -n B addr add 10.0.0.2/24 dev veth0

# Bring the interfaces up
sudo ip -n A link set veth0 up
sudo ip -n B link set veth0 up
```

```
 Namespace A                          Namespace B
┌─────────────────────┐              ┌─────────────────────┐
│                     │              │                     │
│   lo (UP)           │              │   lo (UP)           │
│   127.0.0.1  ↺      │              │   127.0.0.1  ↺      │
│                     │              │                     │
│   veth0 (UP)        │              │        veth0 (UP)   │
│   10.0.0.1/24  ●════╪══════════════╪════●  10.0.0.2/24  │
│                     │              │                     │
└─────────────────────┘              └─────────────────────┘

               A can now ping 10.0.0.2  ✓
               B can now ping 10.0.0.1  ✓
```

Verify connectivity:

```bash
sudo ip netns exec A ping -c 2 10.0.0.2
```

---

## 5. Starting the eBPF Redirect

Now we bring in the BPF socket redirect from Article 1.

### 5.1 Start the userspace loader

In a dedicated terminal (as root):

```bash
# Build first (if not already built)
cargo xtask build-ebpf --release

# Run the loader — it creates test.slice and attaches both BPF programs
sudo RUST_LOG=info cargo run --package sock-redirect --release
```

You should see:

```
[INFO] Created cgroup at /sys/fs/cgroup/test.slice
[INFO] sockops program attached to /sys/fs/cgroup/test.slice
[INFO] sk_msg program attached to SOCK_MAP
[INFO] Sock redirect is active.  Press Ctrl-C to stop.
```

### 5.2 Move processes into the cgroup

Any process we want the BPF programs to observe must be inside `test.slice`.
We'll do this from inside each namespace.

```bash
# Terminal for namespace A (server)
sudo ip netns exec A bash
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs

# Terminal for namespace B (client)
sudo ip netns exec B bash
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs
```

```
 ┌─────────────────────────────────────────────────────┐
 │                    Kernel                            │
 │                                                     │
 │  /sys/fs/cgroup/test.slice                          │
 │  ┌───────────────────────────────────────────────┐  │
 │  │  sockops program watching this cgroup         │  │
 │  │                                               │  │
 │  │  ┌─────────────┐       ┌──────────────┐      │  │
 │  │  │  bash (ns A) │       │  bash (ns B)  │      │  │
 │  │  │  + children  │       │  + children   │      │  │
 │  │  └─────────────┘       └──────────────┘      │  │
 │  └───────────────────────────────────────────────┘  │
 │                                                     │
 │  SOCK_MAP  ← sk_msg program attached               │
 └─────────────────────────────────────────────────────┘
```

---

## 6. Demo — Server and Client

### 6.1 Start a TCP server in namespace A

```bash
# In the namespace A terminal (already in cgroup)
nc -l -p 8080
```

This starts a netcat listener on port 8080 inside namespace A.

### 6.2 Connect from namespace B

```bash
# In the namespace B terminal (already in cgroup)
nc 10.0.0.1 8080
```

This connects to the server in namespace A.

### 6.3 Send messages

Type in either terminal — messages appear in the other:

```
 Namespace A (server)            Namespace B (client)
 ┌──────────────────┐           ┌──────────────────┐
 │ $ nc -l -p 8080  │           │ $ nc 10.0.0.1    │
 │                  │           │        8080       │
 │                  │  ◄─────── │ hello from B      │
 │ hello from B     │           │                  │
 │ hello from A     │  ───────► │                  │
 │                  │           │ hello from A      │
 └──────────────────┘           └──────────────────┘
```

### What's happening under the hood

```
 Client (ns B, port 54321)                Server (ns A, port 8080)
 ┌───────────────────┐                   ┌───────────────────┐
 │                   │                   │                   │
 │  nc sends "hello" │                   │  nc recv "hello"  │
 │       │           │                   │       ▲           │
 │       ▼           │                   │       │           │
 │   ┌────────┐      │                   │   ┌───┴────┐      │
 │   │ socket │      │   sk_msg fires    │   │ socket │      │
 │   │ :54321 ├──────┼──────────────────►┼───┤ :8080  │      │
 │   └────────┘      │   redirect_msg()  │   └────────┘      │
 │                   │   BPF_F_INGRESS   │                   │
 │                   │                   │   delivered to     │
 │                   │   NO TCP/IP stack │   recv queue       │
 │                   │   traversal!      │   directly!        │
 └───────────────────┘                   └───────────────────┘
```

The message goes directly from the client's socket to the server's socket
receive buffer.  The TCP/IP stack, netfilter, checksumming — all bypassed.

---

## 7. Verifying the Redirect

### Check BPF log output

If you started the loader with `RUST_LOG=info`, you'll see lines like:

```
[INFO] sockops: established, adding remote_port=8080 to map
[INFO] sockops: established, adding remote_port=54321 to map
[INFO] sk_msg: redirecting from local_port=54321
[INFO] sk_msg: redirecting from local_port=8080
```

### Check the SockHash map contents

```bash
# See the map entries (requires bpftool)
sudo bpftool map dump name SOCK_MAP
```

### Trace BPF events

```bash
# Watch bpf_printk output in real-time
sudo cat /sys/kernel/debug/tracing/trace_pipe
```

---

## 8. Cleanup

```bash
# Stop the sock-redirect loader (Ctrl-C in its terminal)

# Delete the namespaces (also destroys the veth pair)
sudo ip netns del A
sudo ip netns del B

# Remove the cgroup (if not already cleaned up)
sudo rmdir /sys/fs/cgroup/test.slice 2>/dev/null
```

Deleting a namespace automatically destroys all interfaces that have one end
inside it — so the veth pair is cleaned up when you delete either namespace.

---

## Quick Reference — All Commands

```bash
# ── Namespace and network setup ──────────────────────────
sudo ip netns add A
sudo ip netns add B

sudo ip -n A link set dev lo up
sudo ip -n B link set dev lo up

sudo ip -n A link add name veth0 type veth peer name veth0 netns B

sudo ip -n A addr add 10.0.0.1/24 dev veth0
sudo ip -n B addr add 10.0.0.2/24 dev veth0

sudo ip -n A link set veth0 up
sudo ip -n B link set veth0 up

# ── BPF loader ───────────────────────────────────────────
cargo xtask build-ebpf --release
sudo RUST_LOG=info cargo run --package sock-redirect --release

# ── Move shells into cgroup ──────────────────────────────
# (in namespace A terminal)
sudo ip netns exec A bash
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs

# (in namespace B terminal)
sudo ip netns exec B bash
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs

# ── Run the demo ─────────────────────────────────────────
# Namespace A:
nc -l -p 8080

# Namespace B:
nc 10.0.0.1 8080

# ── Cleanup ──────────────────────────────────────────────
sudo ip netns del A
sudo ip netns del B
sudo rmdir /sys/fs/cgroup/test.slice 2>/dev/null
```
