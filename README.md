# sock-redirect

Kernel-level socket-to-socket message redirect using eBPF **sockops** and
**sk_msg**, implemented in Rust with [Aya](https://aya-rs.dev).

When two processes on the same host communicate over TCP, every packet normally
traverses the full kernel networking stack — even though the data never leaves
the machine.  This project attaches eBPF programs that short-circuit that path,
redirecting messages directly from one socket's send buffer to the peer socket's
receive buffer inside the kernel.

```
 Normal path:    send() → TCP → IP → Netfilter → TCP → recv()
 With BPF:       send() → sk_msg redirect → recv()
```

## Project Structure

```
sock-redirect/
├── sock-redirect-ebpf/    # eBPF programs (compiled to BPF bytecode)
│   └── src/main.rs        #   sockops + sk_msg implementations
├── sock-redirect/          # Userspace loader
│   └── src/main.rs        #   Loads BPF, creates cgroup, attaches programs
├── sock-redirect-common/  # Shared types (eBPF ↔ userspace)
├── xtask/                 # Build helper (cargo xtask build-ebpf)
└── articles/
    ├── 01-ebpf-sockops-guide.md      # How the code works
    └── 02-namespace-demo-setup.md    # Hands-on demo with namespaces
```

## How It Works

| Component | Role |
|-----------|------|
| **SockHash map** | Stores `port → socket` references (weak, hash-indexed) |
| **sockops** program | Fires on `connect()`/`accept()`, adds both sockets to the map keyed by remote port |
| **sk_msg** program | Fires on `sendmsg()`, looks up peer socket by local port, redirects the message directly |

The cross-mapping trick: the sender's `local_port` equals the receiver's
`remote_port`, which is the key sockops used — so sk_msg always finds the right
peer.

## Quick Start

```bash
# 1. Build the eBPF program (needs nightly Rust + rust-src)
cargo xtask build-ebpf --release

# 2. Run the userspace loader (needs root)
sudo RUST_LOG=info cargo run --package sock-redirect --release

# 3. Move a shell into the cgroup
echo $$ > /sys/fs/cgroup/test.slice/cgroup.procs

# 4. Open a TCP connection — it will be BPF-accelerated
```

See [Article 2](articles/02-namespace-demo-setup.md) for a full hands-on demo
using network namespaces and netcat.

## Requirements

- Linux with kernel ≥ 5.7 and cgroup v2
- Rust nightly (for eBPF compilation via `bpfel-unknown-none` target)
- Root privileges (BPF program loading, cgroup management)

## Articles

- **[Article 1 — eBPF Sockops Programming Guide](articles/01-ebpf-sockops-guide.md)**
  Deep-dive into the code: SockHash vs SockMap, the sockops/sk_msg programs,
  byte order handling, the cross-mapping trick, and the userspace loader.

- **[Article 2 — Network Namespace Demo Setup](articles/02-namespace-demo-setup.md)**
  Step-by-step setup with ASCII diagrams: creating namespaces, veth pairs,
  running a server/client demo, and verifying the redirect works.

## References

- [Optimizing Local Socket Communication: Sockmap and eBPF](https://medium.com/all-things-ebpf/optimizing-local-socket-communication-sockmap-and-ebpf-0edf1a1cea3c)
- [Aya Book — Cgroup Programs](https://aya-rs.dev/book/programs/cgroup-skb.html)
- [Aya — Rust eBPF Framework](https://aya-rs.dev)
- [Kernel docs — bpf_msg_redirect_hash](https://docs.kernel.org/bpf/map_sockmap.html)
