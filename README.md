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

## How It Works

| Component           | Role                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------- |
| **SockHash map**    | Stores `port → socket` references (weak, hash-indexed)                                   |
| **sockops** program | Fires on `connect()`/`accept()`, adds both sockets to the map keyed by remote port       |
| **sk_msg** program  | Fires on `sendmsg()`, looks up peer socket by local port, redirects the message directly |

The cross-mapping trick: the sender's `local_port` equals the receiver's
`remote_port`, which is the key sockops used — so sk_msg always finds the right
peer.



## References

- [Optimizing Local Socket Communication: Sockmap and eBPF](https://medium.com/all-things-ebpf/optimizing-local-socket-communication-sockmap-and-ebpf-0edf1a1cea3c)
- [Aya Book — Cgroup Programs](https://aya-rs.dev/book/programs/cgroup-skb.html)
- [Aya — Rust eBPF Framework](https://aya-rs.dev)
- [Kernel docs — bpf_msg_redirect_hash](https://docs.kernel.org/bpf/map_sockmap.html)
