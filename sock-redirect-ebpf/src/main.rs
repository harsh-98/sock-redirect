#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::BPF_ANY,
    macros::{map, sk_msg, sock_ops},
    maps::SockHash,
    programs::{SkMsgContext, SockOpsContext},
};
use aya_log_ebpf::info;

// ── Constants ────────────────────────────────────────────────────────────────

/// Deliver the redirected message into the peer socket's *receive* queue.
const BPF_F_INGRESS: u64 = 1;

/// Socket verdict — let the packet / message continue.
const SK_PASS: u32 = 1;

/// An active (client-side) TCP connection has been established via connect().
const BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB: u32 = 4;

/// A passive (server-side) TCP connection has been accepted via accept().
const BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB: u32 = 5;

// ── SockHash Map ─────────────────────────────────────────────────────────────
//
// We use SockHash rather than SockMap because:
//   • SockMap is array-indexed — the key is a plain u32 *index* into a
//     fixed-size array, which forces you to invent an index scheme.
//   • SockHash is hash-indexed — the key can be any fixed-size type,
//     so we can look up sockets directly by port number.
//
// The map stores *weak* references to sockets.  If a socket closes its
// entry becomes stale; lookups for it will simply fail.

#[map]
static SOCK_MAP: SockHash<u32> = SockHash::with_max_entries(65535, 0);

// ═════════════════════════════════════════════════════════════════════════════
// Program 1  —  sockops
// ═════════════════════════════════════════════════════════════════════════════
//
// Attached to a cgroup.  The kernel invokes it on socket lifecycle events
// (connection established, retransmit timeout, …) for every socket belonging
// to a process inside that cgroup.
//
// On both active (connect) and passive (accept) connection establishment we
// insert the socket into SOCK_MAP keyed by the **remote** port.
//
// Why the remote port?
//
//   Client:54321  ◄═══════►  Server:8080
//
//   ACTIVE_ESTABLISHED  on client → remote_port = 8080
//     ⇒ sock_map[8080]  = client_socket
//
//   PASSIVE_ESTABLISHED on server → remote_port = 54321
//     ⇒ sock_map[54321] = server_socket
//
// The peer's local_port is our remote_port, which is exactly what sk_msg
// will use for its lookup — producing the correct cross-mapping.

#[sock_ops]
pub fn sock_ops_prog(ctx: SockOpsContext) -> u32 {
    match try_sock_ops(&ctx) {
        Ok(ret) => ret,
        Err(_) => SK_PASS,
    }
}

fn try_sock_ops(ctx: &SockOpsContext) -> Result<u32, i64> {
    // The `op` field tells us which socket event triggered this invocation.
    let op = unsafe { (*ctx.ops).op };

    match op {
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB | BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB => {
            // remote_port is stored in **network byte order** in bpf_sock_ops,
            // while local_port is always in host byte order.
            // Convert so both sides of the cross-map use the same representation.
            let remote_port = u32::from_be(unsafe { (*ctx.ops).remote_port });

            info!(ctx, "sockops: established, adding remote_port={} to map", remote_port);

            // Insert (or update) the socket into the hash map.
            // BPF_ANY = create a new entry or overwrite an existing one.
            SOCK_MAP
                .update(&remote_port, ctx.ops, BPF_ANY as u64)
                .map_err(|e| e)?;
        }
        _ => {}
    }

    Ok(SK_PASS)
}

// ═════════════════════════════════════════════════════════════════════════════
// Program 2  —  sk_msg
// ═════════════════════════════════════════════════════════════════════════════
//
// Attached to SOCK_MAP (not the cgroup).  The kernel invokes it whenever
// sendmsg() or sendfile() is called on any socket that is present in the map.
//
// It looks up the peer socket by the sender's local_port (which equals the
// receiver's remote_port stored by sockops) and redirects the message
// directly into the peer's receive queue — bypassing the entire TCP/IP
// stack.  This is the kernel-level short-circuit that makes SockHash fast.

#[sk_msg]
pub fn sk_msg_prog(ctx: SkMsgContext) -> u32 {
    match try_sk_msg(&ctx) {
        Ok(ret) => ret,
        Err(_) => SK_PASS, // on error fall back to normal TCP/IP path
    }
}

fn try_sk_msg(ctx: &SkMsgContext) -> Result<u32, i64> {
    // local_port in sk_msg_md is already in host byte order.
    //
    // Cross-mapping example:
    //   Client sends → local_port = 54321 → sock_map[54321] → server_socket  ✓
    //   Server sends → local_port = 8080  → sock_map[8080]  → client_socket  ✓
    let local_port = unsafe { (*ctx.msg).local_port };

    info!(ctx, "sk_msg: redirecting from local_port={}", local_port);

    // BPF_F_INGRESS = deliver into the target socket's receive queue.
    SOCK_MAP
        .redirect_msg(ctx, &local_port, BPF_F_INGRESS)
        .map_err(|e| e)?;

    Ok(SK_PASS)
}

// ── Panic handler (required in no_std) ───────────────────────────────────────

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
