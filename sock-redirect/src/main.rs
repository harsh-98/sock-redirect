use std::fs;
use std::path::Path;

use anyhow::Context as _;
use aya::maps::SockHash;
use aya::programs::{CgroupAttachMode, SkMsg, SockOps};
use aya::Ebpf;
use aya_log::EbpfLogger;
use clap::Parser;
use log::{info, warn};
use tokio::io::unix::AsyncFd;
use tokio::signal;
#[derive(Debug, Parser)]
struct Opt {
    /// Path to the cgroup to attach the sockops program to.
    /// Defaults to /sys/fs/cgroup/test.slice — a dedicated slice we create
    /// so that only processes explicitly moved into it are affected.
    #[clap(long, default_value = "/sys/fs/cgroup/test.slice")]
    cgroup_path: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    env_logger::init();

    // ─────────────────────────────────────────────────────────────────────────
    // Load the compiled eBPF bytecode
    // ─────────────────────────────────────────────────────────────────────────
    // The ELF binary is produced by `cargo xtask build-ebpf [--release]`.
    // include_bytes_aligned! embeds it directly into the userspace binary.

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/bpfel-unknown-none/debug/sock-redirect-ebpf"
    )))?;

    // Forward eBPF log messages (info!, warn!, …) to the userspace logger.
    match EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger = AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let cgroup_path = Path::new(&opt.cgroup_path);
    if !cgroup_path.exists() {
        fs::create_dir_all(cgroup_path).context("Failed to create cgroup directory")?;
        info!("Created cgroup at {}", opt.cgroup_path);
    }

    let sockops: &mut SockOps = ebpf
        .program_mut("sock_ops_prog")
        .expect("sockops program not found in ELF")
        .try_into()?;
    sockops.load()?;

    let cgroup_file = fs::File::open(cgroup_path).context("Failed to open cgroup directory")?;
    sockops
        .attach(cgroup_file, CgroupAttachMode::Single)
        .context("Failed to attach sockops program to cgroup")?;

    info!("sockops program attached to {}", opt.cgroup_path);

    // ─────────────────────────────────────────────────────────────────────────
    // Step 3 — Load and attach the sk_msg program to the SockHash map
    // ─────────────────────────────────────────────────────────────────────────
    //
    // sk_msg is attached to the MAP, not the cgroup.  The kernel invokes it
    // whenever sendmsg() / sendfile() is called on a socket that lives inside
    // SOCK_MAP.  This is how we intercept outgoing data and redirect it to
    // the peer socket's receive queue.

    let sock_map: SockHash<_, u32> = SockHash::try_from(
        ebpf.take_map("SOCK_MAP")
            .context("SOCK_MAP not found in ELF")?,
    )?;
    let map_fd = sock_map.fd();

    let sk_msg: &mut SkMsg = ebpf
        .program_mut("sk_msg_prog")
        .expect("sk_msg program not found in ELF")
        .try_into()?;
    sk_msg.load()?;
    sk_msg
        .attach(map_fd)
        .context("Failed to attach sk_msg program to SOCK_MAP")?;

    signal::ctrl_c().await?;
    info!("Shutting down…");

    // Cleanup — remove the cgroup if we created it.
    // This will fail silently if processes are still inside it.
    if opt.cgroup_path == "/sys/fs/cgroup/test.slice" {
        fs::remove_dir(cgroup_path).ok();
    }

    Ok(())
}
