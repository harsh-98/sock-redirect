use std::process::Command;

use anyhow::Context as _;
use clap::Parser;

#[derive(Debug, Parser)]
pub struct BuildOptions {
    /// Build in release mode
    #[clap(long)]
    release: bool,
}

#[derive(Debug, Parser)]
enum Cli {
    /// Build the eBPF program targeting bpfel-unknown-none
    BuildEbpf(BuildOptions),
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli {
        Cli::BuildEbpf(opts) => build_ebpf(opts),
    }
}

fn build_ebpf(opts: BuildOptions) -> anyhow::Result<()> {
    let mut args = vec![
        "build",
        "--package=sock-redirect-ebpf",
        "--target=bpfel-unknown-none",
        "-Z",
        "build-std=core",
    ];
    if opts.release {
        args.push("--release");
    }

    let status = Command::new("cargo")
        .args(&args)
        .status()
        .context("failed to build eBPF program")?;

    anyhow::ensure!(status.success(), "eBPF build failed");
    println!("eBPF program built successfully");
    Ok(())
}
