#![no_std]

// Shared types between eBPF and userspace programs.
//
// Currently the SockHash map uses u32 (port number) as the key.
// If you need a more complex key (e.g., a 4-tuple of src_ip, dst_ip,
// src_port, dst_port), define it here so both sides agree on the layout.
