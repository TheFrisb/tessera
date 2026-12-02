//! The kernel side of Tessera: eBPF programs attached to Linux Security Module hooks.
//!
//! One file per hook. This file holds what the hooks share: the maps, and the values the loader
//! fills in before the programs are verified.
//!
//! Rules every hook follows:
//!
//! 1. The first thing a hook does is look up the current cgroup in [`MANAGED`]. If it is not there,
//!    the process is none of our business and the hook returns 0.
//! 2. No panics, no allocation, no unbounded loops, and next to no stack: large buffers live in
//!    [`SCRATCH`].

#![no_std]
#![no_main]

mod file_open;

use aya_ebpf::{
    Global,
    macros::map,
    maps::{HashMap, PerCpuArray, RingBuf},
};
use tessera_common::{EVENT_PATH_LEN, Event, MAX_MANAGED_CGROUPS};

/// Size of the buffer a path is resolved into: the kernel's `PATH_MAX`.
const PATH_BUF_LEN: usize = 4096;

/// Size of the event ring buffer in bytes. Must be a power of two and a multiple of the page size.
const EVENTS_BYTES: u32 = 1 << 20;

/// Per-CPU working memory for one hook invocation.
///
/// The kernel helper that resolves a path needs room for the longest possible path, but an
/// [`Event`] carries only the first [`EVENT_PATH_LEN`] bytes. `Event::path` is the last field of
/// the event and `path_overflow` follows it directly, so the two together form one contiguous
/// [`PATH_BUF_LEN`]-byte buffer. The path is resolved into that buffer, and the event is then
/// sent as it is, without copying.
#[repr(C)]
struct Scratch {
    event: Event,
    path_overflow: [u8; PATH_BUF_LEN - EVENT_PATH_LEN],
}

/// The cgroups this harness manages, by cgroup id. Every hook ignores processes in any other
/// cgroup. Written by the harness only.
#[map]
static MANAGED: HashMap<u64, u8> = HashMap::with_max_entries(MAX_MANAGED_CGROUPS, 0);

/// Working memory, one [`Scratch`] per CPU. Far too large for the 512-byte eBPF stack.
#[map]
static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

/// Events for the harness to read.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_BYTES, 0);

/// Byte offset of `f_path` inside the kernel's `struct file`.
///
/// Rust cannot emit CO-RE relocations, so the harness reads this offset from the running kernel's
/// type information and writes it here before the program is loaded. The kernel then freezes the
/// read-only data, which lets the verifier treat the value as a constant.
#[unsafe(no_mangle)]
static FILE_F_PATH_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `f_flags` inside the kernel's `struct file`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static FILE_F_FLAGS_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `mnt` inside the kernel's `struct path`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static PATH_MNT_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of the embedded `mnt` inside the kernel's `struct mount`. See
/// [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static MOUNT_MNT_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `mnt_ns` inside the kernel's `struct mount`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static MOUNT_MNT_NS_OFFSET: Global<u64> = Global::new(0);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // Never reached: the verifier rejects any program that could get here.
    loop {}
}

/// LSM programs must carry a GPL-compatible licence, or the kernel refuses to load them.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
