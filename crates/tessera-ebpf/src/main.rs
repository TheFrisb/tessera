//! The kernel side of Tessera: eBPF programs attached to Linux Security Module hooks.
//!
//! One file per hook, except where hooks differ in little: the `path_*` hooks share `paths`,
//! and the two socket hooks share `sockets`. This file holds the maps and the values the loader
//! fills in before the programs are verified; `shared` holds the code every hook uses, and `lookup`
//! the judging of an operation by the path of its object.
//!
//! Rules every hook follows:
//!
//! 1. The first thing a hook does is look up the current cgroup in [`MANAGED`]. If it is not there,
//!    the process is none of our business and the hook returns 0. `shared::Subject::current` is
//!    that lookup.
//! 2. No panics, no allocation, no unbounded loops, and next to no stack: large buffers live in
//!    [`SCRATCH`].

#![no_std]
#![no_main]

mod bpf;
mod file_open;
mod lookup;
mod paths;
mod ptrace_access_check;
mod shared;
mod sockets;
mod userns_create;

use aya_ebpf::{
    Global,
    macros::map,
    maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf},
};
use tessera_common::{
    CapEntry, Event, MAX_MANAGED_CGROUPS, MAX_NET_CAPS, MAX_PATH_CAPS, NetKey, PATH_CAP_KEY_LEN,
};

/// Size of the buffer a path is resolved into: the kernel's `PATH_MAX`.
const PATH_BUF_LEN: usize = 4096;

/// Most hook invocations that can be in progress at once: running, or interrupted half way. Each
/// costs one [`Scratch`] of kernel memory, reserved up front. One more than this fails closed.
const MAX_INVOCATIONS: u32 = 256;

/// Size of the event ring buffer in bytes. Must be a power of two and a multiple of the page size.
const EVENTS_BYTES: u32 = 1 << 20;

/// The fixed part of a `PATH_CAPS` key. The path bytes follow it directly.
#[repr(C)]
struct PathKeyHead {
    /// How many bits of what follows are significant.
    prefix_bits: u32,
    /// The cgroup id, as bytes, because nothing aligns it to eight here.
    cgroup_id: [u8; 8],
}

/// Working memory for one hook invocation.
///
/// `key` and the first bytes of `path` together are exactly the key the `PATH_CAPS` map expects:
/// a bit count, then the cgroup id, then the path. The kernel helper resolves the path straight
/// into `path`, so a lookup needs no copying at all. The buffer is larger than the key because
/// the helper needs room for the longest path the kernel can produce.
#[repr(C)]
struct Scratch {
    /// Explicit padding, so that `event` is aligned. Always zero.
    reserved: u32,
    key: PathKeyHead,
    path: [u8; PATH_BUF_LEN],
    /// Staging area for an event. Too large for the stack.
    event: Event,
}

/// The cgroups this harness manages, by cgroup id, each with its `tessera_common::managed` flags.
/// Every hook ignores processes in any other cgroup. Written by the harness only.
#[map]
static MANAGED: HashMap<u64, u8> = HashMap::with_max_entries(MAX_MANAGED_CGROUPS, 0);

/// What each managed cgroup may do to which paths.
///
/// A longest-prefix-match trie. The key is the cgroup id followed by a path pattern; a lookup
/// with the cgroup id and a resolved path returns the entry with the longest pattern that the
/// path starts with. Written by the harness only.
#[map]
static PATH_CAPS: LpmTrie<[u8; PATH_CAP_KEY_LEN], CapEntry> =
    LpmTrie::with_max_entries(MAX_PATH_CAPS, 0);

/// Which IPv4 endpoints each managed cgroup may connect to. An entry with port zero covers every
/// port of its address. Written by the harness only.
#[map]
static NET_CAPS: HashMap<NetKey, CapEntry> = HashMap::with_max_entries(MAX_NET_CAPS, 0);

/// One entry of `tessera_common::settings` bits. All clear, the initial state, is audit mode.
#[map]
static SETTINGS: Array<u32> = Array::with_max_entries(1, 0);

/// Working memory, one [`Scratch`] per hook invocation in progress, keyed by thread id. Far too
/// large for the 512-byte eBPF stack.
///
/// It is not per CPU, although that is the usual place for scratch memory. The kernel may take
/// the CPU away from a task in the middle of a hook and give it to another task, which may enter
/// the same hook. With memory per CPU the second would overwrite the path the first is about to
/// judge. A thread, in contrast, is inside a hook at most once at a time, so memory per thread is
/// never shared. An entry exists only while its invocation runs.
#[map]
static SCRATCH: HashMap<u64, Scratch> = HashMap::with_max_entries(MAX_INVOCATIONS, 0);

/// One [`Scratch`] of zeroes that is never written. A new `SCRATCH` entry is a copy of it: a map
/// entry needs an initial value, and a value this large cannot be built on the stack.
#[map]
static BLANK_SCRATCH: Array<Scratch> = Array::with_max_entries(1, 0);

/// Events for the harness to read.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_BYTES, 0);

/// How many reports found no room in [`EVENTS`]. Only ever added to; the harness reads the sum.
///
/// The decision of a hook never depends on its report, so a full buffer loses a line of the
/// record and nothing else. This count is what lets the harness say that a line is missing.
///
/// One count per CPU, because Rust has no atomic addition for the BPF target and two CPUs
/// adding to one number could lose an addition. Even so the sum is a lower bound: the kernel
/// may take the CPU away from a hook between reading its count and writing it back.
#[map]
static LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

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

/// Byte offset of `mnt_sb` inside the kernel's `struct vfsmount`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static VFSMOUNT_MNT_SB_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `s_flags` inside the kernel's `struct super_block`. See
/// [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static SUPER_BLOCK_S_FLAGS_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `msg_name` inside the kernel's `struct msghdr`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static MSGHDR_MSG_NAME_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `msg_namelen` inside the kernel's `struct msghdr`. See
/// [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static MSGHDR_MSG_NAMELEN_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `cgroups` inside the kernel's `struct task_struct`. See
/// [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static TASK_STRUCT_CGROUPS_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `dfl_cgrp` inside the kernel's `struct css_set`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static CSS_SET_DFL_CGRP_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `kn` inside the kernel's `struct cgroup`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static CGROUP_KN_OFFSET: Global<u64> = Global::new(0);

/// Byte offset of `id` inside the kernel's `struct kernfs_node`. See [`FILE_F_PATH_OFFSET`].
#[unsafe(no_mangle)]
static KERNFS_NODE_ID_OFFSET: Global<u64> = Global::new(0);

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
