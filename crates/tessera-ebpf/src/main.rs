//! The kernel side of Tessera: eBPF programs on Linux Security Module hooks. Every hook first
//! looks up the current cgroup in `MANAGED` (`shared::Subject::current`) and returns 0 if absent.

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

/// The kernel's `PATH_MAX`.
const PATH_BUF_LEN: usize = 4096;

/// Most hook invocations that can be in progress at once: running, or interrupted half way. Each
/// costs one [`Scratch`] of kernel memory, reserved up front. One more than this fails closed.
const MAX_INVOCATIONS: u32 = 256;

/// In bytes. Must be a power of two and a multiple of the page size.
const EVENTS_BYTES: u32 = 1 << 20;

/// The fixed part of a `PATH_CAPS` key. The path bytes follow it directly.
#[repr(C)]
struct PathKeyHead {
    /// How many bits of what follows are significant.
    prefix_bits: u32,
    /// The cgroup id, as bytes, because nothing aligns it to eight here.
    cgroup_id: [u8; 8],
}

/// `key` and the first bytes of `path` together are the key `PATH_CAPS` expects, so a lookup
/// copies nothing. `path` is larger than the key: the helper needs room for the longest path.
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

/// A longest-prefix-match trie keyed by the cgroup id followed by a path pattern. Written by the
/// harness only.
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

/// One [`Scratch`] per invocation in progress, keyed by thread id: too large for the eBPF stack.
/// Not per CPU: a preempted hook's memory would be overwritten by another task in the same hook.
#[map]
static SCRATCH: HashMap<u64, Scratch> = HashMap::with_max_entries(MAX_INVOCATIONS, 0);

/// One [`Scratch`] of zeroes that is never written. A new `SCRATCH` entry is a copy of it: a map
/// entry needs an initial value, and a value this large cannot be built on the stack.
#[map]
static BLANK_SCRATCH: Array<Scratch> = Array::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_BYTES, 0);

/// Reports that found no room in [`EVENTS`]. Per CPU because the BPF target has no atomic
/// addition; the sum is still a lower bound, since a hook can be preempted in mid-addition.
#[map]
static LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Rust cannot emit CO-RE relocations: the harness reads each offset below from the running
/// kernel's BTF and writes it here before loading. Frozen, it is a constant to the verifier.
#[unsafe(no_mangle)]
static FILE_F_PATH_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static FILE_F_FLAGS_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static PATH_MNT_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static MOUNT_MNT_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static MOUNT_MNT_NS_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static VFSMOUNT_MNT_SB_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static SUPER_BLOCK_S_FLAGS_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static MSGHDR_MSG_NAME_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static MSGHDR_MSG_NAMELEN_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static TASK_STRUCT_CGROUPS_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static CSS_SET_DFL_CGRP_OFFSET: Global<u64> = Global::new(0);

#[unsafe(no_mangle)]
static CGROUP_KN_OFFSET: Global<u64> = Global::new(0);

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
