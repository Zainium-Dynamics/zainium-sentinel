# zsentinel-common

The event type that the [zsentinel](https://crates.io/crates/zsentinel)
eBPF probe writes and the `zsentinel watch` command reads: one `repr(C)`
struct of plain integers and byte arrays, plus the constants for its
`kind` and `flags` fields. It is `no_std`, so the probe can use it too.

You only need this crate if you're reading zsentinel's probe output
yourself.

Licensed under Apache-2.0 OR MIT. Source:
<https://github.com/Zainium-Dynamics/zainium-sentinel>
