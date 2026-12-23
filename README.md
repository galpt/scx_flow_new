# scx_flow_new

Overlay repo for the flow scheduler. `scx` copies into a
workspace at `scheds/experimental/scx_flow` and builds there.
`tools` holds the installer. License in `LICENSE`.

## Layout

- `scx/Cargo.toml` package manifest
- `scx/build.rs` build helper
- `scx/src/bpf/intf.h` definitions shared with userspace
- `scx/src/bpf/main.bpf.c` entry point and ops table
- `scx/src/bpf/` eleven area headers in one directory
- `scx/src/main.rs`, `scx/src/run.rs` frontend and run loop
- `scx/src/cli.rs` options and modes
- `scx/src/topology.rs`, `scx/src/cache.rs`, `scx/src/capacity.rs` topology, cache sizes and CPU capacity
- `scx/src/pmqos.rs` idle state limits
- `scx/src/freqcap.rs` optional cap on the CPU clock
- `scx/src/owner.rs` files that hold saved limits
- `scx/src/loglines.rs` startup log lines with a summary
- `scx/src/stats.rs`, `scx/src/metrics.rs` counters and the statistics they report
- `scx/src/bpf_intf.rs`, `scx/src/bpf_skel.rs` generated bindings and skeleton
- `scx/README.md` scheduler behavior
- `tools/install_scx_flow.sh` overlay build installer
- `tools/test_install_guard.sh` installer checks
- `tools/edf_harness/` load probe with its own README

## Build

Copy `scx` into a workspace checkout and build there.
Scheduler behavior is documented in `scx/README.md`.
The installer pins fork
`7a7df9fe3a4a2662eb4ba2911a6914bf78ec2d24`.

```bash
sudo bash tools/install_scx_flow.sh /tmp/scx-workspace
/usr/local/bin/scx_flow --version
```

Expect the current version, state `enabled`, ops with `flow`.

A reinstall from a prior release needs a restart. Queue ids, slice,
dispatch order, and stats follow this scheduler, see `scx/README.md`.

> [!TIP]
> Start scx_flow with `--helicoprion` to try the helicoprion mode.
> This mode is for research into whether it benefits users more than
> running without it. User feedback may be shared with other developers
> to help improve other schedulers and, where possible, the
> [helicoprion](https://github.com/Seafoam-Labs/helicoprion) benchmark
> itself.

## Checks

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Run from inside the workspace so path deps resolve.

## Credits

scx_flow is made possible by the support we received from the sched_ext
community. Credit goes to the developers and contributors whose work
inspired it and who helped with its development.

## License

See `LICENSE`.
