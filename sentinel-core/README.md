# zsentinel-core

The library behind [zsentinel](https://crates.io/crates/zsentinel): the
TOML policy format, the Landlock sandbox and the seccomp filter. Most
people want the `zsentinel` command instead; this crate is for embedding
the same sandbox in your own program.

```rust,no_run
use std::path::Path;
use std::process::Command;
use std::os::unix::process::CommandExt;

fn main() -> anyhow::Result<()> {
    let policy = zsentinel_core::Policy::load(Path::new("build.toml"))?;
    let paths = zsentinel_core::resolve_paths(&policy);
    let cov = zsentinel_core::Coverage::detect();

    // From here on this process, and everything it starts, can only use
    // the paths and ports in the policy.
    zsentinel_core::apply(&paths, &policy.network, cov)?;
    zsentinel_core::seccomp::install(!policy.network.udp_connect.is_empty())?;

    let err = Command::new("cargo")
        .arg("build")
        .env_clear()
        .envs(zsentinel_core::env::allowed_env(&policy.env_allow))
        .exec();
    Err(err.into())
}
```

`apply` builds the ruleset for exactly the Landlock ABI the kernel
reports, and returns an error rather than enforce less than the policy
asks for. Linux 6.7 (Landlock ABI 4) is the minimum.

The `learn` module turns a `zsentinel watch` log into a policy.

Licensed under Apache-2.0 OR MIT. Source, docs and the policy format:
<https://github.com/Zainium-Dynamics/zainium-sentinel>
