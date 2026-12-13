#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn read_repo_file(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("expected file '{}' to exist: {}", path.display(), e))
}

#[test]
fn ci_workflow_enforces_fmt_clippy_tests_and_guardrails() {
    let ci = read_repo_file(".github/workflows/ci.yml");
    assert!(
        ci.contains("cargo fmt --check"),
        "ci.yml must run cargo fmt --check"
    );
    assert!(
        ci.contains("cargo clippy --all-targets -- -D warnings"),
        "ci.yml must run cargo clippy with -D warnings"
    );
    assert!(
        ci.contains("cargo test --workspace"),
        "ci.yml must run cargo test --workspace"
    );
    assert!(
        ci.contains("scripts/ci-guardrails.sh"),
        "ci.yml must invoke scripts/ci-guardrails.sh"
    );
}

#[test]
fn release_workflow_builds_musl_static_binaries_and_publishes_github_release() {
    let release = read_repo_file(".github/workflows/release.yml");
    assert!(
        release.contains("x86_64-unknown-linux-musl"),
        "release.yml must target x86_64-unknown-linux-musl"
    );
    assert!(
        release.contains("aarch64-unknown-linux-musl"),
        "release.yml must target aarch64-unknown-linux-musl"
    );
    assert!(
        release.contains("ironwall-agent"),
        "release.yml must build ironwall-agent"
    );
    assert!(
        release.contains("ironwall-server"),
        "release.yml must build ironwall-server"
    );
    assert!(
        release.contains("softprops/action-gh-release"),
        "release.yml must publish GitHub Release on v* tags"
    );
}

#[test]
fn systemd_agent_unit_enforces_non_root_cap_net_admin_and_var_lib_write_only() {
    let unit = read_repo_file("deploy/systemd/ironwall-agent.service");
    let required = [
        "User=ironwall",
        "SupplementaryGroups=systemd-journal",
        "CapabilityBoundingSet=CAP_NET_ADMIN",
        "AmbientCapabilities=CAP_NET_ADMIN",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "ReadWritePaths=/var/lib/ironwall-agent",
    ];
    for directive in required {
        assert!(
            unit.contains(directive),
            "ironwall-agent.service missing hardening directive: {directive}"
        );
    }
    assert!(
        !unit.contains("ReadWritePaths=/etc/nftables.conf"),
        "agent unit must not attempt atomic .tmp writes inside read-only /etc"
    );
}

#[test]
fn systemd_server_unit_and_reverse_proxies_bind_localhost_and_restrict_mgmt_network() {
    let unit = read_repo_file("deploy/systemd/ironwall-server.service");
    assert!(unit.contains("User=ironwall"));
    assert!(unit.contains("127.0.0.1:8080"));
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("ProtectSystem=strict"));

    let caddy = read_repo_file("deploy/proxy/Caddyfile");
    assert!(caddy.contains("127.0.0.1:8080"));
    assert!(caddy.contains("remote_ip"));

    let nginx = read_repo_file("deploy/proxy/nginx-ironwall.conf");
    assert!(nginx.contains("127.0.0.1:8080"));
    assert!(nginx.contains("ssl_certificate"));
    assert!(nginx.contains("deny all;"));
}

#[test]
fn deployment_and_guardrail_scripts_exist_pass_syntax_and_cover_e2e_checks() {
    let root = repo_root();
    let scripts = [
        "scripts/ci-guardrails.sh",
        "deploy/scripts/install-agent.sh",
        "deploy/scripts/e2e-verify.sh",
    ];
    for rel in scripts {
        let content = read_repo_file(rel);
        assert!(
            content.starts_with("#!/usr/bin/env bash"),
            "{rel} must have bash shebang"
        );
        assert!(
            content.contains("set -euo pipefail"),
            "{rel} must enable strict mode"
        );

        let status = Command::new("bash")
            .arg("-n")
            .arg(root.join(rel))
            .status()
            .expect("failed to invoke bash -n");
        assert!(status.success(), "bash -n syntax check failed for {rel}");
    }

    let install = read_repo_file("deploy/scripts/install-agent.sh");
    assert!(install.contains("ironwall-agent.service"));
    assert!(install.contains("systemd-journal"));
    assert!(install.contains(r#"include "/var/lib/ironwall-agent/nftables.conf""#));

    let e2e = read_repo_file("deploy/scripts/e2e-verify.sh");
    assert!(e2e.contains("nft -c -f"));
    assert!(e2e.contains("rollback"));
    assert!(e2e.contains("nft-internal-deny:"));
    assert!(e2e.contains("trap"));
    assert!(e2e.contains("knock"));

    // Run CI guardrails against the live repository
    let guard_out = Command::new("bash")
        .arg(root.join("scripts/ci-guardrails.sh"))
        .current_dir(&root)
        .output()
        .expect("failed to run scripts/ci-guardrails.sh");
    assert!(
        guard_out.status.success(),
        "scripts/ci-guardrails.sh failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&guard_out.stdout),
        String::from_utf8_lossy(&guard_out.stderr)
    );
}
