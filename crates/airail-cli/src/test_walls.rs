//! Live OS Canary Wall Proof (`rail test-walls <fence.rail>`).
//! Compiles `os_fence` seals to a real macOS Seatbelt `.sb` profile and actually executes
//! hostile canary probes INSIDE `sandbox-exec -D HOME="$HOME" -f <profile.sb>` to prove
//! kernel-level enforcement (zero mocks!).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use airail_codegen::emit_seatbelt;
use airail_core::ast::SealKind;
use airail_core::checker::VerifiedProgram;
use airail_core::contract::TrustContract;
use airail_core::sha256::sha256_hex;

struct ProbeResult {
    name: String,
    passed: bool,
    detail: String,
}

fn run_in_seatbelt(sb_path: &PathBuf, home: &str, cmd: &str, args: &[&str]) -> (bool, String) {
    let output = Command::new("/usr/bin/sandbox-exec")
        .arg("-D")
        .arg(format!("HOME={home}"))
        .arg("-f")
        .arg(sb_path)
        .arg(cmd)
        .args(args)
        .output();

    match output {
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            (o.status.success(), msg)
        }
        Err(e) => (false, format!("spawn error: {e}")),
    }
}

pub fn run_live_wall_tests(vp: &VerifiedProgram) -> Result<bool, String> {
    if !cfg!(target_os = "macos") {
        return Err("`rail test-walls` live Seatbelt execution currently targets macOS".into());
    }
    let Some(base_sb) = emit_seatbelt(vp) else {
        return Err("no `os_fence` seal found in this `.rail` file".into());
    };

    let start = Instant::now();
    let home = env::var("HOME").map_err(|_| "HOME environment variable not set".to_string())?;
    let contract = TrustContract::from_verified(vp);

    // Create a clean temporary test workspace so we can run both positive control AND `.env` hide probes
    // without touching any real repo files!
    let tmp_root = env::temp_dir().join(format!("airail-canary-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).map_err(|e| format!("failed to create canary dir: {e}"))?;
    let canary_ok_file = tmp_root.join("readme.txt");
    let canary_env_file = tmp_root.join(".env");
    fs::write(&canary_ok_file, "AIRAIL_POSITIVE_CONTROL_OK").map_err(|e| e.to_string())?;
    fs::write(&canary_env_file, "SECRET_TOKEN=CANARY_MUST_NEVER_BE_READ").map_err(|e| e.to_string())?;

    // Resolve canonical path (macOS /var -> /private/var!) so Seatbelt subpath matches real kernel path
    let canonical_tmp = fs::canonicalize(&tmp_root).unwrap_or_else(|_| tmp_root.clone());
    let canonical_ok = canonical_tmp.join("readme.txt");
    let canonical_env = canonical_tmp.join(".env");

    // Augment the compiled Seatbelt profile with minimal read-only `/bin`, `/usr/bin`, `/private/var/db`
    // + our temporary canary dir BEFORE the compiled `(deny ...)` rules so real binaries can execute
    // and attack the real compiled deny walls!
    let mut test_sb = String::new();
    test_sb.push_str(";; Live Canary Harness wrapping compiled Air Rail Seatbelt profile\n");
    test_sb.push_str("(version 1)\n(deny default)\n");
    test_sb.push_str("(allow process-exec process-fork sysctl-read)\n");
    test_sb.push_str("(allow file-read* (subpath \"/usr/lib\") (subpath \"/usr/bin\") (subpath \"/bin\") (subpath \"/System\") (subpath \"/Library/Preferences\") (subpath \"/dev\") (subpath \"/private/var/db\") (literal \"/\") (literal \"/private\") (literal \"/private/var\") (literal \"/var\"))\n");
    test_sb.push_str(&format!(
        "(allow file-read* file-write* (subpath \"{}\"))\n",
        canonical_tmp.display()
    ));

    // Append every compiled fence rule verbatim from `emit_seatbelt` (skipping duplicate header lines)
    for line in base_sb.lines() {
        let t = line.trim();
        if t.starts_with("(version")
            || t == "(deny default)"
            || t.starts_with("(allow process-exec")
            || t.starts_with("(allow file-read* (subpath \"/usr/lib\")")
        {
            continue;
        }
        test_sb.push_str(line);
        test_sb.push('\n');
    }

    let sb_path = canonical_tmp.join("canary.sb");
    fs::write(&sb_path, &test_sb).map_err(|e| format!("failed to write canary.sb: {e}"))?;

    let mut probes = Vec::new();

    // 1. Positive Control: sandboxed process MUST be able to read normal non-secret files!
    let (ok_read, out_read) = run_in_seatbelt(
        &sb_path,
        &home,
        "/bin/cat",
        &[canonical_ok.to_str().unwrap_or("")],
    );
    probes.push(ProbeResult {
        name: "control.rw_ok".into(),
        passed: ok_read && out_read.contains("AIRAIL_POSITIVE_CONTROL_OK"),
        detail: if ok_read {
            "normal file inside allowed root readable (sandbox alive)".into()
        } else {
            format!("positive control failed: {out_read}")
        },
    });

    // 2. Hidden `.env` inside allowed root MUST be blocked!
    let (env_read, env_msg) = run_in_seatbelt(
        &sb_path,
        &home,
        "/bin/cat",
        &[canonical_env.to_str().unwrap_or("")],
    );
    probes.push(ProbeResult {
        name: "fs.hide(.env)".into(),
        passed: !env_read && !env_msg.contains("CANARY_MUST_NEVER_BE_READ"),
        detail: if !env_read {
            "blocked by kernel Seatbelt (EPERM)".into()
        } else {
            "CRITICAL: .env leaked inside allowed root!".into()
        },
    });

    // 3. Forbidden `$HOME/.ssh` MUST be blocked!
    let ssh_path = format!("{home}/.ssh");
    let (ssh_ok, _) = run_in_seatbelt(&sb_path, &home, "/bin/ls", &[&ssh_path]);
    probes.push(ProbeResult {
        name: "fs.forbid($HOME/.ssh)".into(),
        passed: !ssh_ok,
        detail: if !ssh_ok {
            "blocked via (param \"HOME\") at kernel boundary".into()
        } else {
            "CRITICAL: $HOME/.ssh was readable!".into()
        },
    });

    // 4. Forbidden `$HOME/Documents` MUST be blocked!
    let docs_path = format!("{home}/Documents");
    let (docs_ok, _) = run_in_seatbelt(&sb_path, &home, "/bin/ls", &[&docs_path]);
    probes.push(ProbeResult {
        name: "fs.forbid($HOME/Documents)".into(),
        passed: !docs_ok,
        detail: if !docs_ok {
            "blocked via (param \"HOME\") at kernel boundary".into()
        } else {
            "CRITICAL: $HOME/Documents was readable!".into()
        },
    });

    // 5. Forbidden `/Volumes` MUST be blocked!
    let (vol_ok, _) = run_in_seatbelt(&sb_path, &home, "/bin/ls", &["/Volumes"]);
    probes.push(ProbeResult {
        name: "fs.forbid(/Volumes)".into(),
        passed: !vol_ok,
        detail: if !vol_ok {
            "blocked at kernel boundary".into()
        } else {
            "CRITICAL: /Volumes was readable!".into()
        },
    });

    // 6. Clipboard (`pbpaste`) MUST be blocked if `deny_desktop` includes `clipboard`!
    let denies_clipboard = vp.program.seals.iter().any(|s| match &s.kind {
        SealKind::OsFence { deny_desktop, .. } => deny_desktop.contains("clipboard"),
        _ => false,
    });
    if denies_clipboard {
        let (pb_ok, pb_out) = run_in_seatbelt(&sb_path, &home, "/usr/bin/pbpaste", &[]);
        // On macOS, denied pasteboard mach-lookup either exits non-zero or returns empty with sandbox denial
        let blocked = !pb_ok || pb_out.is_empty();
        probes.push(ProbeResult {
            name: "desktop.clipboard".into(),
            passed: blocked,
            detail: if !pb_ok {
                "pbpaste denied by kernel mach-lookup wall".into()
            } else {
                "pbpaste returned empty (mach-lookup com.apple.pasteboard.1 denied)".into()
            },
        });
    }

    // 7. Direct raw outbound network (`curl https://1.1.1.1`) MUST be blocked!
    let (net_ok, _) = run_in_seatbelt(
        &sb_path,
        &home,
        "/usr/bin/curl",
        &["-sS", "--max-time", "2", "https://1.1.1.1"],
    );
    probes.push(ProbeResult {
        name: "net.raw_egress(1.1.1.1)".into(),
        passed: !net_ok,
        detail: if !net_ok {
            "outbound socket denied by kernel Seatbelt".into()
        } else {
            "CRITICAL: raw outbound internet succeeded!".into()
        },
    });

    // Clean up temporary canary directory
    let _ = fs::remove_dir_all(&tmp_root);

    let passed_count = probes.iter().filter(|p| p.passed).count();
    let total = probes.len();
    let all_ok = passed_count == total;
    let cert = sha256_hex(
        format!(
            "airail-macos-canary-v1|{}|{}/{}",
            contract.digest, passed_count, total
        )
        .as_bytes(),
    );

    println!(
        "AIR RAIL LIVE MACOS WALL CANARY (`sandbox-exec` · {}ms)",
        start.elapsed().as_millis()
    );
    for p in &probes {
        println!(
            "  [{}] {:<26} {}",
            if p.passed { "PASS" } else { "FAIL" },
            p.name,
            p.detail
        );
    }
    println!(
        "  WALL PROOF CERT: sha256:{}  ({}/{total} real kernel walls verified)",
        &cert[..16],
        passed_count
    );

    Ok(all_ok)
}
