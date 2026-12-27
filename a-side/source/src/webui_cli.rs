//! One-shot commands invoked by the module WebUI.
//!
//! The WebUI runs these as root through the module's `ommega-inject` binary
//! (`template/ommega-cli.sh` resolves the ABI for manual use).  Every command
//! must be handled before the injector bootstrap, otherwise the binary would
//! start a daemon or hide itself instead of printing a result.

use anyhow::{bail, Result};

use crate::{local_rkp, local_rkp_artifacts, pif_date, pif_spoof, zygisk};

pub fn try_run() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let command = args.next()?;
    let result = match command.as_str() {
        "--webui-get-pif-fingerprint-state" => {
            no_args(&mut args).and_then(|()| pif_spoof::fingerprint_state())
        }
        "--webui-list-pif-devices" => {
            no_args(&mut args).and_then(|()| pif_spoof::list_devices(false))
        }
        "--webui-refresh-pif-devices" => {
            no_args(&mut args).and_then(|()| pif_spoof::list_devices(true))
        }
        "--webui-apply-pif-fingerprint" => apply_pif(&mut args),
        "--webui-disable-pif-fingerprint" => {
            no_args(&mut args).and_then(|()| pif_spoof::disable_fingerprint())
        }
        "--webui-get-pif-date-state" => no_args(&mut args).and_then(|()| pif_date::state_json()),
        "--webui-apply-pif-date" => apply_pif_date(&mut args),
        "--webui-disable-pif-date" => no_args(&mut args).and_then(|()| pif_date::disable()),
        "--apply-props" => require_root()
            .and_then(|()| crate::daemon::apply_boot_props_once())
            .map(|()| String::new()),
        "--webui-zygisk-state" => no_args(&mut args).and_then(|()| zygisk::state_json()),
        "--webui-set-zygisk-flag" => set_zygisk_flag(&mut args),
        "--webui-rkp-status" => no_args(&mut args).and_then(|()| local_rkp::status()),
        "--webui-rkp-issue" => issue_rkp(&mut args),
        "--webui-rkp-list" => no_args(&mut args).and_then(|()| local_rkp_artifacts::list_json()),
        "--webui-rkp-import" => import_rkp(&mut args),
        "--webui-rkp-remove" => remove_rkp(&mut args),
        "--rkp-native-worker" => worker_rkp(&mut args),
        _ => return None,
    };
    match result {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            Some(0)
        }
        Err(error) => {
            eprintln!("{error:#}");
            Some(1)
        }
    }
}

fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("this command requires root");
    }
    Ok(())
}

fn no_args(args: &mut impl Iterator<Item = String>) -> Result<()> {
    require_root()?;
    if args.next().is_some() {
        bail!("this command does not accept arguments");
    }
    Ok(())
}

fn set_zygisk_flag(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let name = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: --webui-set-zygisk-flag <name> <0|1>"))?;
    let value = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: --webui-set-zygisk-flag <name> <0|1>"))?;
    if !is_bool_flag(&value) {
        bail!("zygisk flag value must be 0 or 1");
    }
    if args.next().is_some() {
        bail!("--webui-set-zygisk-flag takes exactly two arguments");
    }
    zygisk::set_flag(&name, value == "1")
}

fn apply_pif(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let product = args.next().ok_or_else(|| {
        anyhow::anyhow!("usage: --webui-apply-pif-fingerprint <product> [build props vending]")
    })?;
    let flags: Vec<String> = args.collect();
    let (spoof_build, spoof_props, spoof_vending_build, patch_day01) = match flags.as_slice() {
        [] => (true, true, true, false),
        [build, props] if is_bool_flag(build) && is_bool_flag(props) => {
            (build == "1", props == "1", true, false)
        }
        [build, props, vending]
            if is_bool_flag(build) && is_bool_flag(props) && is_bool_flag(vending) =>
        {
            (build == "1", props == "1", vending == "1", false)
        }
        [build, props, vending, day01]
            if is_bool_flag(build)
                && is_bool_flag(props)
                && is_bool_flag(vending)
                && is_bool_flag(day01) =>
        {
            (build == "1", props == "1", vending == "1", day01 == "1")
        }
        _ => bail!(
            "--webui-apply-pif-fingerprint accepts a product, optional spoofBuild spoofProps spoofVendingBuild flags, and an optional patchDay01 flag (0 or 1)"
        ),
    };
    pif_spoof::apply_fingerprint(
        &product,
        spoof_build,
        spoof_props,
        spoof_vending_build,
        patch_day01,
    )
}

fn apply_pif_date(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let os = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: --webui-apply-pif-date <os> <vendor> <boot>"))?;
    let vendor = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: --webui-apply-pif-date <os> <vendor> <boot>"))?;
    let boot = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: --webui-apply-pif-date <os> <vendor> <boot>"))?;
    if args.next().is_some() {
        bail!("--webui-apply-pif-date takes exactly three arguments");
    }
    pif_date::apply(&os, &vendor, &boot)
}

fn is_bool_flag(value: &str) -> bool {
    matches!(value, "0" | "1")
}

fn issue_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    if args.next().as_deref() != Some("--confirm-issuance") {
        bail!("RKP issuance requires --confirm-issuance");
    }
    let options = local_rkp::IssueOptions::parse(args.by_ref())?;
    local_rkp::issue(options)
}

fn import_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP import requires an artifact ID"))?;
    if args.next().as_deref() != Some("--confirm-replace") || args.next().is_some() {
        bail!("RKP import requires --confirm-replace");
    }
    local_rkp_artifacts::import(&id)?;
    Ok("rkp_imported".to_string())
}

fn remove_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP removal requires an artifact ID"))?;
    if args.next().as_deref() != Some("--confirm-remove") || args.next().is_some() {
        bail!("RKP removal requires --confirm-remove");
    }
    local_rkp_artifacts::remove(&id)?;
    Ok("rkp_removed".to_string())
}

fn worker_rkp(args: &mut impl Iterator<Item = String>) -> Result<String> {
    require_root()?;
    let directory = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("RKP worker requires its exchange directory"))?;
    if args.next().is_some() {
        bail!("RKP worker accepts one directory");
    }
    local_rkp::worker(&directory)?;
    Ok(String::new())
}
