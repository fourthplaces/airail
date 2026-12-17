//! Human-readable `rail view` ASCII schematic & cascade tree renderer.

use crate::ast::*;
use std::collections::BTreeMap;

pub fn render_view(rail: &RailFile) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "rail {} ({} · host: {} · mode: {})\n",
        rail.name,
        rail.version,
        rail.host,
        rail.mode.as_str()
    ));

    if !rail.layers.is_empty() {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dev_count = 0usize;
        for o in &rail.organs {
            if o.modifier == OrganMod::Dev {
                dev_count += 1;
            } else if let Some(l) = o.layer() {
                *counts.entry(l).or_default() += 1;
            }
        }
        let chain: Vec<String> = rail
            .layers
            .iter()
            .map(|l| format!("{l}({})", counts.get(l.as_str()).copied().unwrap_or(0)))
            .collect();
        out.push_str(&format!("  layers    {}", chain.join(" ──► ")));
        if dev_count > 0 {
            out.push_str(&format!("  [dev({dev_count})]"));
        }
        out.push('\n');
    }

    if !rail.caps.is_empty() {
        out.push_str("  cap\n");
        for (idx, c) in rail.caps.iter().enumerate() {
            let branch = if idx + 1 == rail.caps.len() { "└─" } else { "├─" };
            match c {
                CapItem::Resource { kind, name, attrs, .. } => {
                    let n = name.as_deref().map(|x| format!(" {x}")).unwrap_or_default();
                    let a: Vec<String> = attrs.iter().map(|(k, v)| format!("{k}: {}", v.display())).collect();
                    let suf = if a.is_empty() { String::new() } else { format!("  ({})", a.join(" · ")) };
                    out.push_str(&format!("    {branch} {kind}{n}{suf}\n"));
                }
                CapItem::Taint { label, paths, .. } => {
                    out.push_str(&format!("    {branch} taint {label}: [{}]\n", paths.join(", ")));
                }
                CapItem::Classify { level, paths, .. } => {
                    out.push_str(&format!(
                        "    {branch} classify {}: [{}]\n",
                        level.as_str(),
                        paths.join(", ")
                    ));
                }
                CapItem::Forbid { subject, inside, .. } => {
                    out.push_str(&format!("    {branch} forbid {subject} inside {inside}\n"));
                }
            }
        }
    }

    let paid: Vec<&str> = rail
        .organs
        .iter()
        .filter(|o| o.reaches().iter().any(|r| r == "model"))
        .map(|o| o.name.as_str())
        .collect();
    if !paid.is_empty() {
        out.push_str(&format!("  paid      {}\n", paid.join(" · ")));
    }

    if !rail.mounts.is_empty() {
        out.push_str("  mount\n");
        for (idx, m) in rail.mounts.iter().enumerate() {
            let is_last = idx + 1 == rail.mounts.len();
            render_mount_tree(m, "    ", is_last, None, &mut out);
        }
    }

    if !rail.routes.is_empty() {
        out.push_str("  routes\n");
        for rb in &rail.routes {
            let tag = rb
                .attrs
                .get("mode")
                .or_else(|| rb.attrs.get("boundary"))
                .and_then(Value::as_ident_or_str)
                .unwrap_or("default");
            for (idx, r) in rb.rules.iter().enumerate() {
                let branch = if idx + 1 == rb.rules.len() { "└─" } else { "├─" };
                let taint_s = r
                    .taint
                    .map(|t| format!(" · taint: {}", t.as_str()))
                    .unwrap_or_default();
                match &r.kind {
                    RouteKind::Cascade { fact, targets } => {
                        out.push_str(&format!(
                            "    {branch} [{tag}] on {fact} ──► [{}]{taint_s}\n",
                            targets.join(", ")
                        ));
                    }
                    RouteKind::Seam { from, to } => {
                        out.push_str(&format!("    {branch} [{tag}] {from} ──► {to}{taint_s}\n"));
                    }
                }
            }
        }
    }

    if !rail.always.is_empty() {
        out.push_str("  laws\n");
        let total = rail.always.len();
        for (i, al) in rail.always.iter().enumerate() {
            let branch = if i + 1 == total { "└─" } else { "├─" };
            out.push_str(&format!("    {branch} always: \"{}\"\n", al.description));
        }
    }

    out
}

fn render_mount_tree(
    m: &MountBlock,
    indent: &str,
    is_last: bool,
    prefix_label: Option<&str>,
    out: &mut String,
) {
    let branch = if is_last { "└─" } else { "├─" };
    let child_indent = format!("{indent}{}", if is_last { "   " } else { "│  " });

    let b_cnt = m.items.iter().filter(|i| matches!(i, MountItem::Binding { .. })).count();
    let s_cnt = m.items.iter().filter(|i| matches!(i, MountItem::Signal { .. })).count();
    let target_str = m
        .machine_path
        .as_deref()
        .map(|mp| format!(" ◄──► {mp}"))
        .unwrap_or_else(|| " (inherited)".into());
    let at_str = m.at.as_deref().map(|a| format!(" @{a}")).unwrap_or_default();
    let lbl = prefix_label.map(|l| format!("{l} ")).unwrap_or_default();

    out.push_str(&format!(
        "{indent}{branch} {lbl}{}{at_str}{target_str}  [{b_cnt} binding(s) · {s_cnt} signal(s)]\n",
        m.component
    ));

    let children: Vec<&MountItem> = m
        .items
        .iter()
        .filter(|i| {
            matches!(
                i,
                MountItem::Each { .. }
                    | MountItem::SubMount(_)
                    | MountItem::WhenMount { .. }
                    | MountItem::MatchMount { .. }
            )
        })
        .collect();

    for (idx, item) in children.iter().enumerate() {
        let last_child = idx + 1 == children.len();
        match item {
            MountItem::Each { port, from, key, match_field, arms, .. } => {
                let c_branch = if last_child { "└─" } else { "├─" };
                let targets: Vec<String> = arms
                    .iter()
                    .map(|a| match &a.tag {
                        Some(t) => format!("{t}=>{}", a.target),
                        None => a.target.clone(),
                    })
                    .collect();
                let mf = match_field
                    .as_deref()
                    .map(|f| format!(" match {f}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "{child_indent}{c_branch} each {port} <- {from} (key: {key}){mf} [{}]\n",
                    targets.join(", ")
                ));
            }
            MountItem::SubMount(sub) => {
                render_mount_tree(sub, &child_indent, last_child, None, out);
            }
            MountItem::WhenMount { from, mount, .. } => {
                let lbl = format!("when {from}");
                render_mount_tree(mount, &child_indent, last_child, Some(&lbl), out);
            }
            MountItem::MatchMount { from, at, cases, .. } => {
                let c_branch = if last_child { "└─" } else { "├─" };
                let case_indent = format!("{child_indent}{}", if last_child { "   " } else { "│  " });
                out.push_str(&format!("{child_indent}{c_branch} match {from} @{at}\n"));
                for (ci, c) in cases.iter().enumerate() {
                    let lbl = format!("{} =>", c.tag);
                    render_mount_tree(&c.mount, &case_indent, ci + 1 == cases.len(), Some(&lbl), out);
                }
            }
            _ => {}
        }
    }
}
