//! `sni-probe [--click LABEL]... [--timeout SECS]`: owns `org.kde.StatusNotifierWatcher` on the session bus,
//! waits for a StatusNotifierItem to register, then prints its title, icon size, tooltip and menu
//! (`id<TAB>label<TAB>flags`, nested by indentation), clicking each `--click` entry in turn.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("sni-probe runs on Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use tokio::sync::mpsc;
    use zbus::zvariant::{OwnedValue, Value};

    struct Watcher {
        items: mpsc::UnboundedSender<(String, String)>,
    }

    #[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
    impl Watcher {
        async fn register_status_notifier_item(
            &self,
            service: String,
            #[zbus(header)] hdr: zbus::message::Header<'_>,
        ) {
            let sender = hdr.sender().map(|s| s.to_string()).unwrap_or_default();
            let _ = self.items.send((sender, service));
        }

        fn register_status_notifier_host(&self, _service: String) {}

        #[zbus(property)]
        fn is_status_notifier_host_registered(&self) -> bool {
            true
        }

        #[zbus(property)]
        fn protocol_version(&self) -> i32 {
            0
        }

        #[zbus(property)]
        fn registered_status_notifier_items(&self) -> Vec<String> {
            Vec::new()
        }
    }

    type Pixmaps = Vec<(i32, i32, Vec<u8>)>;
    type MenuNode = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

    fn prop_str(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
        props
            .get(key)
            .and_then(|v| String::try_from(v.clone()).ok())
    }

    fn print_node(node: &MenuNode, depth: usize, out: &mut Vec<(i32, String)>) -> Result<()> {
        let (id, props, children) = node;
        if *id != 0 {
            let label = prop_str(props, "label").unwrap_or_default();
            let kind = prop_str(props, "type").unwrap_or_default();
            let mut flags = Vec::new();
            if kind == "separator" {
                flags.push("separator".to_owned());
            }
            if props
                .get("enabled")
                .and_then(|v| bool::try_from(v.clone()).ok())
                == Some(false)
            {
                flags.push("disabled".to_owned());
            }
            if prop_str(props, "toggle-type").as_deref() == Some("checkmark") {
                let on = props
                    .get("toggle-state")
                    .and_then(|v| i32::try_from(v.clone()).ok())
                    == Some(1);
                flags.push(if on { "checked" } else { "unchecked" }.to_owned());
            }
            println!("{}{id}\t{label}\t{}", "  ".repeat(depth), flags.join(","));
            out.push((*id, label));
        }
        for child in children {
            let child: MenuNode = Value::from(child.clone())
                .downcast()
                .context("menu child")?;
            print_node(&child, depth + usize::from(*id != 0), out)?;
        }
        Ok(())
    }

    #[tokio::main]
    pub async fn main() -> Result<()> {
        let mut clicks = Vec::new();
        let mut timeout = 30;
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            match a.as_str() {
                "--click" => clicks.push(args.next().context("--click LABEL")?),
                "--timeout" => timeout = args.next().context("--timeout SECS")?.parse()?,
                other => bail!("unknown argument {other}"),
            }
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let conn = zbus::connection::Builder::session()?
            .name("org.kde.StatusNotifierWatcher")?
            .serve_at("/StatusNotifierWatcher", Watcher { items: tx })?
            .build()
            .await?;
        println!("watcher ready");
        let (sender, service) = tokio::time::timeout(Duration::from_secs(timeout), rx.recv())
            .await
            .context("no item registered")?
            .context("watcher closed")?;
        // `service` is a bus name or an object path; the item lives at /StatusNotifierItem otherwise.
        let (dest, path) = if service.starts_with('/') {
            (sender, service)
        } else {
            (service, "/StatusNotifierItem".to_owned())
        };
        // Uncached: items announce changes with their own signals (NewToolTip, NewIcon), not PropertiesChanged.
        let item: zbus::Proxy<'_> = zbus::proxy::Builder::new(&conn)
            .destination(dest.as_str())?
            .path(path.as_str())?
            .interface("org.kde.StatusNotifierItem")?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        // Let the tray receive its first state from the app.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let title: String = item.get_property("Title").await?;
        let id: String = item.get_property("Id").await?;
        let pixmaps: Pixmaps = item.get_property("IconPixmap").await?;
        let tooltip: (String, Pixmaps, String, String) = item.get_property("ToolTip").await?;
        let menu_path: zbus::zvariant::OwnedObjectPath = item.get_property("Menu").await?;
        println!("id {id}\ntitle {title}");
        for (w, h, data) in &pixmaps {
            println!("icon {w}x{h} {} bytes", data.len());
        }
        let icon_sum = |p: &Pixmaps| {
            p.iter()
                .flat_map(|(_, _, d)| d)
                .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(*b)))
        };
        println!("icon sum {:08x}", icon_sum(&pixmaps));
        println!("tooltip {:?}", tooltip.2);
        let menu = zbus::Proxy::new(
            &conn,
            dest.as_str(),
            menu_path.as_str(),
            "com.canonical.dbusmenu",
        )
        .await?;
        let layout = || async {
            let (_, root): (u32, MenuNode) = menu
                .call("GetLayout", &(0i32, -1i32, Vec::<String>::new()))
                .await?;
            let mut items = Vec::new();
            print_node(&root, 0, &mut items)?;
            anyhow::Ok(items)
        };
        let mut items = layout().await?;
        for label in clicks {
            let Some((id, _)) = items.iter().find(|(_, l)| *l == label) else {
                bail!("no menu entry {label:?}");
            };
            println!("click {label}");
            let _: () = menu
                .call("Event", &(*id, "clicked", Value::from(0i32), 0u32))
                .await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            // An entry like Exit takes the item away.
            let tooltip: (String, Pixmaps, String, String) = match item
                .get_property("ToolTip")
                .await
            {
                Ok(t) => t,
                Err(zbus::Error::FDO(e)) if matches!(*e, zbus::fdo::Error::ServiceUnknown(_)) => {
                    println!("item gone");
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            println!("tooltip {:?}", tooltip.2);
            let pixmaps: Pixmaps = item.get_property("IconPixmap").await?;
            println!("icon sum {:08x}", icon_sum(&pixmaps));
            items = layout().await?;
        }
        Ok(())
    }
}
