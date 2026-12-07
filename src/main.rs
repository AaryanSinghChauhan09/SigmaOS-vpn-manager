use sigmaos_vpn_manager::{VpnManager, VpnProfile, VpnProtocol};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/vpn-manager.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/vpn-manager.json"))
}

fn parse_protocol(s: &str) -> Option<VpnProtocol> {
    match s {
        "wireguard" | "wg" => Some(VpnProtocol::WireGuard),
        "openvpn" => Some(VpnProtocol::OpenVpn),
        "ipsec" => Some(VpnProtocol::Ipsec),
        _ => None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  status                  Show connection status");
        eprintln!("  profiles                List VPN profiles");
        eprintln!("  add <name> <proto> <endpoint>  Add profile (wireguard|openvpn|ipsec)");
        eprintln!("  remove <name>           Remove profile");
        eprintln!("  connect <name>          Connect");
        eprintln!("  disconnect              Disconnect");
        eprintln!("  traffic <tx> <rx>       Record traffic bytes");
        eprintln!("  fail <reason>           Mark connection failed");
        eprintln!("  kill-switch <on|off>    Toggle kill switch");
        eprintln!("  path                    Show state path");
        process::exit(1);
    }

    let mut mgr = VpnManager::new(state_path())?;

    match args[1].as_str() {
        "status" => {
            println!("VPN Status: {}", mgr.status());
            println!("  Profiles: {}", mgr.profiles.len());
            println!("  Sessions: {}", mgr.sessions.len());
            println!("  Kill switch: {}", mgr.global_kill_switch);
        }
        "profiles" => {
            for p in mgr.list_profiles() {
                println!(
                    "{} [{}] endpoint={} full_tunnel={} kill_switch={} autoconnect={}",
                    p.name,
                    p.protocol.as_str(),
                    p.endpoint,
                    p.full_tunnel,
                    p.kill_switch,
                    p.autoconnect
                );
            }
        }
        "add" => {
            if args.len() < 5 {
                eprintln!("Usage: {} add <name> <proto> <endpoint>", args[0]);
                process::exit(1);
            }
            let protocol = parse_protocol(&args[3]).unwrap_or(VpnProtocol::WireGuard);
            let profile = VpnProfile::new(args[2].clone(), protocol, args[4].clone())?;
            mgr.add_profile(profile)?;
            mgr.save()?;
            println!("Profile added");
        }
        "remove" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove <name>", args[0]);
                process::exit(1);
            }
            if mgr.remove_profile(&args[2])? {
                mgr.save()?;
                println!("Profile removed");
            } else {
                eprintln!("Profile not found");
                process::exit(1);
            }
        }
        "connect" => {
            if args.len() < 3 {
                eprintln!("Usage: {} connect <name>", args[0]);
                process::exit(1);
            }
            mgr.connect(&args[2])?;
            mgr.save()?;
            println!("Connected to {}", args[2]);
        }
        "disconnect" => {
            mgr.disconnect()?;
            mgr.save()?;
            println!("Disconnected");
        }
        "traffic" => {
            if args.len() < 4 {
                eprintln!("Usage: {} traffic <tx> <rx>", args[0]);
                process::exit(1);
            }
            let tx: u64 = args[2].parse()?;
            let rx: u64 = args[3].parse()?;
            mgr.record_traffic(tx, rx);
            mgr.save()?;
            println!("Traffic recorded");
        }
        "fail" => {
            if args.len() < 3 {
                eprintln!("Usage: {} fail <reason>", args[0]);
                process::exit(1);
            }
            mgr.mark_failed(args[2..].join(" "));
            mgr.save()?;
            println!("Marked failed");
        }
        "kill-switch" => {
            if args.len() < 3 {
                eprintln!("Usage: {} kill-switch <on|off>", args[0]);
                process::exit(1);
            }
            mgr.set_kill_switch(args[2] == "on");
            mgr.save()?;
            println!(
                "Kill switch {}",
                if args[2] == "on" {
                    "enabled"
                } else {
                    "disabled"
                }
            );
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
