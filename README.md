# SigmaOS-vpn-manager

VPN profile and connection management for SigmaOS.

## Features

- **Protocols**: WireGuard, OpenVPN, IPsec/IKEv2, custom
- **Profiles**: Endpoint, identity, key reference, DNS, full/split tunnel
- **Connection State**: Disconnected/Connecting/Connected/Disconnecting/Failed
- **Session History**: Traffic counters, clean disconnect tracking
- **Kill Switch**: Per-profile and global kill switch support
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/vpn-manager.json`

## CLI

```
sigmaos-vpn-manager status
sigmaos-vpn-manager profiles
sigmaos-vpn-manager add <name> <proto> <endpoint>
sigmaos-vpn-manager remove <name>
sigmaos-vpn-manager connect <name>
sigmaos-vpn-manager disconnect
sigmaos-vpn-manager traffic <tx> <rx>
sigmaos-vpn-manager fail <reason>
sigmaos-vpn-manager kill-switch <on|off>
sigmaos-vpn-manager path
```

## Security Note

Key material is referenced by path (`key_ref`), never stored inline. Secrets belong in a secret manager or environment, not in this state file.

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-network-config](https://github.com/AaryanSinghChauhan09/SigmaOS-network-config) — SigmaOS network configuration for hosts, DNS, and network interfaces
- [SigmaOS-firewall](https://github.com/AaryanSinghChauhan09/SigmaOS-firewall) — ufw/nftables rule validator and safe-default policy generator for SigmaOS
