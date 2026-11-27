# SigmaOS-pf-firewall

**SigmaOS PF Firewall — declarative stateful packet filter and default-deny network policy engine**

Part of [SigmaOS](https://github.com/AaryanSinghChauhan09/Sigma).

## Features
- Default-deny inbound policy with explicit allow-rules and stateful connection tracking
- Port, protocol (`Tcp`, `Udp`, `Icmp`), and CIDR/interface filtering with priority ordering
- Fail-fast rule validation (rejects empty rule IDs, duplicate IDs, and port `0` for TCP/UDP)
- Deterministic packet evaluation (`Allow` vs `Drop`)

## Usage
```bash
sigma-pf --help
```

## Documentation
- [SigmaOS Wiki](https://github.com/AaryanSinghChauhan09/sigmaos-wiki-staging/blob/master/SigmaOS-pf-firewall.md)

## See Also

Related SigmaOS **security** repositories:

- [SigmaOS-jails](../SigmaOS-jails/README.md) — SigmaOS lightweight process, filesystem, and capability isolation
- [SigmaOS-recovery-system](../SigmaOS-recovery-system/README.md) — SigmaOS snapshot & recovery manager
- [SigmaOS-rollback](../SigmaOS-rollback/README.md) — SigmaOS atomic transaction rollback
- [SigmaOS-port-forward](../SigmaOS-port-forward/README.md) — SigmaOS port forwarding manager

## License
GPL-3.0-or-later
