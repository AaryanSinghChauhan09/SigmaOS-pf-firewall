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

- [SigmaOS-jails](https://github.com/AaryanSinghChauhan09/SigmaOS-jails) — SigmaOS lightweight process, filesystem, and capability isolation
- [SigmaOS-recovery-system](https://github.com/AaryanSinghChauhan09/SigmaOS-recovery-system) — SigmaOS snapshot & recovery manager
- [SigmaOS-rollback](https://github.com/AaryanSinghChauhan09/SigmaOS-rollback) — SigmaOS atomic transaction rollback
- [SigmaOS-port-forward](https://github.com/AaryanSinghChauhan09/SigmaOS-port-forward) — SigmaOS port forwarding manager

## License
GPL-3.0-or-later
