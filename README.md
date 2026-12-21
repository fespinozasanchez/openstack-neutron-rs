# neutron-rs (OpenStack Neutron 2026.2 in Rust)

Clean-Architecture, 100% API-compatible Rust implementation of OpenStack Neutron `2026.2` (`networking` v2.0 API) with native OVN Northbound/Southbound RFC 7047 OVSDB JSON-RPC integration, MariaDB/Galera async `sqlx` repositories, `oslo.policy` RBAC, native `rustls` HTTPS, and zero-CVE `FROM scratch` static musl containers.

## Crates
- `neutron-config`: Pure-Rust multi-value OpenStack INI parser (`neutron.conf` + `ml2_conf.ini`) with env overrides and zero hardcoded defaults.
- `neutron-policy`: `oslo.policy` RBAC rule evaluator for Neutron `2026.2`.
- `neutron-auth`: Async Keystone v3 token validator (`moka` cache) + `StaticTokenValidator` for tests.
- `neutron-ovn`: Native async RFC 7047 OVSDB JSON-RPC 1.0 client for OVN NB (`:6641`) and SB (`:6642`) + Nova external event notifier.
- `neutron-db`: Async `sqlx` MariaDB TLS (`VerifyCa`) store with Repository Pattern covering all Neutron tables (networks, subnets, subnetpools, ports, IPAM, security groups, address groups/scopes, routers, floating IPs, port forwardings, QoS, trunks, RBAC, quotas, agents, flavors, VPNaaS, tags).
- `neutron-api`: Axum v2.0 REST API (`:9696`), strict CORS, `/healthcheck`, all 93 extensions, full CRUD & subresource actions.
- `neutron-cli`: Companion `neutron-rs-manage` operational CLI (`db-check`, `ovn-check`, `doctor`).
