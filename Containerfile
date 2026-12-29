# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder

WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl

COPY Cargo.toml Cargo.lock* ./
COPY crates/neutron-config/Cargo.toml crates/neutron-config/Cargo.toml
COPY crates/neutron-policy/Cargo.toml crates/neutron-policy/Cargo.toml
COPY crates/neutron-auth/Cargo.toml crates/neutron-auth/Cargo.toml
COPY crates/neutron-ovn/Cargo.toml crates/neutron-ovn/Cargo.toml
COPY crates/neutron-db/Cargo.toml crates/neutron-db/Cargo.toml
COPY crates/neutron-rpc/Cargo.toml crates/neutron-rpc/Cargo.toml
COPY crates/neutron-api/Cargo.toml crates/neutron-api/Cargo.toml
COPY crates/neutron-workers/Cargo.toml crates/neutron-workers/Cargo.toml
COPY crates/neutron-metadata-agent/Cargo.toml crates/neutron-metadata-agent/Cargo.toml
COPY crates/neutron-cli/Cargo.toml crates/neutron-cli/Cargo.toml

RUN mkdir -p \
      crates/neutron-config/src \
      crates/neutron-policy/src \
      crates/neutron-auth/src \
      crates/neutron-ovn/src \
      crates/neutron-db/src \
      crates/neutron-rpc/src \
      crates/neutron-api/src \
      crates/neutron-workers/src/bin \
      crates/neutron-metadata-agent/src \
      crates/neutron-cli/src/bin \
    && echo "pub fn _d(){}" > crates/neutron-config/src/lib.rs \
    && echo "pub fn _d(){}" > crates/neutron-policy/src/lib.rs \
    && echo "pub fn _d(){}" > crates/neutron-auth/src/lib.rs \
    && echo "pub fn _d(){}" > crates/neutron-ovn/src/lib.rs \
    && echo "pub fn _d(){}" > crates/neutron-db/src/lib.rs \
    && echo "pub fn _d(){}" > crates/neutron-rpc/src/lib.rs \
    && echo "fn main(){}" > crates/neutron-api/src/main.rs \
    && echo "pub fn _d(){}" > crates/neutron-workers/src/lib.rs \
    && echo "fn main(){}" > crates/neutron-workers/src/bin/rpc_server.rs \
    && echo "fn main(){}" > crates/neutron-workers/src/bin/ovn_maintenance.rs \
    && echo "fn main(){}" > crates/neutron-workers/src/bin/periodic_worker.rs \
    && echo "pub fn _d(){}" > crates/neutron-metadata-agent/src/lib.rs \
    && echo "fn main(){}" > crates/neutron-metadata-agent/src/main.rs \
    && echo "fn main(){}" > crates/neutron-cli/src/main.rs \
    && echo "fn main(){}" > crates/neutron-cli/src/bin/kolla_init.rs \
    && CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release \
       -p neutron-api -p neutron-cli \
       --target x86_64-unknown-linux-musl \
    && rm -rf crates/*/src

COPY crates crates
RUN touch crates/neutron-config/src/lib.rs \
          crates/neutron-policy/src/lib.rs \
          crates/neutron-auth/src/lib.rs \
          crates/neutron-ovn/src/lib.rs \
          crates/neutron-db/src/lib.rs \
          crates/neutron-rpc/src/lib.rs \
          crates/neutron-api/src/main.rs \
          crates/neutron-cli/src/main.rs \
          crates/neutron-cli/src/bin/kolla_init.rs \
    && CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release \
       -p neutron-api -p neutron-cli \
       --target x86_64-unknown-linux-musl

RUN mkdir -p /rootfs/usr/local/bin \
             /rootfs/usr/bin \
             /rootfs/bin \
             /rootfs/etc/ssl/certs \
             /rootfs/etc/neutron/certs \
             /rootfs/etc/neutron/plugins/ml2 \
             /rootfs/var/lib/neutron/kolla \
             /rootfs/var/log/kolla/neutron \
             /rootfs/tmp \
    && cp /src/target/x86_64-unknown-linux-musl/release/neutron-rs /rootfs/usr/local/bin/neutron-rs \
    && cp /src/target/x86_64-unknown-linux-musl/release/neutron-rs-manage /rootfs/usr/local/bin/neutron-rs-manage \
    && cp /src/target/x86_64-unknown-linux-musl/release/kolla-init /rootfs/usr/local/bin/kolla_start \
    && ln -s /usr/local/bin/neutron-rs-manage /rootfs/usr/local/bin/neutron-db-manage \
    && ln -s /usr/local/bin/neutron-rs-manage /rootfs/usr/local/bin/neutron-status \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/local/bin/kolla_set_configs \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/local/bin/kolla_copy_cacerts \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/local/bin/healthcheck_curl \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/local/bin/healthcheck_port \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/local/bin/healthcheck_listen \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/bin/sudo \
    && ln -s /usr/local/bin/kolla_start /rootfs/usr/bin/dumb-init \
    && ln -s /usr/local/bin/kolla_start /rootfs/bin/sh \
    && ln -s /usr/local/bin/kolla_start /rootfs/bin/bash \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && printf "root:x:0:0:root:/root:/bin/sh\nkolla:x:42400:42400:kolla:/nonexistent:/sbin/nologin\nfluentd:x:42447:42447:fluentd:/nonexistent:/sbin/nologin\nneutron:x:42435:42435:neutron:/var/lib/neutron:/sbin/nologin\n" > /rootfs/etc/passwd \
    && printf "root:x:0:\nkolla:x:42400:neutron,fluentd\nfluentd:x:42447:\nneutron:x:42435:\n" > /rootfs/etc/group \
    && chmod 1777 /rootfs/tmp \
    && chown -R 42435:42435 /rootfs/etc/neutron /rootfs/var/lib/neutron /rootfs/var/log/kolla/neutron

FROM scratch AS runtime
ENV PATH="/usr/local/bin:/usr/bin:/bin"
COPY --from=builder /rootfs /
USER 0:0
EXPOSE 9696
ENTRYPOINT ["/usr/local/bin/kolla_start"]
CMD ["/usr/local/bin/neutron-rs", "--config", "/etc/neutron/neutron.conf", "--ml2-config", "/etc/neutron/ml2_conf.ini"]
