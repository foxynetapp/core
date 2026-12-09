//! The compile-time list of protocol modules. Turning a Cargo feature off removes the protocol everywhere.

use foxy_module::ProtocolModule;

static MODULES: &[&dyn ProtocolModule] = &[
    #[cfg(feature = "vless")]
    &foxy_vless::VlessModule,
    #[cfg(feature = "vmess")]
    &foxy_vmess::VmessModule,
    #[cfg(feature = "trojan")]
    &foxy_trojan::TrojanModule,
    #[cfg(feature = "shadowsocks")]
    &foxy_shadowsocks::ShadowsocksModule,
    #[cfg(feature = "hysteria2")]
    &foxy_hysteria2::Hysteria2Module,
    #[cfg(feature = "tuic")]
    &foxy_tuic::TuicModule,
    #[cfg(feature = "wireguard")]
    &foxy_wireguard::WireGuardModule,
    #[cfg(feature = "amneziawg")]
    &foxy_amneziawg::AmneziaWgModule,
    #[cfg(feature = "openvpn")]
    &foxy_openvpn::OpenVpnModule,
    #[cfg(feature = "ikev2")]
    &foxy_ikev2::Ikev2Module,
    #[cfg(feature = "l2tp")]
    &foxy_l2tp::L2tpModule,
    #[cfg(feature = "sstp")]
    &foxy_sstp::SstpModule,
    #[cfg(feature = "pptp")]
    &foxy_pptp::PptpModule,
    #[cfg(feature = "socks")]
    &foxy_socks::SocksModule,
    #[cfg(feature = "http")]
    &foxy_http::HttpModule,
    #[cfg(feature = "anytls")]
    &foxy_anytls::AnyTlsModule,
    #[cfg(feature = "hysteria")]
    &foxy_hysteria::HysteriaModule,
    #[cfg(feature = "ssh")]
    &foxy_ssh::SshModule,
    #[cfg(feature = "snell")]
    &foxy_snell::SnellModule,
    #[cfg(feature = "naive")]
    &foxy_naive::NaiveModule,
    #[cfg(feature = "masque")]
    &foxy_masque::MasqueModule,
    #[cfg(feature = "openconnect")]
    &foxy_openconnect::OpenConnectModule,
    #[cfg(feature = "tailscale")]
    &foxy_tailscale::TailscaleModule,
    #[cfg(feature = "tailcat")]
    &foxy_tailcat::TailcatModule,
    // USUB balancers: rows that connect through their members (`Core::connect_plan`)
    &crate::usub::balancer::BalancerModule,
];

pub fn modules() -> &'static [&'static dyn ProtocolModule] {
    MODULES
}

pub fn module(id: &str) -> Option<&'static dyn ProtocolModule> {
    MODULES.iter().copied().find(|m| m.id() == id)
}
