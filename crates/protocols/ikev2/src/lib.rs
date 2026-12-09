//! IKEv2/IPsec on the OS's own VPN stack; everything but the kind is in `foxy-systemvpn-common`.

pub use foxy_systemvpn_common::SystemVpnModule;

#[allow(non_upper_case_globals)]
pub const Ikev2Module: SystemVpnModule = SystemVpnModule(foxy_module::system_vpn::Kind::Ikev2);
