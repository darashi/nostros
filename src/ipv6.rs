//! Static IPv6 configuration from the kernel command line.

use core::net::Ipv6Addr;

/// The kernel command-line parameter that sets a static IPv6 address.
pub const PARAM: &[u8] = b"nostros.ipv6=";

/// An address and default gateway from `nostros.ipv6=<address>/<prefix>,<gateway>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Static {
    pub address: Ipv6Addr,
    pub prefix: u8,
    pub gateway: Ipv6Addr,
}

/// Returns the value of the last `nostros.ipv6=` argument, if any. Every argument is searched,
/// since boot loaders differ in whether the first one is the kernel's path.
pub fn find_param<'a>(args: impl IntoIterator<Item = &'a [u8]>) -> Option<&'a [u8]> {
    args.into_iter()
        .filter_map(|arg| arg.strip_prefix(PARAM))
        .last()
}

/// Parses `<address>/<prefix>,<gateway>`. The gateway must be on-link: link-local or inside
/// the prefix.
pub fn parse_static(value: &[u8]) -> Result<Static, &'static str> {
    const SYNTAX: &str = "expected <address>/<prefix>,<gateway>";
    let value = str::from_utf8(value).map_err(|_| SYNTAX)?;
    let (cidr, gateway) = value.split_once(',').ok_or(SYNTAX)?;
    let (address, prefix) = cidr.split_once('/').ok_or(SYNTAX)?;
    let address: Ipv6Addr = address.parse().map_err(|_| "invalid address")?;
    let prefix: u8 = prefix.parse().map_err(|_| "invalid prefix length")?;
    let gateway: Ipv6Addr = gateway.parse().map_err(|_| "invalid gateway")?;
    if !(1..=128).contains(&prefix) {
        return Err("invalid prefix length");
    }
    if !is_unicast(address) || address.is_unicast_link_local() {
        return Err("address must be a unicast address outside fe80::/10");
    }
    if !is_unicast(gateway) || gateway == address {
        return Err("invalid gateway");
    }
    let mask = u128::MAX << (128 - prefix);
    if !gateway.is_unicast_link_local() && address.to_bits() & mask != gateway.to_bits() & mask {
        return Err("gateway must be link-local or inside the prefix");
    }
    Ok(Static {
        address,
        prefix,
        gateway,
    })
}

fn is_unicast(address: Ipv6Addr) -> bool {
    !(address.is_unspecified() || address.is_multicast() || address.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn finds_the_last_parameter_anywhere_on_the_command_line() {
        let args: [&[u8]; 4] = [
            b"nostros.ipv6=2001:db8::1/64,fe80::1",
            b"/boot/nostros",
            b"nostros.ipv6=2001:db8::2/64,fe80::1",
            b"other=1",
        ];
        assert_eq!(find_param(args), Some(&b"2001:db8::2/64,fe80::1"[..]));
        assert_eq!(find_param([&b"/boot/nostros"[..], b"nostros.ipv4=x"]), None);
    }

    #[test]
    fn parses_a_static_address() {
        assert_eq!(
            parse_static(b"2001:db8:1:2::abcd/64,fe80::1"),
            Ok(Static {
                address: addr("2001:db8:1:2::abcd"),
                prefix: 64,
                gateway: addr("fe80::1"),
            })
        );
        assert_eq!(
            parse_static(b"2001:db8::10/48,2001:db8:0:ffff::1"),
            Ok(Static {
                address: addr("2001:db8::10"),
                prefix: 48,
                gateway: addr("2001:db8:0:ffff::1"),
            })
        );
        assert!(parse_static(b"2001:db8::10/128,fe80::1").is_ok());
    }

    #[test]
    fn rejects_malformed_static_addresses() {
        for (value, error) in [
            (&b""[..], "expected <address>/<prefix>,<gateway>"),
            (b"2001:db8::1/64", "expected <address>/<prefix>,<gateway>"),
            (
                b"2001:db8::1,fe80::1",
                "expected <address>/<prefix>,<gateway>",
            ),
            (
                b"2001:db8::1/64,fe80::1\xff",
                "expected <address>/<prefix>,<gateway>",
            ),
            (b"2001:db8::g/64,fe80::1", "invalid address"),
            (b"192.0.2.1/24,192.0.2.254", "invalid address"),
            (b" 2001:db8::1/64,fe80::1", "invalid address"),
            (b"2001:db8::1/,fe80::1", "invalid prefix length"),
            (b"2001:db8::1/0,fe80::1", "invalid prefix length"),
            (b"2001:db8::1/129,fe80::1", "invalid prefix length"),
            (b"2001:db8::1/64,", "invalid gateway"),
            (b"2001:db8::1/64,fe80::1,x", "invalid gateway"),
            (b"2001:db8::1/64,ff02::2", "invalid gateway"),
            (b"2001:db8::1/64,2001:db8::1", "invalid gateway"),
            (
                b"::/64,fe80::1",
                "address must be a unicast address outside fe80::/10",
            ),
            (
                b"::1/128,fe80::1",
                "address must be a unicast address outside fe80::/10",
            ),
            (
                b"ff02::1/64,fe80::1",
                "address must be a unicast address outside fe80::/10",
            ),
            (
                b"fe80::5/64,fe80::1",
                "address must be a unicast address outside fe80::/10",
            ),
            (
                b"2001:db8::1/64,2001:db8:1::1",
                "gateway must be link-local or inside the prefix",
            ),
        ] {
            assert_eq!(
                parse_static(value),
                Err(error),
                "{:?}",
                value.escape_ascii()
            );
        }
    }
}
