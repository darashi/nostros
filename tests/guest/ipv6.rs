use std::slice;

use crate::fixture::signed;
use crate::wire::{connect, connect_to, publish, subscribe};
use crate::{AUTOCONFIGURED, Guest};

#[test]
fn router_advertisement_serves_the_relay_over_ipv6() {
    let guest = Guest::boot_dual_stack(AUTOCONFIGURED, "");
    let note = signed(1, 1_700_000_000, "over IPv6");
    let mut ws = connect_to(guest.addr6.unwrap());
    publish(&mut ws, &note, Some(true));
    assert_eq!(
        subscribe(&mut ws, "v6", &[&note.id_filter()]),
        slice::from_ref(&note)
    );
    // Both families reach the same relay.
    let mut ws = connect(&guest);
    assert_eq!(
        subscribe(&mut ws, "v4", &[&note.id_filter()]),
        slice::from_ref(&note)
    );
    let serial = guest.serial_output();
    assert!(
        serial.contains(&format!("Listening on {AUTOCONFIGURED}/64, port 80")),
        "{serial}"
    );
}

#[test]
fn static_parameter_replaces_router_advertisements() {
    let guest = Guest::boot_dual_stack("fd00::1234", "nostros.ipv6=fd00::1234/64,fe80::1");
    let note = signed(1, 1_700_000_000, "over static IPv6");
    let mut ws = connect_to(guest.addr6.unwrap());
    publish(&mut ws, &note, Some(true));
    assert_eq!(
        subscribe(&mut ws, "v6", &[&note.id_filter()]),
        slice::from_ref(&note)
    );
    let serial = guest.serial_output();
    assert!(
        serial.contains("Using IPv6 address fd00::1234/64 via fe80::1"),
        "{serial}"
    );
    assert!(
        serial.contains("Listening on fd00::1234/64, port 80"),
        "{serial}"
    );
    // The guest ignored the advertised prefix.
    assert!(!serial.contains(AUTOCONFIGURED), "{serial}");
}
