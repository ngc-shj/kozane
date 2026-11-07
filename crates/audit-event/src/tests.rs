#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::arithmetic_side_effects)]

extern crate std;

use std::vec::Vec;

use super::*;

fn run(c: &mut Coalescer, ev: Event, n: u32, out: &mut Vec<Record>) {
    for _ in 0..n {
        let _ = c.record(ev, |r| {
            out.push(r);
            true
        });
    }
}

#[test]
fn first_occurrence_emits() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::ArpReplied, 1, &mut out);
    assert_eq!(out, [Record { code: 0x0001, _reserved: 0, a: 1, b: 0 }]);
}

#[test]
fn second_through_sixty_fourth_do_not_emit() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::UdpEchoed, 64, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn sixty_fifth_emits_with_running_total() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::UdpEchoed, 65, &mut out);
    assert_eq!(out.iter().map(|r| r.a).collect::<Vec<_>>(), [1, 65]);
}

#[test]
fn kinds_are_counted_independently() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::FrameDropped { reason: 3 }, 2, &mut out);
    run(&mut c, Event::FrameDropped { reason: 4 }, 1, &mut out);
    let codes: Vec<_> = out.iter().map(|r| r.code).collect();
    assert_eq!(codes, [FRAME_DROPPED_BASE | 3, FRAME_DROPPED_BASE | 4]);
}

#[test]
fn full_ring_counts_overflow_and_next_push_carries_it() {
    let mut c = Coalescer::new();
    // Ring full for the first occurrence of two kinds.
    let _ = c.record(Event::ArpReplied, |_| false);
    let _ = c.record(Event::UdpEchoed, |_| false);
    assert_eq!(c.overflow(), 2);
    let mut got = None;
    let _ = c.record(Event::RingCorrupt, |r| {
        got = Some(r);
        true
    });
    assert_eq!(got.unwrap().b, 2);
    assert_eq!(c.overflow(), 0);
}

#[test]
fn out_of_range_drop_reason_is_clamped_not_aliased_to_other_events() {
    let ev = Event::FrameDropped { reason: 0xffff };
    assert_eq!(ev.code(), FRAME_DROPPED_BASE | 0x3f);
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, ev, 1, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn flood_of_k_events_yields_ceil_k_over_64_records() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::FrameDropped { reason: 1 }, 1000, &mut out);
    assert_eq!(out.len(), 1000usize.div_ceil(64));
    assert_eq!(out.last().unwrap().a % 64, 1);
}

#[test]
fn record_reports_offered_even_when_ring_is_full() {
    // The caller notifies audit on every offer; a full ring must still
    // produce a notification so audit wakes and drains it.
    let mut c = Coalescer::new();
    assert!(c.record(Event::ArpReplied, |_| false));
}

#[test]
fn record_reports_not_offered_while_coalescing() {
    let mut c = Coalescer::new();
    assert!(c.record(Event::ArpReplied, |_| true));
    assert!(!c.record(Event::ArpReplied, |_| true));
}

#[test]
fn every_fixed_event_round_trips_through_its_code() {
    for ev in Event::FIXED {
        assert_eq!(Event::from_fixed_code(ev.code()), Some(ev));
    }
}

#[test]
fn fixed_codes_are_distinct_and_outside_frame_dropped_range() {
    let codes: Vec<u16> = Event::FIXED.iter().map(|e| e.code()).collect();
    for (i, a) in codes.iter().enumerate() {
        assert!(*a < FRAME_DROPPED_BASE);
        assert!(!codes[i + 1..].contains(a));
    }
}

#[test]
fn fixed_list_names_every_non_parameterised_variant() {
    // Exhaustive match: a new variant must be classified here, and if it
    // is fixed, added to FIXED (checked by the count).
    let fixed = |e: Event| match e {
        Event::ArpReplied
        | Event::UdpEchoed
        | Event::RingCorrupt
        | Event::RxNoBuffer
        | Event::TxNoBuffer
        | Event::BadDescriptor
        | Event::NotForUs
        | Event::NoService
        | Event::Spoofed
        | Event::DeviceFault
        | Event::FrameTooLong
        | Event::HandshakeOk
        | Event::HandshakeUnknownPeer
        | Event::HandshakeDecrypt
        | Event::HandshakeReplay
        | Event::HandshakeFlood
        | Event::HandshakeKeyRefused
        | Event::HandshakeOther
        | Event::WgBadMessage
        | Event::WgBadMac1
        | Event::WgRateLimited
        | Event::SessionInstalled
        | Event::SessionCollision
        | Event::TransportRejected
        | Event::SpoofedSource
        | Event::NoSession
        | Event::UnknownNeighbor
        | Event::SessionPromoted
        | Event::SessionExpired
        | Event::HandshakeKeyRateLimited
        | Event::TransportUnknownIndex
        | Event::WgUnderLoad
        | Event::WgLoadCleared
        | Event::WgCookieSent
        | Event::WgCookieSuppressed
        | Event::WgCookieDropped
        | Event::WgMac2Accepted
        | Event::CookieSecretExpired
        | Event::CookieSecretUnavailable
        | Event::ArpSuppressed
        | Event::HandshakePskMissing
        | Event::HandshakePskStale
        | Event::RpBadMac
        | Event::RpRateLimited
        | Event::RpTypeDropped
        | Event::RpInitHello
        | Event::RpBiscuitReplay
        | Event::RpPskExported
        | Event::RpPskInstallFailed
        | Event::RpRngFailed
        | Event::RpDecapsRateLimited
        | Event::RpPqRecordStuck
        | Event::RpPqSyncDead
        | Event::RpUnderLoad
        | Event::RpLoadCleared
        | Event::RpCookieSecretExpired
        | Event::RpCookieSecretUnavailable
        | Event::RpCookieReplySent
        | Event::RpCookieAccepted
        | Event::RpCookieSuppressed
        | Event::Ready
        | Event::BackendUnavailable
        | Event::RpUnfinishedLoad
        | Event::TpmCapFailed => true,
        Event::FrameDropped { .. }
        | Event::TcpLimited { .. }
        | Event::TlsRefused { .. }
        | Event::TlsClosed { .. }
        | Event::HttpRefused { .. }
        | Event::TlsTimeout { .. }
        | Event::RpCostHighWater { .. }
        | Event::StackHighWater { .. }
        | Event::Halted { .. }
        | Event::KeyUnavailable { .. }
        | Event::KeyStackHighWater { .. }
        | Event::KeyWaitHighWater { .. }
        | Event::TlsSignHighWater { .. }
        | Event::PolicyAccepted { .. }
        | Event::ReleaseSeq { .. }
        | Event::PolicyUnavailable { .. }
        | Event::PolicyRejected { .. }
        | Event::PolicyLogged { .. }
        | Event::PolicyLoggedSizeHigh { .. }
        | Event::PolicyLoggedRoot { .. }
        | Event::InnerDenied { .. }
        | Event::PeerHandshake { .. }
        | Event::PeerEndpointIp { .. }
        | Event::PeerEndpointPort { .. } => false,
    };
    assert!(Event::FIXED.iter().all(|e| fixed(*e)));
    assert_eq!(Event::FIXED.len(), 64);
}

#[test]
fn never_coalesced_kind_emits_every_occurrence() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::WgUnderLoad, 65, &mut out);
    assert_eq!(out.len(), 65);
    assert_eq!(out[1], Record { code: Event::WgUnderLoad.code(), _reserved: 0, a: 2, b: 0 });
    assert_eq!(out[64].a, 65);
}

#[test]
fn coalesced_cookie_kind_does_not_emit_its_second_occurrence() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::WgCookieSent, 2, &mut out);
    assert_eq!(out.iter().map(|r| r.a).collect::<Vec<_>>(), [1]);
}

#[test]
fn arp_suppressed_is_coalesced_and_counted_apart_from_arp_replied() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::ArpReplied, 1, &mut out);
    run(&mut c, Event::ArpSuppressed, 65, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(0x0001, 1), (0x003c, 1), (0x003c, 65)]);
}

#[test]
fn only_state_edge_kinds_are_never_coalesced() {
    let never: Vec<Event> = Event::FIXED.iter().copied().filter(|e| !e.is_coalesced()).collect();
    assert_eq!(
        never,
        [
            Event::WgUnderLoad,
            Event::WgLoadCleared,
            Event::CookieSecretExpired,
            Event::CookieSecretUnavailable,
            Event::RpPqRecordStuck,
            Event::RpPqSyncDead,
            Event::RpUnderLoad,
            Event::RpLoadCleared,
            Event::RpCookieSecretExpired,
            Event::RpCookieSecretUnavailable,
            Event::Ready,
            Event::RpUnfinishedLoad,
            Event::TpmCapFailed,
        ]
    );
    assert!(Event::FrameDropped { reason: 0 }.is_coalesced());
    assert!(!Event::RpCostHighWater { us: 0 }.is_coalesced());
}

#[test]
fn never_coalesced_kind_is_counted_apart_from_coalesced_ones() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::WgCookieDropped, 1000, &mut out);
    run(&mut c, Event::CookieSecretUnavailable, 1, &mut out);
    assert_eq!(out.len(), 1000usize.div_ceil(64) + 1);
    let last = out.last().unwrap();
    assert_eq!((last.code, last.a), (Event::CookieSecretUnavailable.code(), 1));
}

#[test]
fn decode_classifies_fixed_dropped_and_unknown_codes() {
    assert_eq!(decode(Event::NoService.code()), Decoded::Fixed(Event::NoService));
    assert_eq!(decode(FRAME_DROPPED_BASE | 11), Decoded::FrameDropped(11));
    assert_eq!(decode(0x7777), Decoded::Unknown);
    assert_eq!(decode(FRAME_DROPPED_BASE + 0x40), Decoded::Unknown);
    // Upper edge of the FrameDropped range, and the first code after the
    // fixed range.
    assert_eq!(decode(FRAME_DROPPED_BASE + 0x3f), Decoded::FrameDropped(0x3f));
    assert_eq!(decode(0x0019), Decoded::Unknown);
    assert_eq!(decode(0x0049), Decoded::Fixed(Event::RpPqRecordStuck));
    assert_eq!(decode(0x004a), Decoded::Fixed(Event::RpPqSyncDead));
    assert_eq!(decode(0x0051), Decoded::Fixed(Event::RpCookieSuppressed));
    assert_eq!(decode(0x0052), Decoded::StackHighWater);
    assert_eq!(decode(0x0053), Decoded::Fixed(Event::Ready));
    assert_eq!(decode(0x0054), Decoded::Halted);
    assert_eq!(decode(0x0055), Decoded::KeyUnavailable);
    assert_eq!(decode(0x0056), Decoded::KeyStackHighWater);
    assert_eq!(decode(0x0057), Decoded::KeyWaitHighWater);
    assert_eq!(decode(0x0058), Decoded::TlsSignHighWater);
    assert_eq!(decode(0x0059), Decoded::Fixed(Event::BackendUnavailable));
    assert_eq!(decode(0x005a), Decoded::Fixed(Event::RpUnfinishedLoad));
    assert_eq!(decode(0x005b), Decoded::Fixed(Event::TpmCapFailed));
    assert_eq!(decode(0x005c), Decoded::Unknown);
}

#[test]
fn ready_is_emitted_on_every_occurrence_and_decodes_as_itself() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::Ready, 2, &mut out);
    assert_eq!(out.iter().map(|r| (r.code, r.a)).collect::<Vec<_>>(), [(0x0053, 1), (0x0053, 2)]);
    assert_eq!(Event::Ready.name(), "Ready");
    assert_eq!(decode(Event::Ready.code()), Decoded::Fixed(Event::Ready));
}

#[test]
fn halted_carries_its_reason_not_a_count() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::Halted { reason: 3 }, 2, &mut out);
    assert_eq!(out, [Record { code: HALTED, _reserved: 0, a: 3, b: 0 }; 2]);
    assert_eq!(decode(HALTED), Decoded::Halted);
}

#[test]
fn key_unavailable_carries_the_boot_error_code_not_a_count() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::KeyUnavailable { code: 7 }, 2, &mut out);
    assert_eq!(out, [Record { code: KEY_UNAVAILABLE, _reserved: 0, a: 7, b: 0 }; 2]);
    assert_eq!(decode(KEY_UNAVAILABLE), Decoded::KeyUnavailable);
}

#[test]
fn key_stack_high_water_is_its_own_kind_apart_from_the_producers_mark() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::StackHighWater { bytes: 61_808 }, 1, &mut out);
    run(&mut c, Event::KeyStackHighWater { bytes: 100_096 }, 1, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(STACK_HIGH_WATER, 61_808), (KEY_STACK_HIGH_WATER, 100_096)]);
    assert!(!Event::KeyStackHighWater { bytes: 0 }.is_coalesced());
    assert_eq!(decode(KEY_STACK_HIGH_WATER), Decoded::KeyStackHighWater);
}

/// M6 plan C5 (T-N7): `hs`'s key-wait mark, a value event of its own,
/// gated like the Rosenpass cost.
#[test]
fn key_wait_high_water_carries_microseconds_and_is_gated_like_the_cost() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::KeyWaitHighWater { us: 12_345 }, 65, &mut out);
    assert_eq!(out.len(), 65);
    assert!(out.iter().all(|r| (r.code, r.a) == (KEY_WAIT_HIGH_WATER, 12_345)));
    assert_eq!(decode(KEY_WAIT_HIGH_WATER), Decoded::KeyWaitHighWater);
    assert_eq!(Event::KeyWaitHighWater { us: 1 }.name(), "KeyWaitHighWater");
    let mut hw = CostHighWater::key_wait();
    let got: Vec<Event> = [1_000, 1_100, 1_125, 900].into_iter().filter_map(|us| hw.observe(us)).collect();
    assert_eq!(got, [Event::KeyWaitHighWater { us: 1_000 }, Event::KeyWaitHighWater { us: 1_125 }]);
}

#[test]
fn m5_codes_are_distinct_from_every_other_code() {
    let m5 = [HALTED, KEY_UNAVAILABLE, KEY_STACK_HIGH_WATER, KEY_WAIT_HIGH_WATER];
    let mut others: Vec<u16> = Event::FIXED.iter().map(|e| e.code()).collect();
    others.extend([COST_HIGH_WATER, STACK_HIGH_WATER]);
    for (i, c) in m5.iter().enumerate() {
        assert!(*c < FRAME_DROPPED_BASE);
        assert!(!others.contains(c));
        assert!(!m5[i + 1..].contains(c));
    }
}

#[test]
fn stack_high_water_carries_its_bytes_and_is_never_coalesced() {
    let ev = Event::StackHighWater { bytes: 61_808 };
    assert_eq!(ev.code(), STACK_HIGH_WATER);
    assert_eq!(ev.value(), Some(61_808));
    assert!(!ev.is_coalesced());
    assert_eq!(decode(ev.code()), Decoded::StackHighWater);
}

#[test]
fn unknown_codes_share_one_coalesced_counter() {
    let mut u = UnknownCodes::new();
    let due: Vec<u32> = (0..130).filter_map(|_| u.record()).collect();
    assert_eq!(due, [1, 65, 129]);
}

#[test]
fn cost_high_water_record_carries_the_exact_cost_not_a_count() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::RpCostHighWater { us: 123_457 }, 1, &mut out);
    run(&mut c, Event::RpCostHighWater { us: 200_001 }, 1, &mut out);
    assert_eq!(
        out,
        [
            Record { code: COST_HIGH_WATER, _reserved: 0, a: 123_457, b: 0 },
            Record { code: COST_HIGH_WATER, _reserved: 0, a: 200_001, b: 0 },
        ]
    );
}

#[test]
fn cost_high_water_is_never_coalesced() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::RpCostHighWater { us: 7 }, 65, &mut out);
    assert_eq!(out.len(), 65);
    assert!(out.iter().all(|r| r.a == 7));
}

#[test]
fn cost_high_water_code_is_distinct_and_decodes_as_its_own_kind() {
    assert!(Event::FIXED.iter().all(|e| e.code() != COST_HIGH_WATER));
    assert_eq!(Event::RpCostHighWater { us: 1 }.code(), COST_HIGH_WATER);
    assert_eq!(decode(COST_HIGH_WATER), Decoded::CostHighWater);
    assert_eq!(Event::RpCostHighWater { us: 1 }.name(), "RpCostHighWater");
}

#[test]
fn cost_high_water_does_not_share_a_counter_with_fixed_kinds() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::RpInitHello, 2, &mut out);
    run(&mut c, Event::RpCostHighWater { us: 9 }, 1, &mut out);
    run(&mut c, Event::FrameDropped { reason: 0x3f }, 1, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(Event::RpInitHello.code(), 1), (COST_HIGH_WATER, 9), (FRAME_DROPPED_BASE | 0x3f, 1)]);
}

#[test]
fn stack_high_water_is_never_coalesced_and_keeps_its_own_slot() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::StackHighWater { bytes: 61_696 }, 65, &mut out);
    assert_eq!(out.len(), 65);
    assert!(out.iter().all(|r| r.code == STACK_HIGH_WATER && r.a == 61_696));
    let mut out = Vec::new();
    run(&mut c, Event::RpCostHighWater { us: 9 }, 1, &mut out);
    run(&mut c, Event::StackHighWater { bytes: 4 }, 1, &mut out);
    run(&mut c, Event::RpInitHello, 1, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(COST_HIGH_WATER, 9), (STACK_HIGH_WATER, 4), (Event::RpInitHello.code(), 1)]);
}

fn emitted(costs: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let mut hw = CostHighWater::new();
    costs.into_iter().filter_map(|us| hw.observe(us)).map(|e| e.value().unwrap()).collect()
}

#[test]
fn first_cost_always_emits() {
    assert_eq!(emitted([5_000]), [5_000]);
}

#[test]
fn monotone_costs_emit_at_most_log_one_and_an_eighth_of_the_range_plus_one() {
    let (min, max) = (1_000u32, 64_000u32);
    let got = emitted(min..=max);
    let bound = ((f64::from(max) / f64::from(min)).ln() / 1.125f64.ln()).ceil() as usize + 1;
    assert!(got.len() <= bound, "{} events > bound {bound}", got.len());
    // Each emission is at least 1/8 above the one before it.
    assert!(got.windows(2).all(|w| u64::from(w[1]) * 8 >= u64::from(w[0]) * 9));
    // The last emitted value is within 1/8 of the true maximum.
    let last = *got.last().unwrap();
    assert!(u64::from(max) * 8 < u64::from(last) * 9, "last {last} too far below {max}");
}

#[test]
fn a_rise_inside_one_power_of_two_bucket_still_emits() {
    // 1100 and 1240 both lie in [1024, 2048): a log2-bucket gate would
    // stay silent, the 1/8 rule must not.
    assert_eq!(emitted([1_100, 1_240]), [1_100, 1_240]);
}

#[test]
fn rise_of_exactly_one_eighth_emits_and_just_below_does_not() {
    assert_eq!(emitted([1_000, 1_124]), [1_000]);
    assert_eq!(emitted([1_000, 1_125]), [1_000, 1_125]);
}

#[test]
fn the_gate_compares_with_the_last_emitted_value_not_the_last_seen() {
    // 1100 and 1200 are each less than 1/8 above their predecessor, but
    // 1200 is at least 1/8 above the last emission (1000), so it fires.
    assert_eq!(emitted([1_000, 1_100, 1_200]), [1_000, 1_200]);
}

#[test]
fn lower_or_equal_costs_never_emit() {
    assert_eq!(emitted([1_000, 1_000, 999, 1]), [1_000]);
}

#[test]
fn a_run_of_zero_costs_emits_once() {
    assert_eq!(emitted([0, 0, 0]), [0]);
}

#[test]
fn a_lost_cost_record_is_offered_again_at_the_same_cost() {
    let mut h = CostHighWater::new();
    let mut offered = Vec::new();
    h.observe_with(1_000, |e| {
        offered.push(e);
        true
    });
    // 2 000 is due but the ring is full: the mark must not move.
    h.observe_with(2_000, |e| {
        offered.push(e);
        false
    });
    h.observe_with(2_000, |e| {
        offered.push(e);
        true
    });
    assert_eq!(
        offered,
        [Event::RpCostHighWater { us: 1_000 }, Event::RpCostHighWater { us: 2_000 }, Event::RpCostHighWater { us: 2_000 }]
    );
}

#[test]
fn a_delivered_cost_record_moves_the_mark() {
    let mut h = CostHighWater::new();
    h.observe_with(2_000, |_| true);
    let mut offered = 0;
    // Below 2 000 + 1/8: not due once 2 000 was delivered.
    h.observe_with(2_249, |_| {
        offered += 1;
        true
    });
    assert_eq!(offered, 0);
}

#[test]
fn record_delivered_reports_what_reached_the_ring() {
    let mut c = Coalescer::new();
    let ev = Event::RpCostHighWater { us: 5 };
    assert_eq!(c.record_delivered(ev, |_| true), (true, true));
    assert_eq!(c.record_delivered(ev, |_| false), (true, false), "a full ring is offered, not delivered");
    // A coalesced event between emissions is neither.
    let co = Event::RpPskExported;
    assert_eq!(c.record_delivered(co, |_| true), (true, true));
    let mut pushed = false;
    assert_eq!(
        c.record_delivered(co, |_| {
            pushed = true;
            true
        }),
        (false, false)
    );
    assert!(!pushed, "a coalesced-away event is not offered to the ring");
}

#[test]
fn tcp_limited_kinds_are_coalesced_and_counted_apart() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::TcpLimited { kind: TCP_LIMIT_SYN_GLOBAL }, 65, &mut out);
    run(&mut c, Event::TcpLimited { kind: TCP_LIMIT_SYN_SOURCE }, 1, &mut out);
    run(&mut c, Event::TcpLimited { kind: TCP_LIMIT_DATA }, 1, &mut out);
    run(&mut c, Event::FrameDropped { reason: 1 }, 1, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(
        got,
        [
            (TCP_LIMITED_BASE + 1, 1),
            (TCP_LIMITED_BASE + 1, 65),
            (TCP_LIMITED_BASE, 1),
            (TCP_LIMITED_BASE + 2, 1),
            (FRAME_DROPPED_BASE + 1, 1),
        ]
    );
}

#[test]
fn tcp_limited_decodes_inside_its_range_and_clamps_outside() {
    for k in [TCP_LIMIT_SYN_SOURCE, TCP_LIMIT_SYN_GLOBAL, TCP_LIMIT_DATA] {
        assert_eq!(decode(Event::TcpLimited { kind: k }.code()), Decoded::TcpLimited(k));
        assert!(TCP_LIMIT_NAMES.get(usize::from(k)).is_some());
    }
    assert_eq!(Event::TcpLimited { kind: 0xffff }.code(), TCP_LIMITED_BASE + 0x1f);
    assert_eq!(decode(TCP_LIMITED_BASE + 0x1f), Decoded::TcpLimited(0x1f));
    assert_eq!(decode(TCP_LIMITED_BASE + 0x20), Decoded::TlsRefused(0));
    assert_eq!(decode(TCP_LIMITED_BASE - 1), Decoded::Unknown);
    assert_eq!(Event::TcpLimited { kind: 0 }.name(), "TcpLimited");
    assert!(Event::TcpLimited { kind: 0 }.is_coalesced());
}

#[test]
fn m6_code_ranges_are_disjoint_from_each_other_and_from_every_other_code() {
    let ranges = [
        (FRAME_DROPPED_BASE, 0x40),
        (TCP_LIMITED_BASE, 0x20),
        (TLS_REFUSED_BASE, 0x20),
        (TLS_CLOSED_BASE, 0x20),
        (HTTP_REFUSED_BASE, 0x20),
        (TLS_TIMEOUT_BASE, 0x20),
    ];
    for (i, (a, n)) in ranges.iter().enumerate() {
        for (b, m) in &ranges[i + 1..] {
            assert!(a + n <= *b || b + m <= *a, "{a:#x} overlaps {b:#x}");
        }
    }
    let mut singles: Vec<u16> = Event::FIXED.iter().map(|e| e.code()).collect();
    singles.extend([
        COST_HIGH_WATER,
        STACK_HIGH_WATER,
        HALTED,
        KEY_UNAVAILABLE,
        KEY_STACK_HIGH_WATER,
        KEY_WAIT_HIGH_WATER,
        TLS_SIGN_HIGH_WATER,
    ]);
    assert!(singles.iter().all(|c| *c < FRAME_DROPPED_BASE));
    for (i, c) in singles.iter().enumerate() {
        assert!(!singles[i + 1..].contains(c), "{c:#x} twice");
    }
}

/// M6 plan C10: each `tls` kind is coalesced per value, apart from the
/// others and from `FrameDropped`.
#[test]
fn tls_kinds_are_coalesced_per_value_and_counted_apart() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::TlsRefused { reason: 17 }, 65, &mut out);
    run(&mut c, Event::TlsRefused { reason: 16 }, 1, &mut out);
    run(&mut c, Event::TlsClosed { reason: 17 }, 1, &mut out);
    run(&mut c, Event::HttpRefused { status: 1 }, 1, &mut out);
    run(&mut c, Event::TlsTimeout { stage: 0 }, 2, &mut out);
    run(&mut c, Event::FrameDropped { reason: 17 }, 1, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(
        got,
        [
            (TLS_REFUSED_BASE + 17, 1),
            (TLS_REFUSED_BASE + 17, 65),
            (TLS_REFUSED_BASE + 16, 1),
            (TLS_CLOSED_BASE + 17, 1),
            (HTTP_REFUSED_BASE + 1, 1),
            (TLS_TIMEOUT_BASE, 1),
            (FRAME_DROPPED_BASE + 17, 1),
        ]
    );
}

/// One `tls` kind: every named value decodes as itself, larger ones encode
/// to `TLS_KIND_UNKNOWN` (never onto the range's last code, a real one for
/// `TlsRefused`), and the kind is a coalesced count.
fn check_tls_kind(event: fn(u16) -> Event, decoded: fn(u16) -> Decoded, base: u16, names: &[&str]) {
    assert!(names.len() <= 32);
    for v in 0..u16::try_from(names.len()).unwrap() {
        assert_eq!(decode(event(v).code()), decoded(v));
    }
    assert_eq!(event(0x1f).code(), base + 0x1f);
    assert_eq!(decode(base + 0x1f), decoded(0x1f));
    for v in [0x20, 0x21, 0xffff] {
        assert_eq!(event(v).code(), TLS_KIND_UNKNOWN, "{v:#x}");
    }
    assert!(event(0).is_coalesced());
    assert_eq!(event(0).value(), None);
}

#[test]
fn tls_kinds_decode_inside_their_ranges_and_go_unknown_outside() {
    check_tls_kind(|v| Event::TlsRefused { reason: v }, Decoded::TlsRefused, TLS_REFUSED_BASE, &TLS_REFUSED_NAMES);
    check_tls_kind(|v| Event::TlsClosed { reason: v }, Decoded::TlsClosed, TLS_CLOSED_BASE, &TLS_CLOSED_NAMES);
    check_tls_kind(|v| Event::HttpRefused { status: v }, Decoded::HttpRefused, HTTP_REFUSED_BASE, &HTTP_REFUSED_NAMES);
    check_tls_kind(|v| Event::TlsTimeout { stage: v }, Decoded::TlsTimeout, TLS_TIMEOUT_BASE, &TLS_TIMEOUT_NAMES);
    assert_eq!(TLS_KIND_UNKNOWN, TLS_TIMEOUT_BASE + 0x20);
    assert_eq!(decode(TLS_KIND_UNKNOWN), Decoded::Unknown);
    assert_eq!(Event::TlsRefused { reason: 0 }.name(), "TlsRefused");
    assert_eq!(Event::TlsTimeout { stage: 0 }.name(), "TlsTimeout");
}

/// M6 plan C5: `tls`'s sign time, a value event gated like the key wait.
#[test]
fn tls_sign_high_water_carries_microseconds_and_is_gated_like_the_cost() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::TlsSignHighWater { us: 4_321 }, 65, &mut out);
    assert_eq!(out.len(), 65);
    assert!(out.iter().all(|r| (r.code, r.a) == (TLS_SIGN_HIGH_WATER, 4_321)));
    assert_eq!(Event::TlsSignHighWater { us: 1 }.name(), "TlsSignHighWater");
    let mut hw = CostHighWater::tls_sign();
    let got: Vec<Event> = [1_000, 1_100, 1_125].into_iter().filter_map(|us| hw.observe(us)).collect();
    assert_eq!(got, [Event::TlsSignHighWater { us: 1_000 }, Event::TlsSignHighWater { us: 1_125 }]);
}

#[test]
fn backend_unavailable_is_coalesced_on_its_own_counter() {
    // M6 plan C10: an attacker can drive it (a backend kept down), so it
    // is coalesced, on a slot of its own (the first drop reason's follows
    // the fixed ones).
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::FrameDropped { reason: 0 }, 1, &mut out);
    run(&mut c, Event::BackendUnavailable, 65, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(FRAME_DROPPED_BASE, 1), (0x0059, 1), (0x0059, 65)]);
    assert_eq!(Event::BackendUnavailable.name(), "BackendUnavailable");
}

#[test]
fn rp_unfinished_load_is_an_edge_on_its_own_counter() {
    // Post-M6 plan P1, A1: raised with `RpUnderLoad` when the unfinished meter
    // engaged load, so every occurrence is emitted and counted apart.
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::RpUnderLoad, 1, &mut out);
    run(&mut c, Event::RpUnfinishedLoad, 2, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(0x004b, 1), (0x005a, 1), (0x005a, 2)]);
    assert_eq!(Event::RpUnfinishedLoad.name(), "RpUnfinishedLoad");
}

/// An out-of-range `tls` value is counted on its own, not with the last
/// real code (`TlsRefused` 31 is `Closed`), whichever kind it came from.
#[test]
fn out_of_range_tls_values_are_counted_apart_from_every_real_code() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::TlsRefused { reason: 31 }, 1, &mut out);
    run(&mut c, Event::TlsRefused { reason: 32 }, 1, &mut out);
    run(&mut c, Event::TlsTimeout { stage: 0xffff }, 64, &mut out);
    run(&mut c, Event::TlsRefused { reason: 31 }, 64, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(TLS_REFUSED_BASE + 31, 1), (TLS_KIND_UNKNOWN, 1), (TLS_KIND_UNKNOWN, 65), (TLS_REFUSED_BASE + 31, 65)]);
}

#[test]
fn tpm_cap_failed_is_emitted_on_every_occurrence_on_its_own_counter() {
    // Post-M6 plan P3: an edge (once per boot, then the producer halts),
    // never coalesced away, counted apart from the fixed kind before it.
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::RpUnfinishedLoad, 1, &mut out);
    run(&mut c, Event::TpmCapFailed, 2, &mut out);
    let got: Vec<_> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(got, [(0x005a, 1), (0x005b, 1), (0x005b, 2)]);
    assert_eq!(Event::TpmCapFailed.name(), "TpmCapFailed");
}

// M8 plan C9, C10 (F41, F45): the `policy` PD's lines.

/// Per slot, every real reason decodes as itself, the reserved last code
/// as `Unknown`, and an out-of-range reason encodes to that reserved code.
#[test]
fn policy_rejected_decodes_each_slots_reasons_and_reserves_its_last_code() {
    for slot in 0..POLICY_SLOTS {
        for reason in 0..POLICY_REASONS {
            let code = Event::PolicyRejected { slot, reason, version: 7 }.code();
            assert_eq!(decode(code), Decoded::PolicyRejected { slot, reason }, "slot {slot} reason {reason}");
        }
        let reserved = POLICY_REJECTED_BASE + slot * POLICY_REASON_CODES + POLICY_REASONS;
        assert_eq!(decode(reserved), Decoded::Unknown, "slot {slot}");
        for reason in [POLICY_REASONS, POLICY_REASONS + 1, u16::MAX] {
            assert_eq!(Event::PolicyRejected { slot, reason, version: 0 }.code(), reserved, "slot {slot} reason {reason}");
        }
    }
}

#[test]
fn policy_rejected_with_an_out_of_range_slot_encodes_to_its_own_unknown() {
    for slot in [POLICY_SLOTS, 3, u16::MAX] {
        for reason in [0, POLICY_REASONS - 1, u16::MAX] {
            assert_eq!(Event::PolicyRejected { slot, reason, version: 0 }.code(), POLICY_REJECTED_UNKNOWN);
        }
    }
    assert_eq!(decode(POLICY_REJECTED_UNKNOWN), Decoded::Unknown);
    assert_eq!(POLICY_REJECTED_UNKNOWN, POLICY_REJECTED_BASE + 2 * POLICY_REASON_CODES);
}

#[test]
fn policy_unavailable_decodes_every_reason_and_reserves_its_last_code() {
    for reason in 0..POLICY_REASONS {
        let code = Event::PolicyUnavailable { reason, current: 3 }.code();
        assert_eq!(decode(code), Decoded::PolicyUnavailable(reason), "{reason}");
    }
    let reserved = POLICY_UNAVAILABLE_BASE + POLICY_REASONS;
    assert_eq!(decode(reserved), Decoded::Unknown);
    for reason in [POLICY_REASONS, u16::MAX] {
        assert_eq!(Event::PolicyUnavailable { reason, current: 0 }.code(), reserved);
    }
}

#[test]
fn policy_accepted_decodes_both_slots_and_reserves_its_last_code() {
    assert_eq!(decode(Event::PolicyAccepted { slot: 0, version: 1 }.code()), Decoded::PolicyAccepted(0));
    assert_eq!(decode(Event::PolicyAccepted { slot: 1, version: 1 }.code()), Decoded::PolicyAccepted(1));
    let reserved = POLICY_ACCEPTED_BASE + POLICY_SLOTS;
    assert_eq!(decode(reserved), Decoded::Unknown);
    for slot in [POLICY_SLOTS, u16::MAX] {
        assert_eq!(Event::PolicyAccepted { slot, version: 0 }.code(), reserved);
    }
    assert_eq!(decode(Event::ReleaseSeq { seq: 1 }.code()), Decoded::ReleaseSeq);
}

/// The value rides in `a`, never a running total; `b` stays the lost count.
#[test]
fn policy_events_carry_their_value_in_a_and_are_never_coalesced() {
    let events = [
        (Event::PolicyAccepted { slot: 1, version: 41 }, 41),
        (Event::ReleaseSeq { seq: 9 }, 9),
        (Event::PolicyUnavailable { reason: 3, current: 5 }, 5),
        (Event::PolicyRejected { slot: 0, reason: 2, version: 6 }, 6),
        (Event::PolicyLogged { log: 1, size_low: 7 }, 7),
        (Event::PolicyLoggedSizeHigh { size_high: 8 }, 8),
        (Event::PolicyLoggedRoot { index: 3, word: 0xdead_beef }, 0xdead_beef),
    ];
    for (ev, a) in events {
        let mut c = Coalescer::new();
        let mut out = Vec::new();
        run(&mut c, ev, 2, &mut out);
        assert_eq!(out.len(), 2, "{}", ev.name());
        assert!(out.iter().all(|r| r.a == a && r.b == 0 && r.code == ev.code()), "{}", ev.name());
        assert!(!ev.is_coalesced());
    }
}

/// `StateRefused` is a reason code of its own (no sentinel current value),
/// and `Unlogged` (M10 plan C3) is appended after it.
#[test]
fn state_refused_keeps_its_code_and_unlogged_is_the_last_reason() {
    assert_eq!(POLICY_REASON_NAMES[usize::from(POLICY_STATE_REFUSED)], "StateRefused");
    assert_eq!(POLICY_STATE_REFUSED, 11);
    assert_eq!(POLICY_REASON_NAMES[12], "Unlogged");
    assert_eq!(POLICY_REASONS - 1, 12);
    assert_eq!(decode(POLICY_UNAVAILABLE_BASE + POLICY_STATE_REFUSED), Decoded::PolicyUnavailable(POLICY_STATE_REFUSED));
}

/// Every policy range and `POLICY_REJECTED_UNKNOWN` lie apart from each
/// other and from every older code (the M6 test's ranges and singles).
#[test]
fn policy_code_ranges_are_disjoint_from_each_other_and_from_every_other_code() {
    let ranges = [
        (FRAME_DROPPED_BASE, 0x40),
        (TCP_LIMITED_BASE, 0x20),
        (TLS_REFUSED_BASE, 0x20),
        (TLS_CLOSED_BASE, 0x20),
        (HTTP_REFUSED_BASE, 0x20),
        (TLS_TIMEOUT_BASE, 0x20),
        (TLS_KIND_UNKNOWN, 1),
        (POLICY_ACCEPTED_BASE, POLICY_SLOTS + 1),
        (RELEASE_SEQ, 1),
        (POLICY_UNAVAILABLE_BASE, POLICY_REASONS + 1),
        (POLICY_REJECTED_BASE, POLICY_SLOTS * POLICY_REASON_CODES),
        (POLICY_REJECTED_UNKNOWN, 1),
        (INNER_DENIED_BASE, INNER_PEERS * INNER_REASONS),
        (INNER_DENIED_UNKNOWN, 1),
        (PEER_HANDSHAKE_BASE, PEERS + 1),
        (PEER_ENDPOINT_IP_BASE, PEERS + 1),
        (PEER_ENDPOINT_PORT_BASE, PEERS + 1),
        (POLICY_LOGGED_BASE, POLICY_LOGS + 1),
        (POLICY_LOGGED_SIZE_HIGH, 1),
        (POLICY_LOGGED_ROOT_BASE, POLICY_ROOT_WORDS + 1),
    ];
    for (i, (a, n)) in ranges.iter().enumerate() {
        for (b, m) in &ranges[i + 1..] {
            assert!(a + n <= *b || b + m <= *a, "{a:#x} overlaps {b:#x}");
        }
    }
    let low = ranges.iter().map(|(a, _)| *a).min().unwrap();
    assert!(Event::FIXED.iter().all(|e| e.code() < low));
    for c in [COST_HIGH_WATER, STACK_HIGH_WATER, HALTED, KEY_UNAVAILABLE, KEY_STACK_HIGH_WATER, KEY_WAIT_HIGH_WATER, TLS_SIGN_HIGH_WATER] {
        assert!(c < low, "{c:#x}");
    }
}

/// Each policy code counts in a slot of its own, apart from every other
/// kind's (a policy record never moves another kind's running total).
#[test]
fn policy_events_have_their_own_counter_slots() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::PolicyRejected { slot: 1, reason: POLICY_REASONS - 1, version: 0 }, 1, &mut out);
    run(&mut c, Event::PolicyRejected { slot: 9, reason: 0, version: 0 }, 1, &mut out);
    run(&mut c, Event::ArpReplied, 1, &mut out);
    run(&mut c, Event::TlsTimeout { stage: 99 }, 1, &mut out);
    assert_eq!(out.len(), 4);
    assert_eq!((out[2].code, out[2].a), (Event::ArpReplied.code(), 1));
    assert_eq!((out[3].code, out[3].a), (TLS_KIND_UNKNOWN, 1));
}

// M10 plan C3: the `policy logged` group.

/// The group is the log and the size's low half, the high half, then the
/// root in eight big-endian words, in that order; each decodes as itself.
#[test]
fn policy_logged_is_ten_records_in_order() {
    let root: [u8; 32] = core::array::from_fn(|i| i as u8);
    let group = policy_logged(1, 0x0000_0002_0000_0003, &root);
    assert_eq!(group[0], Event::PolicyLogged { log: 1, size_low: 3 });
    assert_eq!(group[1], Event::PolicyLoggedSizeHigh { size_high: 2 });
    for i in 0..8u16 {
        let b = 4 * i as u8;
        assert_eq!(group[2 + usize::from(i)], Event::PolicyLoggedRoot { index: i, word: u32::from_be_bytes([b, b + 1, b + 2, b + 3]) });
    }
    let decoded: Vec<Decoded> = group.iter().map(|e| decode(e.code())).collect();
    assert_eq!(decoded[0], Decoded::PolicyLogged(1));
    assert_eq!(decoded[1], Decoded::PolicyLoggedSizeHigh);
    assert!((0..8).all(|i| decoded[2 + i] == Decoded::PolicyLoggedRoot(i as u16)));
}

/// A size of exactly 2^32 is high 1, low 0 (no lost carry).
#[test]
fn a_size_of_two_to_the_32_splits_into_high_one_low_zero() {
    let group = policy_logged(0, 1 << 32, &[0; 32]);
    assert_eq!((group[0].value(), group[1].value()), (Some(0), Some(1)));
}

/// A log index past `POLICY_LOGS` and a root index past 8 encode to their
/// ranges' unknowns, never onto a real log or word.
#[test]
fn policy_logged_out_of_range_indices_encode_to_their_unknowns() {
    for log in [POLICY_LOGS, 7, u16::MAX] {
        assert_eq!(Event::PolicyLogged { log, size_low: 0 }.code(), POLICY_LOGGED_UNKNOWN);
    }
    assert_eq!(Event::PolicyLoggedRoot { index: 8, word: 0 }.code(), POLICY_LOGGED_ROOT_UNKNOWN);
    assert_eq!(decode(POLICY_LOGGED_UNKNOWN), Decoded::Unknown);
    assert_eq!(decode(POLICY_LOGGED_ROOT_UNKNOWN), Decoded::Unknown);
    const { assert!(POLICY_LOGGED_ROOT_UNKNOWN < 0x03c0) };
}

/// `policy`'s worst boot fits the log page: the writer takes exactly
/// `SLOTS` records.
#[test]
fn the_policy_log_page_holds_the_worst_boot() {
    assert_eq!(log::SLOTS, 24);
    const { assert!(log::POLICY_WORST_BOOT <= log::SLOTS) };
    let mut w = log::Writer::new();
    let mut page = [0u64; log::WORDS];
    assert_eq!((0..log::SLOTS).filter(|_| w.push(Record::default(), |at, v| page[at] = v)).count(), log::SLOTS);
    assert!(!w.push(Record::default(), |at, v| page[at] = v));
}

#[test]
fn a_log_record_round_trips_through_its_words() {
    let r = Record { code: 0xbeef, _reserved: 0x1234, a: u32::MAX - 1, b: 0x8000_0001 };
    assert_eq!(log::decode(log::encode(r)), r);
    assert_eq!(log::decode([u64::MAX, u64::MAX]).b, u32::MAX);
}

/// The writer fills each slot once, publishes the count after the record,
/// and refuses past the last slot without writing.
#[test]
fn the_log_writer_publishes_each_record_after_writing_it() {
    let mut page = [0u64; log::WORDS];
    let mut order = Vec::new();
    let mut w = log::Writer::new();
    for i in 0..log::SLOTS {
        let r = Record { code: i as u16, _reserved: 0, a: i as u32, b: 0 };
        assert!(w.push(r, |at, v| {
            order.push(at);
            page[at] = v;
        }));
        assert_eq!(order.last(), Some(&0), "the count is written last");
        assert_eq!(page[0], i as u64 + 1);
        assert_eq!(log::decode([page[log::slot_word(i)], page[log::slot_word(i) + 1]]), r);
    }
    let before = page;
    assert!(!w.push(Record::default(), |at, v| page[at] = v));
    assert_eq!(page, before);
    assert_eq!(log::slot_word(log::SLOTS - 1) + 2, log::WORDS);
}

/// `audit` prints what was published since its last read, whatever the
/// count says: a count past the slots is clamped, a printed index past the
/// count yields nothing.
#[test]
fn the_log_reader_prints_only_published_slots() {
    assert_eq!(log::pending(0, 0), 0..0);
    assert_eq!(log::pending(3, 0), 0..3);
    assert_eq!(log::pending(3, 2), 2..3);
    assert_eq!(log::pending(3, 3), 3..3);
    assert_eq!(log::pending(u64::MAX, 1), 1..log::SLOTS);
    assert!(log::pending(2, 5).is_empty());
}

// M8 plan C8, C9 (F43, F45): `inner`'s InnerDenied.

/// Per peer, every real reason decodes as itself (the last one included),
/// the reserved last code of the block as `Unknown`, and an out-of-range
/// reason encodes to that reserved code.
#[test]
fn inner_denied_decodes_each_peers_reasons_and_reserves_its_last_code() {
    let last = INNER_REASONS - 2;
    for peer in 0..INNER_PEERS {
        for reason in 0..=last {
            let code = Event::InnerDenied { peer, reason }.code();
            assert_eq!(decode(code), Decoded::InnerDenied { peer, reason }, "peer {peer} reason {reason}");
        }
        let reserved = INNER_DENIED_BASE + peer * INNER_REASONS + INNER_REASONS - 1;
        assert_eq!(decode(reserved), Decoded::Unknown, "peer {peer}");
        for reason in [last + 1, last + 2, u16::MAX] {
            assert_eq!(Event::InnerDenied { peer, reason }.code(), reserved, "peer {peer} reason {reason}");
        }
    }
    assert_eq!(usize::from(INNER_REASONS), INNER_REASON_NAMES.len() + 1);
    assert_eq!(INNER_REASON_NAMES[usize::from(last)], "IcmpError");
}

/// A peer id at or above `INNER_PEERS` encodes to the one code outside
/// every peer's block, whatever the reason, and that code names nothing.
#[test]
fn inner_denied_with_an_out_of_range_peer_encodes_to_its_own_unknown() {
    for peer in [INNER_PEERS, INNER_PEERS + 1, u16::MAX] {
        for reason in [0, INNER_REASONS - 2, u16::MAX] {
            assert_eq!(Event::InnerDenied { peer, reason }.code(), INNER_DENIED_UNKNOWN);
        }
    }
    assert_eq!(decode(INNER_DENIED_UNKNOWN), Decoded::Unknown);
    assert_eq!(INNER_DENIED_UNKNOWN, INNER_DENIED_BASE + 8 * INNER_REASONS);
    // The allow side: the last real peer is still in range.
    assert_eq!(decode(Event::InnerDenied { peer: INNER_PEERS - 1, reason: 0 }.code()),
               Decoded::InnerDenied { peer: INNER_PEERS - 1, reason: 0 });
}

/// Coalesced per peer and reason: `a` is the running total, `b` the lost
/// count, and another peer's or reason's drops never move it.
#[test]
fn inner_denied_is_coalesced_per_peer_and_reason() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::InnerDenied { peer: 1, reason: 2 }, 65, &mut out);
    run(&mut c, Event::InnerDenied { peer: 2, reason: 2 }, 1, &mut out);
    run(&mut c, Event::InnerDenied { peer: 1, reason: 0 }, 1, &mut out);
    run(&mut c, Event::InnerDenied { peer: 9, reason: 0 }, 1, &mut out);
    run(&mut c, Event::NotForUs, 1, &mut out);
    let seen: Vec<(u16, u32)> = out.iter().map(|r| (r.code, r.a)).collect();
    let code = |peer, reason| Event::InnerDenied { peer, reason }.code();
    assert_eq!(
        seen,
        [(code(1, 2), 1), (code(1, 2), 65), (code(2, 2), 1), (code(1, 0), 1), (INNER_DENIED_UNKNOWN, 1), (Event::NotForUs.code(), 1)]
    );
    assert!(out.iter().all(|r| r.b == 0));
    assert!(Event::InnerDenied { peer: 0, reason: 0 }.is_coalesced());
    assert_eq!(Event::InnerDenied { peer: 0, reason: 0 }.value(), None);
}

// M8 plan C12: per-peer attribution (PeerHandshake, PeerEndpointIp/Port).

/// A per-peer kind for one peer: the event, its `Decoded` variant and its
/// range's base.
type PeerKind = (Event, fn(u16) -> Decoded, u16);

fn peer_kinds(peer: u16) -> [PeerKind; 3] {
    [
        (Event::PeerHandshake { peer, index: 0x1122_3344 }, Decoded::PeerHandshake, PEER_HANDSHAKE_BASE),
        (Event::PeerEndpointIp { peer, ip: 0x7f00_0001 }, Decoded::PeerEndpointIp, PEER_ENDPOINT_IP_BASE),
        (Event::PeerEndpointPort { peer, port: 51820 }, Decoded::PeerEndpointPort, PEER_ENDPOINT_PORT_BASE),
    ]
}

/// Every peer below `PEERS` (the last one included) decodes as itself, in
/// the kind it was raised as.
#[test]
fn peer_kinds_decode_each_peer_as_itself() {
    for peer in 0..PEERS {
        for (ev, decoded, base) in peer_kinds(peer) {
            assert_eq!(ev.code(), base + peer, "{ev:?}");
            assert_eq!(decode(ev.code()), decoded(peer), "{ev:?}");
        }
    }
    assert_eq!(PEERS, INNER_PEERS);
}

/// A peer id at or above `PEERS` encodes to its range's own unknown code,
/// never onto a real peer, and that code names nothing.
#[test]
fn peer_kinds_with_an_out_of_range_peer_encode_to_their_unknown() {
    for peer in [PEERS, PEERS + 1, u16::MAX] {
        for ((ev, _, _), unknown) in peer_kinds(peer).into_iter().zip([PEER_HANDSHAKE_UNKNOWN, PEER_ENDPOINT_IP_UNKNOWN,
                                                                         PEER_ENDPOINT_PORT_UNKNOWN]) {
            assert_eq!(ev.code(), unknown, "{ev:?}");
            assert_eq!(decode(unknown), Decoded::Unknown);
        }
    }
}

/// Edges: every occurrence is a record carrying its value in `a`, each
/// peer's and kind's code counts in a slot of its own, and none moves
/// another kind's running total.
#[test]
fn peer_kinds_are_never_coalesced_and_carry_their_value() {
    let mut c = Coalescer::new();
    let mut out = Vec::new();
    run(&mut c, Event::PeerHandshake { peer: 2, index: 0xdead_beef }, 3, &mut out);
    run(&mut c, Event::PeerEndpointIp { peer: 2, ip: 0x0a00_0202 }, 1, &mut out);
    run(&mut c, Event::PeerEndpointPort { peer: 2, port: u16::MAX }, 1, &mut out);
    run(&mut c, Event::PeerHandshake { peer: 9, index: 7 }, 1, &mut out);
    run(&mut c, Event::NotForUs, 1, &mut out);
    let seen: Vec<(u16, u32)> = out.iter().map(|r| (r.code, r.a)).collect();
    assert_eq!(
        seen,
        [
            (PEER_HANDSHAKE_BASE + 2, 0xdead_beef),
            (PEER_HANDSHAKE_BASE + 2, 0xdead_beef),
            (PEER_HANDSHAKE_BASE + 2, 0xdead_beef),
            (PEER_ENDPOINT_IP_BASE + 2, 0x0a00_0202),
            (PEER_ENDPOINT_PORT_BASE + 2, 65535),
            (PEER_HANDSHAKE_UNKNOWN, 7),
            (Event::NotForUs.code(), 1),
        ]
    );
    for (ev, _, _) in peer_kinds(0) {
        assert!(!ev.is_coalesced(), "{ev:?}");
        assert!(ev.slot() < SLOTS, "{ev:?}");
    }
}

#[test]
fn no_ring_code_is_named_heartbeat() {
    for code in 0..=u16::MAX {
        if let Decoded::Fixed(ev) = decode(code) {
            assert_ne!(ev.name(), HEARTBEAT, "code {code:#06x}");
        }
    }
    let tables: [&[&str]; 8] = [
        &TCP_LIMIT_NAMES,
        &TLS_REFUSED_NAMES,
        &TLS_CLOSED_NAMES,
        &HTTP_REFUSED_NAMES,
        &TLS_TIMEOUT_NAMES,
        &POLICY_SLOT_NAMES,
        &POLICY_REASON_NAMES,
        &INNER_REASON_NAMES,
    ];
    assert!(tables.iter().all(|t| !t.contains(&HEARTBEAT)));
}
