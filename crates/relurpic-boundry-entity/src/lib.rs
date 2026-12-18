//! The entity boundary domain for the tyu runtime inside Reforged.
//!
//! From the tyu toolchain's perspective, Reforged is a platform pack: the
//! platform words tyu programs call (the `reforged` pack in
//! `vendor/tyu/runtime/reforged/`) operate on entities that cross the
//! tyu <-> bevy boundary. This crate defines that boundary contract - the
//! canonical entity representation both sides agree on - and is
//! deliberately free of bevy and IPC dependencies so it can be referenced
//! from the app side, the bridge, and (as a compile mirror) platform glue.
//!
//! Consumers: `relurpic-bridge` transports these entities over iceoryx2;
//! the bevy app maps them to and from `bevy_ecs` components.
