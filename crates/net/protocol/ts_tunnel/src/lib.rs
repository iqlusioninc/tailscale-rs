#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod config;
mod endpoint;
mod queue;

pub use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};

pub use crate::{
    config::{PeerConfig, PeerId, Psk},
    endpoint::{Endpoint, EventResult, RecvResult, SendResult, Source},
};
