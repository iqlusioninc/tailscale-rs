//! Whether control has this node's latest endpoints and latencies.
//!
//! From capability version 68 control may ignore endpoints on a streaming map
//! request, so only a write delivers them. Each change stays owed, across
//! sessions, until control acknowledges a write which carried it.

/// What control is owed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum Report {
    /// Control acknowledged the latest snapshot, or there has been none.
    #[default]
    Settled,
    /// The latest snapshot awaits a write.
    Owed,
    /// A write of the latest snapshot started.
    Writing,
    /// The snapshot changed after the latest write started.
    Superseded,
}

impl Report {
    /// The snapshot changed.
    pub(crate) fn changed(self) -> Self {
        match self {
            Self::Settled | Self::Owed => Self::Owed,
            Self::Writing | Self::Superseded => Self::Superseded,
        }
    }

    /// Start a write of the latest snapshot, if one is owed. Call only with no
    /// write outstanding: one which ended unacknowledged is still owed.
    pub(crate) fn write(self) -> Option<Self> {
        (self != Self::Settled).then_some(Self::Writing)
    }

    /// Control acknowledged the outstanding write.
    pub(crate) fn acknowledged(self) -> Self {
        match self {
            Self::Writing => Self::Settled,
            other => other,
        }
    }
}
