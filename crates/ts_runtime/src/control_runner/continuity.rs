//! What a map frame may build on.

/// Whether a tracker may apply a frame. A delta is meaningful only to the
/// instance which holds its stream's base, `expected`. A stream's first frame
/// expects none.
pub(crate) fn extends<T: PartialEq>(expected: Option<&T>, current: &T) -> bool {
    expected.is_none_or(|holder| holder == current)
}
