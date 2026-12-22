use vstd::prelude::*;

verus! {

pub struct Override {
    pub on: bool,
    pub until: u64,
}

pub enum Lowered {
    Keep,
    Clear,
    Off { until: u64 },
}

impl Lowered {
    pub open spec fn applied_to(self, current: Option<Override>) -> Option<Override> {
        match self {
            Lowered::Keep => current,
            Lowered::Clear => None,
            Lowered::Off { until } => Some(Override { on: false, until }),
        }
    }
}

pub open spec fn is_on_at(default_on: bool, current: Option<Override>, now: u64) -> bool {
    match current {
        Some(current) if now < current.until => current.on,
        _ => default_on,
    }
}

pub fn is_on(default_on: bool, current: Option<Override>, now: u64) -> (on: bool)
    ensures
        on == is_on_at(default_on, current, now),
{
    match current {
        Some(current) if now < current.until => current.on,
        _ => default_on,
    }
}

pub fn deadline(now: u64, seconds: u64, max_seconds: u64) -> (until: Option<u64>)
    ensures
        until.is_some() ==> until.unwrap() <= now + max_seconds,
        until.is_some() && now < u64::MAX ==> now < until.unwrap(),
        until.is_none() ==> seconds == 0 || seconds > max_seconds,
{
    if seconds == 0 || seconds > max_seconds {
        return None;
    }
    Some(now.saturating_add(seconds))
}

pub fn lower(default_on: bool, current: Option<Override>, until: u64) -> (lowered: Lowered)
    ensures
        forall|later_default: bool, at: u64|
            is_on_at(later_default, lowered.applied_to(current), at) ==> #[trigger] is_on_at(
                later_default,
                current,
                at,
            ),
        !default_on ==> forall|at: u64|
            !#[trigger] is_on_at(default_on, lowered.applied_to(current), at),
        forall|at: u64|
            at < until ==> !#[trigger] is_on_at(
                default_on,
                lowered.applied_to(current),
                at,
            ),
{
    match current {
        Some(current) if !current.on && (!default_on || until
            <= current.until) => Lowered::Keep,
        _ if default_on => Lowered::Off { until },
        _ => Lowered::Clear,
    }
}

}
