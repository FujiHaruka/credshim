use std::collections::VecDeque;

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::vecdeque::*;

verus! {

pub const MINUTE_NANOS: u64 = 60_000_000_000;

pub struct Caps {
    pub per_minute: Option<u32>,
    pub per_day: Option<u32>,
    pub concurrent: Option<u32>,
}

pub enum Over {
    PerDay,
    PerMinute { wait_nanos: u64 },
    Concurrent,
}

pub struct Window {
    recent: VecDeque<u64>,
    latest: u64,
    day: u64,
    today: u32,
    minute_log: Ghost<Seq<u64>>,
    day_log: Ghost<Seq<u64>>,
}

pub open spec fn spaced(log: Seq<u64>, max: int) -> bool {
    log.len() > max ==> log[log.len() - 1 - max] + MINUTE_NANOS <= log.last()
}

impl Window {
    pub closed spec fn minute_log(&self) -> Seq<u64> {
        self.minute_log@
    }

    pub closed spec fn day_log(&self) -> Seq<u64> {
        self.day_log@
    }

    pub closed spec fn day(&self) -> u64 {
        self.day
    }

    pub closed spec fn latest(&self) -> u64 {
        self.latest
    }

    pub closed spec fn well_formed(&self) -> bool {
        let log = self.minute_log@;
        let kept = self.recent@;
        let dropped = log.len() - kept.len();
        &&& dropped >= 0
        &&& kept == log.skip(dropped)
        &&& forall|i: int| 0 <= i < dropped ==> #[trigger] log[i] + MINUTE_NANOS <= self.latest
        &&& forall|i: int| 0 <= i < log.len() ==> #[trigger] log[i] <= self.latest
        &&& forall|i: int, j: int| 0 <= i <= j < log.len() ==> log[i] <= log[j]
        &&& self.today == if self.day_log@.len() < u32::MAX {
            self.day_log@.len() as int
        } else {
            u32::MAX as int
        }
    }

    pub closed spec fn has_room(&self, caps: Caps) -> bool {
        &&& caps.per_minute.is_some() ==> self.recent@.len() < caps.per_minute.unwrap()
        &&& caps.per_day.is_some() ==> self.today < caps.per_day.unwrap()
    }

    pub fn new() -> (window: Self)
        ensures
            window.well_formed(),
            window.minute_log().len() == 0,
            window.day_log().len() == 0,
    {
        let window = Window {
            recent: VecDeque::new(),
            latest: 0,
            day: 0,
            today: 0,
            minute_log: Ghost(Seq::empty()),
            day_log: Ghost(Seq::empty()),
        };
        assert(window.recent@ =~= window.minute_log@.skip(0));
        window
    }

    pub fn check(&mut self, caps: Caps, now: u64, day: u64, active: u32) -> (over: Option<Over>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).minute_log() == old(self).minute_log(),
            final(self).latest() >= now,
            final(self).latest() >= old(self).latest(),
            day <= old(self).day() ==> final(self).day_log() == old(self).day_log(),
            final(self).day() == day,
            over.is_none() ==> final(self).has_room(caps),
            over.is_none() && caps.concurrent.is_some() ==> active < caps.concurrent.unwrap(),
    {
        if now > self.latest {
            self.latest = now;
        }
        while self.recent.len() > 0 && self.latest - self.recent[0] >= MINUTE_NANOS
            invariant
                self.well_formed(),
                self.minute_log == old(self).minute_log,
                self.day_log == old(self).day_log,
                self.day == old(self).day,
                self.latest >= now,
                self.latest >= old(self).latest,
            decreases self.recent@.len(),
        {
            let ghost log = self.minute_log@;
            let ghost dropped = log.len() - self.recent@.len();
            let ghost before = self.recent@;
            assert(before[0] == log[dropped]);
            let _ = self.recent.pop_front();
            assert(self.recent@ =~= log.skip(dropped + 1));
        }
        if day != self.day {
            if day > self.day {
                self.today = 0;
                self.day_log = Ghost(Seq::empty());
            }
            self.day = day;
        }
        if let Some(max) = caps.per_day {
            if self.today >= max {
                return Some(Over::PerDay);
            }
        }
        if let Some(max) = caps.per_minute {
            let len = self.recent.len();
            if len as u64 >= max as u64 {
                if max == 0 {
                    return Some(Over::PerMinute { wait_nanos: MINUTE_NANOS });
                }
                let ghost log = self.minute_log@;
                let ghost dropped = log.len() - len;
                let frees = self.recent[len - max as usize];
                assert(self.recent@[0] == log[dropped]);
                assert(frees == log[dropped + (len - max)]);
                return Some(Over::PerMinute { wait_nanos: MINUTE_NANOS - (self.latest - frees) });
            }
        }
        if let Some(max) = caps.concurrent {
            if active >= max {
                return Some(Over::Concurrent);
            }
        }
        None
    }

    pub fn record(&mut self, caps: Caps)
        requires
            old(self).well_formed(),
            old(self).has_room(caps),
        ensures
            final(self).well_formed(),
            caps.per_day.is_some() ==> final(self).day_log().len() <= caps.per_day.unwrap(),
            final(self).day_log() == old(self).day_log().push(old(self).latest()),
            caps.per_minute.is_none() ==> final(self).minute_log() == old(self).minute_log(),
            caps.per_minute.is_some() ==> {
                &&& final(self).minute_log() == old(self).minute_log().push(old(self).latest())
                &&& spaced(final(self).minute_log(), caps.per_minute.unwrap() as int)
            },
    {
        if caps.per_minute.is_some() {
            let ghost log = self.minute_log@;
            let ghost dropped = log.len() - self.recent@.len();
            self.recent.push_back(self.latest);
            self.minute_log = Ghost(self.minute_log@.push(self.latest));
            assert(self.recent@ =~= self.minute_log@.skip(dropped));
        }
        self.today = self.today.saturating_add(1);
        self.day_log = Ghost(self.day_log@.push(self.latest));
    }
}

pub proof fn no_minute_holds_more_than_the_limit(log: Seq<u64>, max: int, first: int, last: int)
    requires
        max > 0,
        forall|n: int| 0 < n <= log.len() ==> spaced(#[trigger] log.take(n), max),
        forall|i: int, j: int| 0 <= i <= j < log.len() ==> log[i] <= log[j],
        0 <= first <= last < log.len(),
        log[last] - log[first] < MINUTE_NANOS,
    ensures
        last - first + 1 <= max,
{
    if last - first >= max {
        let seen = log.take(last + 1);
        assert(spaced(seen, max));
        assert(seen.last() == log[last]);
        assert(seen[seen.len() - 1 - max] == log[last - max]);
        assert(log[first] <= log[last - max]);
    }
}

}
