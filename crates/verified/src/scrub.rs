use vstd::prelude::*;

verus! {

pub struct Match {
    pub start: usize,
    pub end: usize,
    pub pattern: usize,
}

pub enum Emitted {
    Chunk(usize),
    Owned(Vec<u8>),
}

impl Emitted {
    pub open spec fn bytes(self, chunk: Seq<u8>) -> Seq<u8> {
        match self {
            Emitted::Chunk(len) => chunk.take(len as int),
            Emitted::Owned(bytes) => bytes@,
        }
    }
}

pub open spec fn occurs(s: Seq<u8>, pattern: Seq<u8>, at: int) -> bool {
    &&& 0 <= at
    &&& at + pattern.len() <= s.len()
    &&& s.subrange(at, at + pattern.len()) == pattern
}

pub open spec fn is_first(patterns: Seq<Seq<u8>>, s: Seq<u8>, start: int, k: int) -> bool {
    &&& 0 <= k < patterns.len()
    &&& patterns[k].len() > 0
    &&& occurs(s, patterns[k], start)
    &&& forall|j: int, i: int|
        0 <= j < patterns.len() && #[trigger] occurs(s, patterns[j], i) ==> start < i || (start == i
            && patterns[j].len() <= patterns[k].len())
}

pub open spec fn no_match(patterns: Seq<Seq<u8>>, s: Seq<u8>) -> bool {
    forall|j: int, i: int| 0 <= j < patterns.len() ==> !#[trigger] occurs(s, patterns[j], i)
}

pub open spec fn well_formed(patterns: Seq<Seq<u8>>, replacements: Seq<Seq<u8>>) -> bool {
    &&& patterns.len() == replacements.len()
    &&& forall|k: int| 0 <= k < patterns.len() ==> (#[trigger] patterns[k]).len() > 0
    &&& patterns.no_duplicates()
}

pub open spec fn scrubbed(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    s: Seq<u8>,
) -> Seq<u8>
    decreases s.len(),
{
    if exists|start: int, k: int| is_first(patterns, s, start, k) {
        let (start, k) = choose|start: int, k: int| is_first(patterns, s, start, k);
        let end = start + patterns[k].len();
        s.take(start) + replacements[k] + scrubbed(patterns, replacements, s.skip(end))
    } else {
        s
    }
}

pub open spec fn is_replaced(patterns: Seq<Seq<u8>>, s: Seq<u8>, at: int) -> bool
    decreases s.len(),
{
    if exists|start: int, k: int| is_first(patterns, s, start, k) {
        let (start, k) = choose|start: int, k: int| is_first(patterns, s, start, k);
        let end = start + patterns[k].len();
        if at < end {
            start <= at
        } else {
            is_replaced(patterns, s.skip(end), at - end)
        }
    } else {
        false
    }
}

pub open spec fn is_open(patterns: Seq<Seq<u8>>, s: Seq<u8>, at: int) -> bool {
    exists|k: int| 0 <= k < patterns.len() && #[trigger] opens(patterns[k], s, at)
}

pub open spec fn opens(pattern: Seq<u8>, s: Seq<u8>, at: int) -> bool {
    &&& 0 <= at < s.len()
    &&& s.len() - at < pattern.len()
    &&& s.skip(at) == pattern.take(s.len() - at)
}

pub trait Matcher {
    spec fn patterns(&self) -> Seq<Seq<u8>>;

    spec fn replacements(&self) -> Seq<Seq<u8>>;

    fn count(&self) -> (count: usize)
        ensures
            count == self.patterns().len(),
    ;

    fn pattern(&self, k: usize) -> (pattern: &[u8])
        requires
            k < self.patterns().len(),
        ensures
            pattern@ == self.patterns()[k as int],
    ;

    fn replacement(&self, k: usize) -> (replacement: &[u8])
        requires
            k < self.replacements().len(),
        ensures
            replacement@ == self.replacements()[k as int],
    ;

    fn find(&self, haystack: &[u8], from: usize) -> (found: Option<Match>)
        requires
            from <= haystack@.len(),
            well_formed(self.patterns(), self.replacements()),
        ensures
            match found {
                Some(found) => {
                    &&& from <= found.start
                    &&& found.end <= haystack@.len()
                    &&& found.end == found.start + self.patterns()[found.pattern as int].len()
                    &&& is_first(
                        self.patterns(),
                        haystack@.skip(from as int),
                        found.start - from,
                        found.pattern as int,
                    )
                },
                None => no_match(self.patterns(), haystack@.skip(from as int)),
            },
    ;
}

proof fn first_is_unique(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    s: Seq<u8>,
    start: int,
    k: int,
)
    requires
        well_formed(patterns, replacements),
        is_first(patterns, s, start, k),
    ensures
        scrubbed(patterns, replacements, s) == s.take(start) + replacements[k] + scrubbed(
            patterns,
            replacements,
            s.skip(start + patterns[k].len()),
        ),
{
    let (other, j) = choose|start: int, k: int| is_first(patterns, s, start, k);
    assert(is_first(patterns, s, other, j));
    assert(occurs(s, patterns[k], start));
    assert(occurs(s, patterns[j], other));
    assert(other == start);
    assert(patterns[j] == patterns[k]);
}

proof fn first_survives_more_input(
    patterns: Seq<Seq<u8>>,
    s: Seq<u8>,
    more: Seq<u8>,
    start: int,
    k: int,
)
    requires
        is_first(patterns, s, start, k),
        forall|i: int| 0 <= i <= start ==> !is_open(patterns, s, i),
    ensures
        is_first(patterns, s + more, start, k),
{
    let all = s + more;
    assert(all.subrange(start, start + patterns[k].len()) =~= s.subrange(
        start,
        start + patterns[k].len(),
    ));
    assert forall|j: int, i: int|
        0 <= j < patterns.len() && #[trigger] occurs(all, patterns[j], i) implies start < i || (start
        == i && patterns[j].len() <= patterns[k].len()) by {
        occurrence_is_whole_or_open(patterns, s, more, j, i);
    }
}

proof fn occurrence_is_whole_or_open(
    patterns: Seq<Seq<u8>>,
    s: Seq<u8>,
    more: Seq<u8>,
    j: int,
    i: int,
)
    requires
        0 <= j < patterns.len(),
        occurs(s + more, patterns[j], i),
    ensures
        occurs(s, patterns[j], i) || is_open(patterns, s, i) || s.len() <= i,
{
    let all = s + more;
    let p = patterns[j];
    if i + p.len() <= s.len() {
        assert(s.subrange(i, i + p.len()) =~= all.subrange(i, i + p.len()));
    } else if i < s.len() {
        assert(s.skip(i) =~= all.subrange(i, i + p.len()).take(s.len() - i));
        assert(opens(p, s, i));
    }
}

proof fn quiet_prefix_is_kept(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    s: Seq<u8>,
    more: Seq<u8>,
    hold: int,
)
    requires
        well_formed(patterns, replacements),
        0 <= hold <= s.len(),
        forall|i: int| 0 <= i < hold ==> !is_open(patterns, s, i),
        forall|j: int, i: int|
            0 <= j < patterns.len() && #[trigger] occurs(s, patterns[j], i) ==> hold <= i,
    ensures
        scrubbed(patterns, replacements, s + more) == s.take(hold) + scrubbed(
            patterns,
            replacements,
            s.skip(hold) + more,
        ),
{
    let all = s + more;
    let rest = s.skip(hold) + more;
    assert(rest =~= all.skip(hold));
    assert forall|j: int, i: int|
        0 <= j < patterns.len() && #[trigger] occurs(all, patterns[j], i) implies hold <= i
        && occurs(rest, patterns[j], i - hold) by {
        occurrence_is_whole_or_open(patterns, s, more, j, i);
        assert(rest.subrange(i - hold, i - hold + patterns[j].len()) =~= all.subrange(
            i,
            i + patterns[j].len(),
        ));
    }
    assert forall|j: int, i: int|
        0 <= j < patterns.len() && #[trigger] occurs(rest, patterns[j], i) implies occurs(
        all,
        patterns[j],
        i + hold,
    ) by {
        assert(rest.subrange(i, i + patterns[j].len()) =~= all.subrange(
            i + hold,
            i + hold + patterns[j].len(),
        ));
    }
    if exists|start: int, k: int| is_first(patterns, all, start, k) {
        let (start, k) = choose|start: int, k: int| is_first(patterns, all, start, k);
        assert(occurs(all, patterns[k], start));
        assert forall|j: int, i: int|
            0 <= j < patterns.len() && #[trigger] occurs(rest, patterns[j], i) implies start - hold
            < i || (start - hold == i && patterns[j].len() <= patterns[k].len()) by {
            assert(occurs(all, patterns[j], i + hold));
        }
        assert(is_first(patterns, rest, start - hold, k));
        first_is_unique(patterns, replacements, all, start, k);
        first_is_unique(patterns, replacements, rest, start - hold, k);
        let end = start + patterns[k].len();
        assert(rest.skip(end - hold) =~= all.skip(end));
        assert(all.take(start) =~= s.take(hold) + rest.take(start - hold));
        assert(scrubbed(patterns, replacements, all) =~= s.take(hold) + scrubbed(
            patterns,
            replacements,
            rest,
        ));
    } else {
        if exists|start: int, k: int| is_first(patterns, rest, start, k) {
            let (start, k) = choose|start: int, k: int| is_first(patterns, rest, start, k);
            assert(occurs(rest, patterns[k], start));
            assert(occurs(all, patterns[k], start + hold));
            assert forall|j: int, i: int|
                0 <= j < patterns.len() && #[trigger] occurs(all, patterns[j], i) implies start
                + hold < i || (start + hold == i && patterns[j].len() <= patterns[k].len()) by {
                assert(occurs(rest, patterns[j], i - hold));
            }
            assert(is_first(patterns, all, start + hold, k));
        }
        assert(all =~= s.take(hold) + rest);
    }
}

pub proof fn every_secret_is_broken(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    s: Seq<u8>,
    k: int,
    at: int,
)
    requires
        well_formed(patterns, replacements),
        0 <= k < patterns.len(),
        occurs(s, patterns[k], at),
    ensures
        exists|i: int|
            at <= i < at + patterns[k].len() && #[trigger] is_replaced(patterns, s, i),
    decreases s.len(),
{
    first_exists(patterns, replacements, s, k, at);
    let (start, j) = choose|start: int, k: int| is_first(patterns, s, start, k);
    let end = start + patterns[j].len();
    if at < end {
        assert(is_replaced(patterns, s, at));
    } else {
        let rest = s.skip(end);
        assert(rest.subrange(at - end, at - end + patterns[k].len()) =~= s.subrange(
            at,
            at + patterns[k].len(),
        ));
        every_secret_is_broken(patterns, replacements, rest, k, at - end);
        let i = choose|i: int|
            at - end <= i < at - end + patterns[k].len() && #[trigger] is_replaced(
                patterns,
                rest,
                i,
            );
        assert(is_replaced(patterns, s, i + end));
    }
}

proof fn first_exists(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    s: Seq<u8>,
    k: int,
    at: int,
)
    requires
        well_formed(patterns, replacements),
        0 <= k < patterns.len(),
        occurs(s, patterns[k], at),
    ensures
        exists|start: int, j: int| is_first(patterns, s, start, j),
    decreases at, s.len() - patterns[k].len(),
{
    if !is_first(patterns, s, at, k) {
        let (j, i) = choose|j: int, i: int|
            0 <= j < patterns.len() && #[trigger] occurs(s, patterns[j], i) && !(at < i || (at == i
                && patterns[j].len() <= patterns[k].len()));
        first_exists(patterns, replacements, s, j, i);
    }
}

pub open spec fn joined(parts: Seq<Seq<u8>>) -> Seq<u8>
    decreases parts.len(),
{
    if parts.len() == 0 {
        Seq::empty()
    } else {
        joined(parts.drop_last()) + parts.last()
    }
}

pub open spec fn is_push(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    before: Seq<u8>,
    chunk: Seq<u8>,
    emitted: Seq<u8>,
    after: Seq<u8>,
) -> bool {
    forall|more: Seq<u8>|
        #[trigger] scrubbed(patterns, replacements, before + chunk + more) == emitted + scrubbed(
            patterns,
            replacements,
            after + more,
        )
}

pub proof fn chunking_never_changes_the_output(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    chunks: Seq<Seq<u8>>,
    emitted: Seq<Seq<u8>>,
    pending: Seq<Seq<u8>>,
)
    requires
        chunks.len() == emitted.len(),
        pending.len() == chunks.len() + 1,
        pending[0] == Seq::<u8>::empty(),
        forall|n: int|
            0 <= n < chunks.len() ==> is_push(
                patterns,
                replacements,
                #[trigger] pending[n],
                chunks[n],
                emitted[n],
                pending[n + 1],
            ),
    ensures
        joined(emitted) + scrubbed(patterns, replacements, pending.last()) == scrubbed(
            patterns,
            replacements,
            joined(chunks),
        ),
{
    pushes_compose(patterns, replacements, chunks, emitted, pending, Seq::empty());
    assert(joined(chunks) + Seq::<u8>::empty() =~= joined(chunks));
    assert(pending.last() + Seq::<u8>::empty() =~= pending.last());
}

proof fn pushes_compose(
    patterns: Seq<Seq<u8>>,
    replacements: Seq<Seq<u8>>,
    chunks: Seq<Seq<u8>>,
    emitted: Seq<Seq<u8>>,
    pending: Seq<Seq<u8>>,
    more: Seq<u8>,
)
    requires
        chunks.len() == emitted.len(),
        pending.len() == chunks.len() + 1,
        pending[0] == Seq::<u8>::empty(),
        forall|n: int|
            0 <= n < chunks.len() ==> is_push(
                patterns,
                replacements,
                #[trigger] pending[n],
                chunks[n],
                emitted[n],
                pending[n + 1],
            ),
    ensures
        joined(emitted) + scrubbed(patterns, replacements, pending.last() + more) == scrubbed(
            patterns,
            replacements,
            joined(chunks) + more,
        ),
    decreases chunks.len(),
{
    if chunks.len() == 0 {
        assert(pending.last() + more =~= joined(chunks) + more);
        assert(joined(emitted) + scrubbed(patterns, replacements, more) =~= scrubbed(
            patterns,
            replacements,
            more,
        ));
        assert(pending.last() + more =~= more);
    } else {
        let n = chunks.len() - 1;
        let earlier = pending.drop_last();
        assert forall|i: int| 0 <= i < n implies is_push(
            patterns,
            replacements,
            #[trigger] earlier[i],
            chunks.drop_last()[i],
            emitted.drop_last()[i],
            earlier[i + 1],
        ) by {
            assert(earlier[i] == pending[i]);
        }
        pushes_compose(
            patterns,
            replacements,
            chunks.drop_last(),
            emitted.drop_last(),
            earlier,
            chunks[n] + more,
        );
        assert(is_push(
            patterns,
            replacements,
            pending[n],
            chunks[n],
            emitted[n],
            pending[n + 1],
        ));
        assert(earlier.last() + (chunks[n] + more) =~= pending[n] + chunks[n] + more);
        assert(joined(chunks.drop_last()) + (chunks[n] + more) =~= joined(chunks) + more);
        assert(joined(emitted) + scrubbed(patterns, replacements, pending.last() + more)
            =~= joined(emitted.drop_last()) + (emitted[n] + scrubbed(
            patterns,
            replacements,
            pending[n + 1] + more,
        )));
    }
}

fn tail_starts(buffer: &[u8], at: usize, pattern: &[u8]) -> (starts: bool)
    requires
        at < buffer@.len(),
        buffer@.len() - at < pattern@.len(),
    ensures
        starts == opens(pattern@, buffer@, at as int),
{
    let len = buffer.len() - at;
    let mut i: usize = 0;
    while i < len
        invariant
            len == buffer@.len() - at,
            at < buffer@.len(),
            len < pattern@.len(),
            i <= len,
            forall|j: int| 0 <= j < i ==> buffer@[at + j] == pattern@[j],
        decreases len - i,
    {
        if buffer[at + i] != pattern[i] {
            assert(buffer@.skip(at as int)[i as int] != pattern@.take(len as int)[i as int]);
            return false;
        }
        i += 1;
    }
    assert(buffer@.skip(at as int) =~= pattern@.take(len as int));
    true
}

fn hold_from<M: Matcher>(matcher: &M, buffer: &[u8], at: usize) -> (hold: usize)
    requires
        at <= buffer@.len(),
        well_formed(matcher.patterns(), matcher.replacements()),
    ensures
        at <= hold <= buffer@.len(),
        forall|i: int| at <= i < hold ==> !is_open(matcher.patterns(), buffer@, i),
{
    let mut hold = buffer.len();
    let count = matcher.count();
    let mut k: usize = 0;
    while k < count
        invariant
            count == matcher.patterns().len(),
            k <= count,
            at <= hold <= buffer@.len(),
            well_formed(matcher.patterns(), matcher.replacements()),
            forall|j: int, i: int|
                0 <= j < k && at <= i < hold ==> !#[trigger] opens(
                    matcher.patterns()[j],
                    buffer@,
                    i,
                ),
        decreases count - k,
    {
        let pattern = matcher.pattern(k);
        assert(pattern@.len() > 0);
        let mut i = if buffer.len() - at < pattern.len() {
            at
        } else {
            buffer.len() - (pattern.len() - 1)
        };
        while i < hold
            invariant_except_break
                forall|e: int| at <= e < i ==> !#[trigger] opens(pattern@, buffer@, e),
                at <= hold <= buffer@.len(),
            invariant
                k < matcher.patterns().len(),
                pattern@ == matcher.patterns()[k as int],
                at <= i <= buffer@.len(),
                buffer@.len() - i < pattern@.len(),
                forall|j: int, i: int|
                    0 <= j < k && at <= i < hold ==> !#[trigger] opens(
                        matcher.patterns()[j],
                        buffer@,
                        i,
                    ),
            ensures
                at <= hold <= buffer@.len(),
                forall|e: int| at <= e < hold ==> !#[trigger] opens(pattern@, buffer@, e),
            decreases buffer@.len() - i,
        {
            if tail_starts(buffer, i, pattern) {
                hold = i;
                break;
            }
            i += 1;
        }
        k += 1;
    }
    hold
}

pub fn advance<M: Matcher>(matcher: &M, buffer: &[u8]) -> (step: (Option<Vec<u8>>, usize, usize))
    requires
        well_formed(matcher.patterns(), matcher.replacements()),
    ensures
        step.1 <= buffer@.len(),
        is_push(
            matcher.patterns(),
            matcher.replacements(),
            Seq::empty(),
            buffer@,
            match step.0 {
                Some(out) => out@,
                None => buffer@.take(step.1 as int),
            },
            buffer@.skip(step.1 as int),
        ),
{
    let ghost patterns = matcher.patterns();
    let ghost replacements = matcher.replacements();
    let mut out: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    let mut replaced: usize = 0;
    let mut hold = hold_from(matcher, buffer, 0);
    proof {
        assert forall|more: Seq<u8>| #[trigger] scrubbed(patterns, replacements, buffer@ + more)
            == out@ + scrubbed(patterns, replacements, buffer@.skip(at as int) + more) by {
            assert(buffer@.skip(0) =~= buffer@);
            assert(out@ + scrubbed(patterns, replacements, buffer@ + more) =~= scrubbed(
                patterns,
                replacements,
                buffer@ + more,
            ));
        }
    }
    loop
        invariant
            patterns == matcher.patterns(),
            replacements == matcher.replacements(),
            well_formed(patterns, replacements),
            at <= buffer@.len(),
            hold <= buffer@.len(),
            replaced <= at,
            replaced == 0 ==> at == 0 && out@.len() == 0,
            forall|i: int| at <= i < hold ==> !is_open(patterns, buffer@, i),
            forall|more: Seq<u8>| #[trigger]
                scrubbed(patterns, replacements, buffer@ + more) == out@ + scrubbed(
                    patterns,
                    replacements,
                    buffer@.skip(at as int) + more,
                ),
        ensures
            at <= hold,
            no_match_before(patterns, buffer@.skip(at as int), hold - at),
        decreases buffer@.len() - at,
    {
        if hold < at {
            hold = hold_from(matcher, buffer, at);
        }
        let ghost rest = buffer@.skip(at as int);
        proof {
            assert forall|i: int| 0 <= i < hold - at implies !is_open(patterns, rest, i) by {
                open_in_the_rest(patterns, buffer@, at as int, i);
            }
        }
        match matcher.find(buffer, at) {
            Some(found) if found.start < hold => {
                let replacement = matcher.replacement(found.pattern);
                let ghost before = out@;
                let ghost start = found.start - at;
                let ghost k = found.pattern as int;
                out.extend_from_slice(slice_of(buffer, at, found.start));
                out.extend_from_slice(replacement);
                proof {
                    assert forall|more: Seq<u8>| #[trigger]
                        scrubbed(patterns, replacements, buffer@ + more) == out@ + scrubbed(
                            patterns,
                            replacements,
                            buffer@.skip(found.end as int) + more,
                        ) by {
                        first_survives_more_input(patterns, rest, more, start, k);
                        first_is_unique(patterns, replacements, rest + more, start, k);
                        assert((rest + more).skip(start + patterns[k].len()) =~= buffer@.skip(
                            found.end as int,
                        ) + more);
                        assert((rest + more).take(start) =~= buffer@.subrange(
                            at as int,
                            found.start as int,
                        ));
                        assert(scrubbed(patterns, replacements, buffer@ + more) == before
                            + scrubbed(patterns, replacements, rest + more));
                        assert(out@ =~= before + buffer@.subrange(at as int, found.start as int)
                            + replacements[k]);
                        assert(before + scrubbed(patterns, replacements, rest + more) =~= out@
                            + scrubbed(
                            patterns,
                            replacements,
                            buffer@.skip(found.end as int) + more,
                        ));
                    }
                }
                at = found.end;
                replaced += 1;
            },
            _ => {
                break;
            },
        }
    }
    let ghost rest = buffer@.skip(at as int);
    proof {
        assert forall|i: int| 0 <= i < hold - at implies !is_open(patterns, rest, i) by {
            open_in_the_rest(patterns, buffer@, at as int, i);
        }
    }
    let ghost before = out@;
    if replaced > 0 {
        out.extend_from_slice(slice_of(buffer, at, hold));
    }
    proof {
        let emitted = if replaced > 0 {
            out@
        } else {
            buffer@.take(hold as int)
        };
        assert forall|more: Seq<u8>| #[trigger]
            scrubbed(patterns, replacements, Seq::empty() + buffer@ + more) == emitted + scrubbed(
                patterns,
                replacements,
                buffer@.skip(hold as int) + more,
            ) by {
            quiet_prefix_is_kept(patterns, replacements, rest, more, hold - at);
            assert(Seq::<u8>::empty() + buffer@ + more =~= buffer@ + more);
            assert(rest.skip(hold - at) =~= buffer@.skip(hold as int));
            assert(rest.take(hold - at) =~= buffer@.subrange(at as int, hold as int));
            assert(emitted =~= before + rest.take(hold - at));
            assert(before + (rest.take(hold - at) + scrubbed(
                patterns,
                replacements,
                buffer@.skip(hold as int) + more,
            )) =~= emitted + scrubbed(
                patterns,
                replacements,
                buffer@.skip(hold as int) + more,
            ));
        }
    }
    if replaced > 0 {
        (Some(out), hold, replaced)
    } else {
        (None, hold, 0)
    }
}

pub open spec fn no_match_before(patterns: Seq<Seq<u8>>, s: Seq<u8>, hold: int) -> bool {
    forall|j: int, i: int|
        0 <= j < patterns.len() && #[trigger] occurs(s, patterns[j], i) ==> hold <= i
}

proof fn open_in_the_rest(patterns: Seq<Seq<u8>>, s: Seq<u8>, at: int, i: int)
    requires
        0 <= at <= s.len(),
        0 <= i,
    ensures
        is_open(patterns, s.skip(at), i) == is_open(patterns, s, at + i),
{
    assert(i <= s.len() - at ==> s.skip(at).skip(i) =~= s.skip(at + i));
    if is_open(patterns, s.skip(at), i) {
        let k = choose|k: int|
            0 <= k < patterns.len() && #[trigger] opens(patterns[k], s.skip(at), i);
        assert(opens(patterns[k], s, at + i));
    }
    if is_open(patterns, s, at + i) {
        let k = choose|k: int| 0 <= k < patterns.len() && #[trigger] opens(patterns[k], s, at + i);
        assert(opens(patterns[k], s.skip(at), i));
    }
}

fn slice_of(bytes: &[u8], from: usize, to: usize) -> (part: &[u8])
    requires
        from <= to <= bytes@.len(),
    ensures
        part@ == bytes@.subrange(from as int, to as int),
{
    vstd::slice::slice_subrange(bytes, from, to)
}

fn keep_from(bytes: &mut Vec<u8>, from: usize)
    requires
        from <= old(bytes)@.len(),
    ensures
        final(bytes)@ == old(bytes)@.skip(from as int),
{
    let len = bytes.len() - from;
    let mut i: usize = 0;
    while i < len
        invariant
            bytes@.len() == old(bytes)@.len(),
            from <= bytes@.len() <= usize::MAX,
            len == bytes@.len() - from,
            i <= len,
            forall|j: int| 0 <= j < i ==> bytes@[j] == old(bytes)@[from + j],
            forall|j: int| i <= j < bytes@.len() ==> bytes@[j] == old(bytes)@[j],
        decreases len - i,
    {
        let byte = bytes[from + i];
        bytes.set(i, byte);
        i += 1;
    }
    bytes.truncate(len);
    assert(bytes@ =~= old(bytes)@.skip(from as int));
}

pub fn push<M: Matcher>(matcher: &M, pending: &mut Vec<u8>, chunk: &[u8]) -> (step: (
    Emitted,
    usize,
))
    requires
        well_formed(matcher.patterns(), matcher.replacements()),
    ensures
        is_push(
            matcher.patterns(),
            matcher.replacements(),
            old(pending)@,
            chunk@,
            step.0.bytes(chunk@),
            final(pending)@,
        ),
        match step.0 {
            Emitted::Chunk(len) => len <= chunk@.len(),
            Emitted::Owned(_) => true,
        },
{
    if pending.len() == 0 {
        let (out, hold, replaced) = advance(matcher, chunk);
        pending.extend_from_slice(slice_of(chunk, hold, chunk.len()));
        assert(pending@ =~= chunk@.skip(hold as int));
        assert(old(pending)@ =~= Seq::empty());
        return match out {
            Some(out) => (Emitted::Owned(out), replaced),
            None => (Emitted::Chunk(hold), 0),
        };
    }
    pending.extend_from_slice(chunk);
    let ghost buffer = pending@;
    let (out, hold, replaced) = advance(matcher, pending.as_slice());
    let out = match out {
        Some(out) => out,
        None => {
            let mut out = Vec::new();
            out.extend_from_slice(slice_of(pending.as_slice(), 0, hold));
            assert(out@ =~= buffer.take(hold as int));
            out
        },
    };
    keep_from(pending, hold);
    proof {
        let patterns = matcher.patterns();
        let replacements = matcher.replacements();
        assert forall|more: Seq<u8>| #[trigger]
            scrubbed(patterns, replacements, old(pending)@ + chunk@ + more) == out@ + scrubbed(
                patterns,
                replacements,
                pending@ + more,
            ) by {
            assert(old(pending)@ + chunk@ + more =~= Seq::<u8>::empty() + buffer + more);
        }
    }
    (Emitted::Owned(out), replaced)
}

pub fn scrub<M: Matcher>(matcher: &M, bytes: &[u8]) -> (result: Option<(Vec<u8>, usize)>)
    requires
        well_formed(matcher.patterns(), matcher.replacements()),
    ensures
        scrubbed(matcher.patterns(), matcher.replacements(), bytes@) == match result {
            Some((out, _)) => out@,
            None => bytes@,
        },
{
    let ghost patterns = matcher.patterns();
    let ghost replacements = matcher.replacements();
    let mut out: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    let mut replaced: usize = 0;
    assert(bytes@.skip(0) =~= bytes@);
    assert(scrubbed(patterns, replacements, bytes@) =~= out@ + scrubbed(
        patterns,
        replacements,
        bytes@.skip(0),
    ));
    loop
        invariant
            patterns == matcher.patterns(),
            replacements == matcher.replacements(),
            well_formed(patterns, replacements),
            at <= bytes@.len(),
            replaced <= at,
            replaced == 0 ==> at == 0 && out@.len() == 0,
            scrubbed(patterns, replacements, bytes@) == out@ + scrubbed(
                patterns,
                replacements,
                bytes@.skip(at as int),
            ),
        ensures
            no_match(patterns, bytes@.skip(at as int)),
        decreases bytes@.len() - at,
    {
        match matcher.find(bytes, at) {
            Some(found) => {
                let replacement = matcher.replacement(found.pattern);
                let ghost before = out@;
                let ghost rest = bytes@.skip(at as int);
                out.extend_from_slice(slice_of(bytes, at, found.start));
                out.extend_from_slice(replacement);
                proof {
                    let k = found.pattern as int;
                    first_is_unique(patterns, replacements, rest, found.start - at, k);
                    assert(rest.skip(found.end - at) =~= bytes@.skip(found.end as int));
                    assert(rest.take(found.start - at) =~= bytes@.subrange(
                        at as int,
                        found.start as int,
                    ));
                    assert(before + scrubbed(patterns, replacements, rest) =~= out@ + scrubbed(
                        patterns,
                        replacements,
                        bytes@.skip(found.end as int),
                    ));
                }
                at = found.end;
                replaced += 1;
            },
            None => {
                break;
            },
        }
    }
    let ghost rest = bytes@.skip(at as int);
    proof {
        if exists|start: int, k: int| is_first(patterns, rest, start, k) {
            let (start, k) = choose|start: int, k: int| is_first(patterns, rest, start, k);
            assert(occurs(rest, patterns[k], start));
        }
        assert(scrubbed(patterns, replacements, rest) == rest);
    }
    if replaced == 0 {
        assert(bytes@.skip(0) =~= bytes@);
        assert(out@ + rest =~= bytes@);
        return None;
    }
    let ghost before = out@;
    out.extend_from_slice(slice_of(bytes, at, bytes.len()));
    assert(out@ =~= before + rest);
    Some((out, replaced))
}

}
