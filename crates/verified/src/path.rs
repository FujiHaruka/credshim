use vstd::prelude::*;

verus! {

const MAX_ENCODINGS: usize = 8;

pub open spec fn is_separator(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

pub open spec fn shapes_a_path(b: u8) -> bool {
    is_separator(b) || b == b';' || b == b'.'
}

pub open spec fn hex_value(b: u8) -> Option<u8> {
    if b'0' <= b <= b'9' {
        Some((b - b'0') as u8)
    } else if b'a' <= b <= b'f' {
        Some((b - b'a' + 10) as u8)
    } else if b'A' <= b <= b'F' {
        Some((b - b'A' + 10) as u8)
    } else {
        None
    }
}

pub open spec fn escape_at_start(s: Seq<u8>) -> Option<u8> {
    if s.len() >= 3 && s[0] == b'%' && hex_value(s[1]).is_some() && hex_value(s[2]).is_some() {
        Some((hex_value(s[1]).unwrap() * 16 + hex_value(s[2]).unwrap()) as u8)
    } else {
        None
    }
}

pub open spec fn decoded(s: Seq<u8>) -> Seq<u8>
    decreases s.len(),
{
    if s.len() == 0 {
        s
    } else {
        match escape_at_start(s) {
            Some(b) => seq![b] + decoded(s.skip(3)),
            None => seq![s[0]] + decoded(s.skip(1)),
        }
    }
}

pub open spec fn decoded_times(s: Seq<u8>, times: nat) -> Seq<u8>
    decreases times,
{
    if times == 0 {
        s
    } else {
        decoded_times(decoded(s), (times - 1) as nat)
    }
}

pub open spec fn hides_shape(s: Seq<u8>) -> bool
    decreases s.len(),
{
    if s.len() == 0 {
        false
    } else {
        match escape_at_start(s) {
            Some(b) => shapes_a_path(b) || hides_shape(s.skip(3)),
            None => hides_shape(s.skip(1)),
        }
    }
}

pub open spec fn segments_after(current: Seq<u8>, s: Seq<u8>) -> Seq<Seq<u8>>
    decreases s.len(),
{
    if s.len() == 0 {
        seq![current]
    } else if is_separator(s[0]) {
        seq![current] + segments_after(Seq::empty(), s.skip(1))
    } else {
        segments_after(current.push(s[0]), s.skip(1))
    }
}

pub open spec fn segments(s: Seq<u8>) -> Seq<Seq<u8>> {
    segments_after(Seq::empty(), s)
}

pub open spec fn without_parameters(segment: Seq<u8>) -> Seq<u8>
    decreases segment.len(),
{
    if segment.len() == 0 || segment[0] == b';' {
        Seq::empty()
    } else {
        seq![segment[0]] + without_parameters(segment.skip(1))
    }
}

pub open spec fn is_dots(name: Seq<u8>) -> bool {
    name == seq![b'.'] || name == seq![b'.', b'.']
}

pub open spec fn resolved_from(
    above: Seq<Seq<u8>>,
    segments: Seq<Seq<u8>>,
    merges_slashes: bool,
) -> Seq<Seq<u8>>
    decreases segments.len(),
{
    if segments.len() == 0 {
        above
    } else {
        let name = without_parameters(segments[0]);
        let next = if name == seq![b'.'] || (merges_slashes && name.len() == 0) {
            above
        } else if name == seq![b'.', b'.'] {
            if above.len() == 0 {
                above
            } else {
                above.drop_last()
            }
        } else {
            above.push(name)
        };
        resolved_from(next, segments.skip(1), merges_slashes)
    }
}

pub open spec fn resolved(path: Seq<u8>, merges_slashes: bool) -> Seq<Seq<u8>> {
    resolved_from(Seq::empty(), segments(path), merges_slashes)
}

pub open spec fn directory(prefix: Seq<u8>) -> Seq<u8> {
    if prefix.len() > 0 && prefix.last() == b'/' {
        prefix.drop_last()
    } else {
        prefix
    }
}

pub open spec fn stays_under(path: Seq<u8>, prefix: Seq<u8>) -> bool {
    forall|times: nat, merges_slashes: bool|
        resolved(directory(prefix), merges_slashes).is_prefix_of(
            #[trigger] resolved(decoded_times(path, times), merges_slashes),
        )
}

pub open spec fn is_clean(prefix: Seq<u8>) -> bool {
    &&& prefix.len() > 0
    &&& prefix[0] == b'/'
    &&& forall|i: int|
        0 <= i < prefix.len() ==> b'!' <= #[trigger] prefix[i] <= b'~' && prefix[i] != b'%'
            && prefix[i] != b'?' && prefix[i] != b'#' && prefix[i] != b'\\'
    &&& !has_dots(prefix, 0)
}

pub open spec fn next_dots(dots: int, b: u8) -> int {
    if is_separator(b) {
        0
    } else if b == b'.' && dots < 2 {
        dots + 1
    } else {
        3
    }
}

pub open spec fn has_dots(s: Seq<u8>, dots: int) -> bool
    decreases s.len(),
{
    if s.len() == 0 {
        dots == 1 || dots == 2
    } else {
        ||| (is_separator(s[0]) || s[0] == b';') && (dots == 1 || dots == 2)
        ||| has_dots(s.skip(1), next_dots(dots, s[0]))
    }
}

pub open spec fn literally_under(path: Seq<u8>, prefix: Seq<u8>) -> bool {
    &&& prefix.is_prefix_of(path)
    &&& prefix.len() == path.len() || path[prefix.len() as int] == b'/' || (prefix.len() > 0
        && prefix.last() == b'/')
}

pub open spec fn has_backslash(s: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < s.len() && s[i] == b'\\'
}

proof fn decoding_keeps_dots(s: Seq<u8>, dots: int)
    requires
        !hides_shape(s),
    ensures
        has_dots(decoded(s), dots) == has_dots(s, dots),
    decreases s.len(),
{
    if s.len() > 0 {
        match escape_at_start(s) {
            Some(b) => {
                let rest = decoded(s.skip(3));
                decoding_keeps_dots(s.skip(3), 3);
                assert((seq![b] + rest).skip(1) =~= rest);
                assert(s.skip(1).skip(1) =~= s.skip(2));
                assert(s.skip(2).skip(1) =~= s.skip(3));
                assert(!shapes_a_path(s[1]) && !shapes_a_path(s[2]));
                assert(s.skip(1)[0] == s[1] && s.skip(2)[0] == s[2]);
                assert(has_dots(s.skip(2), 3) == has_dots(s.skip(3), 3));
                assert(has_dots(s.skip(1), 3) == has_dots(s.skip(2), 3));
            },
            None => {
                let rest = decoded(s.skip(1));
                decoding_keeps_dots(s.skip(1), next_dots(dots, s[0]));
                assert((seq![s[0]] + rest).skip(1) =~= rest);
            },
        }
    }
}

proof fn decoding_adds_no_backslash(s: Seq<u8>)
    requires
        !hides_shape(s),
        !has_backslash(s),
    ensures
        !has_backslash(decoded(s)),
    decreases s.len(),
{
    if s.len() > 0 {
        let step = if escape_at_start(s).is_some() {
            3int
        } else {
            1int
        };
        let rest = s.skip(step);
        assert forall|i: int| 0 <= i < rest.len() implies rest[i] != b'\\' by {
            assert(rest[i] == s[i + step]);
        }
        decoding_adds_no_backslash(rest);
        let all = decoded(s);
        assert forall|i: int| 0 <= i < all.len() implies all[i] != b'\\' by {
            if i > 0 {
                assert(all[i] == decoded(rest)[i - 1]);
            }
        }
    }
}

proof fn decoding_keeps_a_plain_prefix(prefix: Seq<u8>, rest: Seq<u8>)
    requires
        forall|i: int| 0 <= i < prefix.len() ==> prefix[i] != b'%',
    ensures
        decoded(prefix + rest) == prefix + decoded(rest),
    decreases prefix.len(),
{
    if prefix.len() == 0 {
        assert(prefix + rest =~= rest);
        assert(prefix + decoded(rest) =~= decoded(rest));
    } else {
        let all = prefix + rest;
        assert(all[0] == prefix[0]);
        assert(all.skip(1) =~= prefix.skip(1) + rest);
        decoding_keeps_a_plain_prefix(prefix.skip(1), rest);
        assert(seq![prefix[0]] + (prefix.skip(1) + decoded(rest)) =~= prefix + decoded(rest));
    }
}

proof fn decoding_stays_literally_under(path: Seq<u8>, prefix: Seq<u8>)
    requires
        is_clean(prefix),
        literally_under(path, prefix),
    ensures
        literally_under(decoded(path), prefix),
{
    let rest = path.skip(prefix.len() as int);
    assert(path =~= prefix + rest);
    decoding_keeps_a_plain_prefix(prefix, rest);
    if rest.len() > 0 {
        assert(rest[0] == path[prefix.len() as int]);
        assert(decoded(path)[prefix.len() as int] == decoded(rest)[0]);
    }
    assert(prefix.is_prefix_of(prefix + decoded(rest)));
}

proof fn dots_free_after_any_decoding(path: Seq<u8>, prefix: Seq<u8>, times: nat)
    requires
        is_clean(prefix),
        literally_under(path, prefix),
        !has_dots(path, 0),
        !has_backslash(path),
        forall|n: nat| !hides_shape(#[trigger] decoded_times(path, n)),
    ensures
        literally_under(decoded_times(path, times), prefix),
        !has_dots(decoded_times(path, times), 0),
        !has_backslash(decoded_times(path, times)),
    decreases times,
{
    if times > 0 {
        assert(decoded_times(path, 0) == path);
        decoding_keeps_dots(path, 0);
        decoding_adds_no_backslash(path);
        decoding_stays_literally_under(path, prefix);
        assert forall|n: nat| !hides_shape(#[trigger] decoded_times(decoded(path), n)) by {
            assert(decoded_times(path, n + 1) == decoded_times(decoded(path), n));
        }
        dots_free_after_any_decoding(decoded(path), prefix, (times - 1) as nat);
    }
}

pub open spec fn no_dot_names(segments: Seq<Seq<u8>>) -> bool {
    forall|i: int| 0 <= i < segments.len() ==> !is_dots(without_parameters(#[trigger] segments[i]))
}

pub open spec fn has_semicolon(s: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < s.len() && s[i] == b';'
}

pub open spec fn dots_of(current: Seq<u8>) -> int {
    if current.len() == 0 {
        0
    } else if current == seq![b'.'] {
        1
    } else if current == seq![b'.', b'.'] {
        2
    } else {
        3
    }
}

proof fn name_after_push(current: Seq<u8>, b: u8)
    ensures
        without_parameters(current.push(b)) == if has_semicolon(current) || b == b';' {
            without_parameters(current)
        } else {
            current.push(b)
        },
        !has_semicolon(current) ==> without_parameters(current) == current,
    decreases current.len(),
{
    if current.len() == 0 {
        assert(current.push(b)[0] == b);
        assert(current.push(b).skip(1) =~= Seq::empty());
        assert(seq![b] + Seq::<u8>::empty() =~= current.push(b));
        assert(without_parameters(current.push(b).skip(1)) == Seq::<u8>::empty());
        assert(current =~= Seq::empty());
    } else if current[0] == b';' {
        assert(current.push(b)[0] == b';');
    } else {
        let rest = current.skip(1);
        name_after_push(rest, b);
        assert(current.push(b).skip(1) =~= rest.push(b));
        assert(current.push(b)[0] == current[0]);
        assert(seq![current[0]] + rest.push(b) =~= current.push(b));
        assert(seq![current[0]] + rest =~= current);
        if has_semicolon(rest) {
            let i = choose|i: int| 0 <= i < rest.len() && rest[i] == b';';
            assert(current[i + 1] == b';');
        }
        if has_semicolon(current) {
            let i = choose|i: int| 0 <= i < current.len() && current[i] == b';';
            assert(rest[i - 1] == b';');
        }
    }
}

proof fn no_dots_means_no_dot_names(current: Seq<u8>, s: Seq<u8>)
    requires
        !has_dots(s, dots_of(current)),
        is_dots(without_parameters(current)) ==> is_dots(current),
    ensures
        no_dot_names(segments_after(current, s)),
    decreases s.len(),
{
    if s.len() == 0 {
        assert(!is_dots(current));
    } else if is_separator(s[0]) {
        assert(!is_dots(current));
        let empty = Seq::<u8>::empty();
        assert(without_parameters(empty) == empty);
        assert(empty.len() != seq![b'.'].len());
        assert(empty.len() != seq![b'.', b'.'].len());
        no_dots_means_no_dot_names(empty, s.skip(1));
        let rest = segments_after(empty, s.skip(1));
        let all = segments_after(current, s);
        assert forall|i: int| 0 <= i < all.len() implies !is_dots(
            without_parameters(#[trigger] all[i]),
        ) by {
            if i > 0 {
                assert(all[i] == rest[i - 1]);
            }
        }
    } else {
        let next = current.push(s[0]);
        name_after_push(current, s[0]);
        assert(dots_of(next) == next_dots(dots_of(current), s[0])) by {
            assert(next.len() == current.len() + 1);
            assert(next[current.len() as int] == s[0]);
            if current.len() == 0 {
                assert(next =~= seq![s[0]]);
            } else if current == seq![b'.'] {
                assert(next =~= seq![b'.', s[0]]);
                assert(next[1] == s[0]);
                assert(seq![b'.', b'.'][1] == b'.');
            } else {
                assert(next[0] == current[0]);
                if next == seq![b'.', b'.'] {
                    assert(current =~= seq![b'.']);
                }
            }
            if s[0] != b'.' {
                assert(next != seq![b'.']) by {
                    assert(seq![b'.'].last() == b'.');
                    assert(next.last() == s[0]);
                }
                assert(next != seq![b'.', b'.']) by {
                    assert(seq![b'.', b'.'].last() == b'.');
                    assert(next.last() == s[0]);
                }
            }
        }
        if is_dots(without_parameters(next)) && !is_dots(next) {
            assert(has_semicolon(current) || s[0] == b';');
            assert(is_dots(current));
            assert(!has_semicolon(current));
            assert(s[0] == b';');
            assert(false);
        }
        no_dots_means_no_dot_names(next, s.skip(1));
    }
}

proof fn segments_split_at_a_separator(current: Seq<u8>, above: Seq<u8>, below: Seq<u8>)
    ensures
        segments_after(current, above + seq![b'/'] + below) == segments_after(current, above)
            + segments(below),
    decreases above.len(),
{
    let all = above + seq![b'/'] + below;
    if above.len() == 0 {
        assert(all[0] == b'/');
        assert(all.skip(1) =~= below);
    } else {
        assert(all[0] == above[0]);
        assert(all.skip(1) =~= above.skip(1) + seq![b'/'] + below);
        if is_separator(above[0]) {
            segments_split_at_a_separator(Seq::empty(), above.skip(1), below);
            assert(seq![current] + (segments_after(Seq::empty(), above.skip(1)) + segments(below))
                =~= seq![current] + segments_after(Seq::empty(), above.skip(1)) + segments(below));
        } else {
            segments_split_at_a_separator(current.push(above[0]), above.skip(1), below);
        }
    }
}

proof fn resolving_only_appends(
    above: Seq<Seq<u8>>,
    parts: Seq<Seq<u8>>,
    more: Seq<Seq<u8>>,
    merges_slashes: bool,
)
    requires
        no_dot_names(parts),
        no_dot_names(more),
    ensures
        above.is_prefix_of(resolved_from(above, parts, merges_slashes)),
        resolved_from(above, parts, merges_slashes).is_prefix_of(
            resolved_from(above, parts + more, merges_slashes),
        ),
    decreases parts.len() + more.len(), more.len(),
{
    if parts.len() == 0 {
        assert(parts + more =~= more);
        if more.len() > 0 {
            resolving_only_appends(above, more, Seq::empty(), merges_slashes);
        }
    } else {
        let all = parts + more;
        let name = without_parameters(parts[0]);
        assert(!is_dots(name));
        assert(all[0] == parts[0]);
        assert(all.skip(1) =~= parts.skip(1) + more);
        let next = if merges_slashes && name.len() == 0 {
            above
        } else {
            above.push(name)
        };
        assert forall|i: int| 0 <= i < parts.skip(1).len() implies !is_dots(
            without_parameters(#[trigger] parts.skip(1)[i]),
        ) by {
            assert(parts.skip(1)[i] == parts[i + 1]);
        }
        if more.len() == 0 {
            assert(all =~= parts);
        }
        resolving_only_appends(next, parts.skip(1), more, merges_slashes);
        assert(above.is_prefix_of(next));
    }
}

proof fn no_dots_in_the_directory(s: Seq<u8>, dots: int)
    requires
        s.len() > 0,
        s.last() == b'/',
        !has_dots(s, dots),
    ensures
        !has_dots(s.drop_last(), dots),
    decreases s.len(),
{
    if s.len() > 1 {
        assert(s.skip(1).last() == s.last());
        no_dots_in_the_directory(s.skip(1), next_dots(dots, s[0]));
        assert(s.drop_last().skip(1) =~= s.skip(1).drop_last());
        assert(s.drop_last()[0] == s[0]);
    } else {
        assert(s.drop_last().len() == 0);
    }
}

proof fn literally_under_resolves_under(path: Seq<u8>, prefix: Seq<u8>, merges_slashes: bool)
    requires
        is_clean(prefix),
        literally_under(path, prefix),
        !has_dots(path, 0),
    ensures
        resolved(directory(prefix), merges_slashes).is_prefix_of(resolved(path, merges_slashes)),
{
    let empty = Seq::<u8>::empty();
    let dir = directory(prefix);
    assert(empty.len() != seq![b'.'].len());
    assert(empty.len() != seq![b'.', b'.'].len());
    assert(without_parameters(empty) == empty);
    if prefix.last() == b'/' {
        no_dots_in_the_directory(prefix, 0);
    }
    no_dots_means_no_dot_names(empty, dir);
    no_dots_means_no_dot_names(empty, path);
    let parts = segments(dir);
    if path == dir {
        resolving_only_appends(Seq::empty(), parts, Seq::empty(), merges_slashes);
        assert(parts + Seq::<Seq<u8>>::empty() =~= parts);
    } else {
        let below = path.skip(dir.len() as int + 1);
        assert(path.subrange(0, prefix.len() as int) == prefix);
        assert forall|i: int| 0 <= i < prefix.len() implies path[i] == prefix[i] by {
            assert(path.subrange(0, prefix.len() as int)[i] == path[i]);
        }
        if path.len() == prefix.len() {
            assert(path =~= prefix);
        }
        assert(path[dir.len() as int] == b'/');
        assert(path =~= dir + seq![b'/'] + below);
        segments_split_at_a_separator(empty, dir, below);
        let more = segments(below);
        assert forall|i: int| 0 <= i < more.len() implies !is_dots(
            without_parameters(#[trigger] more[i]),
        ) by {
            assert(segments(path)[parts.len() + i] == more[i]);
        }
        resolving_only_appends(Seq::empty(), parts, more, merges_slashes);
    }
}

proof fn an_accepted_path_stays_under(path: Seq<u8>, prefix: Seq<u8>)
    requires
        is_clean(prefix),
        literally_under(path, prefix),
        !has_dots(path, 0),
        !has_backslash(path),
        forall|n: nat| !hides_shape(#[trigger] decoded_times(path, n)),
    ensures
        stays_under(path, prefix),
{
    assert forall|times: nat, merges_slashes: bool|
        resolved(directory(prefix), merges_slashes).is_prefix_of(
            #[trigger] resolved(decoded_times(path, times), merges_slashes),
        ) by {
        dots_free_after_any_decoding(path, prefix, times);
        literally_under_resolves_under(decoded_times(path, times), prefix, merges_slashes);
    }
}

fn hex_digit(b: u8) -> (value: Option<u8>)
    ensures
        value == hex_value(b),
        value.is_some() ==> value.unwrap() < 16,
{
    if b'0' <= b && b <= b'9' {
        Some(b - b'0')
    } else if b'a' <= b && b <= b'f' {
        Some(b - b'a' + 10)
    } else if b'A' <= b && b <= b'F' {
        Some(b - b'A' + 10)
    } else {
        None
    }
}

fn escape_in(s: &[u8], at: usize) -> (escape: Option<u8>)
    requires
        at < s@.len(),
    ensures
        escape == escape_at_start(s@.skip(at as int)),
{
    let ghost rest = s@.skip(at as int);
    if s.len() - at < 3 || s[at] != b'%' {
        assert(rest[0] == s@[at as int]);
        return None;
    }
    assert(rest[0] == s@[at as int] && rest[1] == s@[at + 1] && rest[2] == s@[at + 2]);
    match (hex_digit(s[at + 1]), hex_digit(s[at + 2])) {
        (Some(high), Some(low)) => Some(high * 16 + low),
        _ => None,
    }
}

fn decode(s: &[u8]) -> (result: (Vec<u8>, bool))
    ensures
        result.0@ == decoded(s@),
        result.1 == hides_shape(s@),
        result.0@.len() <= s@.len(),
        result.0@.len() == s@.len() ==> decoded(s@) == s@ && !hides_shape(s@),
{
    let mut out: Vec<u8> = Vec::new();
    let mut hides = false;
    let mut at: usize = 0;
    assert(s@.skip(0) =~= s@);
    assert(out@ + decoded(s@) =~= decoded(s@));
    while at < s.len()
        invariant
            at <= s@.len(),
            out@.len() <= at,
            out@ + decoded(s@.skip(at as int)) == decoded(s@),
            (hides || hides_shape(s@.skip(at as int))) == hides_shape(s@),
            out@.len() == at ==> out@ == s@.take(at as int) && !hides,
        decreases s@.len() - at,
    {
        let ghost rest = s@.skip(at as int);
        let ghost before = out@;
        match escape_in(s, at) {
            Some(b) => {
                if b == b'/' || b == b'\\' || b == b';' || b == b'.' {
                    hides = true;
                }
                out.push(b);
                proof {
                    assert(rest.skip(3) =~= s@.skip(at + 3));
                    assert(before + (seq![b] + decoded(rest.skip(3))) =~= out@ + decoded(
                        rest.skip(3),
                    ));
                }
                at += 3;
            },
            None => {
                let b = s[at];
                out.push(b);
                proof {
                    assert(rest[0] == b);
                    assert(rest.skip(1) =~= s@.skip(at + 1));
                    assert(before + (seq![b] + decoded(rest.skip(1))) =~= out@ + decoded(
                        rest.skip(1),
                    ));
                    if before.len() == at {
                        assert(out@ =~= s@.take(at + 1));
                    }
                }
                at += 1;
            },
        }
    }
    assert(out@ + decoded(s@.skip(at as int)) =~= out@);
    assert(s@.take(at as int) =~= s@);
    (out, hides)
}

proof fn a_fixed_point_stays(s: Seq<u8>, times: nat)
    requires
        decoded(s) == s,
    ensures
        decoded_times(s, times) == s,
    decreases times,
{
    if times > 0 {
        a_fixed_point_stays(s, (times - 1) as nat);
    }
}

fn may_hide_shape(path: &[u8]) -> (hides: bool)
    ensures
        !hides ==> forall|n: nat| !hides_shape(#[trigger] decoded_times(path@, n)),
{
    let mut current: Vec<u8> = Vec::new();
    current.extend_from_slice(path);
    assert(current@ =~= path@);
    let mut depth: usize = 0;
    while depth < MAX_ENCODINGS
        invariant
            depth <= MAX_ENCODINGS,
            current@ == decoded_times(path@, depth as nat),
            forall|n: nat| n < depth ==> !hides_shape(#[trigger] decoded_times(path@, n)),
        decreases MAX_ENCODINGS - depth,
    {
        let (next, hides) = decode(current.as_slice());
        if hides {
            return true;
        }
        if next.len() == current.len() {
            assert forall|n: nat| !hides_shape(#[trigger] decoded_times(path@, n)) by {
                if n >= depth {
                    decoding_adds_up(path@, depth as nat, (n - depth) as nat);
                    a_fixed_point_stays(current@, (n - depth) as nat);
                }
            }
            return false;
        }
        proof {
            decoding_adds_up(path@, depth as nat, 1);
            assert(decoded_times(current@, 1) == decoded(current@)) by {
                reveal_with_fuel(decoded_times, 2);
            }
        }
        current = next;
        depth += 1;
    }
    true
}

proof fn decoding_adds_up(s: Seq<u8>, first: nat, second: nat)
    ensures
        decoded_times(s, first + second) == decoded_times(decoded_times(s, first), second),
    decreases first,
{
    if first > 0 {
        decoding_adds_up(decoded(s), (first - 1) as nat, second);
    }
}

fn has_dot_segment(s: &[u8]) -> (found: bool)
    ensures
        found == has_dots(s@, 0),
{
    let mut dots: u8 = 0;
    let mut at: usize = 0;
    assert(s@.skip(0) =~= s@);
    while at < s.len()
        invariant
            at <= s@.len(),
            dots <= 3,
            has_dots(s@.skip(at as int), dots as int) == has_dots(s@, 0),
        decreases s@.len() - at,
    {
        let b = s[at];
        assert(s@.skip(at as int)[0] == b);
        assert(s@.skip(at as int).skip(1) =~= s@.skip(at + 1));
        let separates = b == b'/' || b == b'\\';
        if (separates || b == b';') && (dots == 1 || dots == 2) {
            return true;
        }
        dots = if separates {
            0
        } else if b == b'.' && dots < 2 {
            dots + 1
        } else {
            3
        };
        at += 1;
    }
    dots == 1 || dots == 2
}

fn contains(s: &[u8], wanted: u8) -> (found: bool)
    ensures
        found == exists|i: int| 0 <= i < s@.len() && s@[i] == wanted,
{
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s@.len(),
            forall|j: int| 0 <= j < i ==> s@[j] != wanted,
        decreases s@.len() - i,
    {
        if s[i] == wanted {
            return true;
        }
        i += 1;
    }
    false
}

fn starts_with(s: &[u8], prefix: &[u8]) -> (starts: bool)
    ensures
        starts == prefix@.is_prefix_of(s@),
{
    if s.len() < prefix.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < prefix.len()
        invariant
            i <= prefix@.len() <= s@.len(),
            forall|j: int| 0 <= j < i ==> s@[j] == prefix@[j],
        decreases prefix@.len() - i,
    {
        if s[i] != prefix[i] {
            assert(s@.subrange(0, prefix@.len() as int)[i as int] != prefix@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(s@.subrange(0, prefix@.len() as int) =~= prefix@);
    true
}

pub fn is_clean_prefix(prefix: &[u8]) -> (clean: bool)
    ensures
        clean == is_clean(prefix@),
{
    if prefix.len() == 0 || prefix[0] != b'/' {
        return false;
    }
    let mut i: usize = 0;
    while i < prefix.len()
        invariant
            i <= prefix@.len(),
            forall|j: int|
                0 <= j < i ==> b'!' <= #[trigger] prefix@[j] <= b'~' && prefix@[j] != b'%'
                    && prefix@[j] != b'?' && prefix@[j] != b'#' && prefix@[j] != b'\\',
        decreases prefix@.len() - i,
    {
        let b = prefix[i];
        if b < b'!' || b > b'~' || b == b'%' || b == b'?' || b == b'#' || b == b'\\' {
            return false;
        }
        i += 1;
    }
    !has_dot_segment(prefix)
}

pub fn is_under(path: &[u8], prefix: &[u8]) -> (under: bool)
    ensures
        under ==> literally_under(path@, prefix@),
        under && is_clean(prefix@) ==> stays_under(path@, prefix@),
{
    if !starts_with(path, prefix) {
        return false;
    }
    let ends_a_segment = path.len() == prefix.len() || path[prefix.len()] == b'/' || (prefix.len()
        > 0 && prefix[prefix.len() - 1] == b'/');
    if !ends_a_segment || contains(path, b'\\') || has_dot_segment(path) || may_hide_shape(path) {
        return false;
    }
    proof {
        if is_clean(prefix@) {
            an_accepted_path_stays_under(path@, prefix@);
        }
    }
    true
}

}
