use vstd::prelude::*;

verus! {

pub open spec fn occurs(s: Seq<u8>, needle: Seq<u8>, at: int) -> bool {
    &&& 0 <= at
    &&& at + needle.len() <= s.len()
    &&& s.subrange(at, at + needle.len()) == needle
}

pub open spec fn is_first(s: Seq<u8>, needle: Seq<u8>, at: int) -> bool {
    occurs(s, needle, at) && forall|i: int| i < at ==> !#[trigger] occurs(s, needle, i)
}

pub open spec fn replaced(s: Seq<u8>, needle: Seq<u8>, with: Seq<u8>) -> Seq<u8>
    decreases s.len(),
{
    if needle.len() > 0 && exists|at: int| is_first(s, needle, at) {
        let at = choose|at: int| is_first(s, needle, at);
        s.take(at) + with + replaced(s.skip(at + needle.len()), needle, with)
    } else {
        s
    }
}

pub open spec fn spliced(s: Seq<u8>, from: int, to: int, with: Seq<u8>) -> Seq<u8> {
    s.take(from) + with + s.skip(to)
}

fn matches_at(s: &[u8], needle: &[u8], at: usize) -> (matches: bool)
    requires
        at + needle@.len() <= s@.len(),
    ensures
        matches == occurs(s@, needle@, at as int),
{
    let _ = s.len();
    let mut i: usize = 0;
    while i < needle.len()
        invariant
            i <= needle@.len(),
            at + needle@.len() <= s@.len() <= usize::MAX,
            forall|j: int| 0 <= j < i ==> s@[at + j] == needle@[j],
        decreases needle@.len() - i,
    {
        if s[at + i] != needle[i] {
            assert(s@.subrange(at as int, at + needle@.len())[i as int] != needle@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(s@.subrange(at as int, at + needle@.len()) =~= needle@);
    true
}

pub fn find(s: &[u8], needle: &[u8], from: usize) -> (found: Option<usize>)
    requires
        from <= s@.len(),
    ensures
        match found {
            Some(at) => {
                &&& from <= at
                &&& occurs(s@, needle@, at as int)
                &&& forall|i: int| from <= i < at ==> !#[trigger] occurs(s@, needle@, i)
            },
            None => forall|i: int| from <= i ==> !#[trigger] occurs(s@, needle@, i),
        },
{
    let mut at = from;
    while needle.len() <= s.len() - at
        invariant
            from <= at <= s@.len(),
            forall|i: int| from <= i < at ==> !#[trigger] occurs(s@, needle@, i),
        decreases s@.len() - at,
    {
        if matches_at(s, needle, at) {
            return Some(at);
        }
        if at == s.len() {
            return None;
        }
        at += 1;
    }
    None
}

pub fn replace_all(s: &[u8], needle: &[u8], with: &[u8], out: &mut Vec<u8>)
    requires
        needle@.len() > 0,
    ensures
        final(out)@ == old(out)@ + replaced(s@, needle@, with@),
{
    let _ = s.len();
    let mut at: usize = 0;
    assert(s@.skip(0) =~= s@);
    loop
        invariant
            needle@.len() > 0,
            at <= s@.len() <= usize::MAX,
            old(out)@ + replaced(s@, needle@, with@) == out@ + replaced(
                s@.skip(at as int),
                needle@,
                with@,
            ),
        ensures
            replaced(s@.skip(at as int), needle@, with@) == s@.skip(at as int),
        decreases s@.len() - at,
    {
        let ghost rest = s@.skip(at as int);
        proof {
            assert forall|i: int| #[trigger] occurs(rest, needle@, i) implies occurs(
                s@,
                needle@,
                at + i,
            ) by {
                assert(s@.subrange(at + i, at + i + needle@.len()) =~= rest.subrange(
                    i,
                    i + needle@.len(),
                ));
            }
        }
        match find(s, needle, at) {
            Some(found) => {
                let ghost before = out@;
                let ghost offset = found - at;
                proof {
                    assert(rest.subrange(offset, offset + needle@.len()) =~= s@.subrange(
                        found as int,
                        found + needle@.len(),
                    ));
                    assert(is_first(rest, needle@, offset)) by {
                        assert forall|i: int| i < offset implies !#[trigger] occurs(
                            rest,
                            needle@,
                            i,
                        ) by {
                            if occurs(rest, needle@, i) {
                                assert(occurs(s@, needle@, at + i));
                            }
                        }
                    }
                    let chosen = choose|i: int| is_first(rest, needle@, i);
                    assert(is_first(rest, needle@, chosen));
                    assert(chosen == offset);
                }
                out.extend_from_slice(vstd::slice::slice_subrange(s, at, found));
                out.extend_from_slice(with);
                at = found + needle.len();
                proof {
                    assert(rest.skip(offset + needle@.len()) =~= s@.skip(at as int));
                    assert(rest.take(offset) =~= s@.subrange(at - needle@.len() - offset, found as int));
                    assert(before + replaced(rest, needle@, with@) =~= out@ + replaced(
                        s@.skip(at as int),
                        needle@,
                        with@,
                    ));
                }
            },
            None => {
                break;
            },
        }
    }
    let ghost before = out@;
    out.extend_from_slice(vstd::slice::slice_subrange(s, at, s.len()));
    assert(out@ =~= before + s@.skip(at as int));
}

pub fn splice(s: &[u8], from: usize, to: usize, with: &[u8], out: &mut Vec<u8>)
    requires
        from <= to <= s@.len(),
    ensures
        final(out)@ == old(out)@ + spliced(s@, from as int, to as int, with@),
{
    out.extend_from_slice(vstd::slice::slice_subrange(s, 0, from));
    out.extend_from_slice(with);
    out.extend_from_slice(vstd::slice::slice_subrange(s, to, s.len()));
    assert(out@ =~= old(out)@ + spliced(s@, from as int, to as int, with@));
}

}
