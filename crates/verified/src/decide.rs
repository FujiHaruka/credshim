use vstd::prelude::*;

use crate::path;

verus! {

pub struct Destination<'a> {
    pub host: &'a [u8],
    pub port: u16,
    pub path: &'a [u8],
}

pub struct Spot {
    pub location: usize,
    pub has_dummy: bool,
}

pub struct Binding<'a> {
    pub host: &'a [u8],
    pub port: u16,
    pub path_prefix: Option<&'a [u8]>,
    pub spots: Vec<Spot>,
}

pub struct Rule<'a> {
    pub has_dummy: bool,
    pub bindings: Vec<Binding<'a>>,
    pub is_on: bool,
    pub attaches: bool,
    pub methods_allowed: bool,
    pub paths: Option<Vec<&'a [u8]>>,
    pub path_overridden: bool,
}

#[derive(Clone, Copy)]
pub enum Action {
    Replace { location: usize },
    Attach,
}

#[derive(Clone, Copy)]
pub struct Edit {
    pub rule: usize,
    pub action: Action,
}

pub enum Decision {
    Pass,
    Inject(Vec<Edit>),
    Deny(usize),
    Off(usize),
    NotAllowed(usize),
}

pub open spec fn lower(b: u8) -> u8 {
    if b'A' <= b <= b'Z' {
        (b + 32) as u8
    } else {
        b
    }
}

pub open spec fn same_host(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len() && forall|i: int|
        0 <= i < a.len() ==> lower(#[trigger] a[i]) == lower(b[i])
}

pub open spec fn path_is_bound(path: Seq<u8>, prefix: Seq<u8>) -> bool {
    path::literally_under(path, prefix) && (path::is_clean(prefix) ==> path::stays_under(
        path,
        prefix,
    ))
}

impl<'a> Binding<'a> {
    pub open spec fn covers(&self, to: Destination) -> bool {
        &&& same_host(self.host@, to.host@)
        &&& self.port == to.port
        &&& self.path_prefix.is_some() ==> path_is_bound(to.path@, self.path_prefix.unwrap()@)
    }

    pub open spec fn holds_dummy_at(&self, location: usize) -> bool {
        exists|i: int|
            0 <= i < self.spots@.len() && (#[trigger] self.spots@[i]).location == location
                && self.spots@[i].has_dummy
    }
}

impl<'a> Rule<'a> {
    pub open spec fn covers(&self, to: Destination) -> bool {
        exists|i: int| 0 <= i < self.bindings@.len() && (#[trigger] self.bindings@[i]).covers(to)
    }

    pub open spec fn covers_dummy_at(&self, to: Destination, location: usize) -> bool {
        exists|i: int|
            0 <= i < self.bindings@.len() && (#[trigger] self.bindings@[i]).covers(to)
                && self.bindings@[i].holds_dummy_at(location)
    }

    pub open spec fn allows(&self, to: Destination) -> bool {
        &&& self.methods_allowed
        &&& self.paths.is_some() ==> {
            &&& !self.path_overridden
            &&& exists|i: int|
                0 <= i < self.paths.unwrap()@.len() && path_is_bound(
                    to.path@,
                    (#[trigger] self.paths.unwrap()@[i])@,
                )
        }
    }

    pub open spec fn may_apply(&self, to: Destination, action: Action, attach: bool) -> bool {
        &&& self.is_on
        &&& self.allows(to)
        &&& match action {
            Action::Replace { location } => self.has_dummy && self.covers_dummy_at(to, location),
            Action::Attach => attach && self.attaches && self.covers(to),
        }
    }
}

pub fn covers(host: &[u8], port: u16, path_prefix: Option<&[u8]>, to: &Destination) -> (covers:
    bool)
    ensures
        covers ==> same_host(host@, to.host@) && port == to.port && (path_prefix.is_some()
            ==> path_is_bound(to.path@, path_prefix.unwrap()@)),
{
    port == to.port && is_same_host(host, to.host) && match path_prefix {
        Some(prefix) => path::is_under(to.path, prefix),
        None => true,
    }
}

fn lowered(b: u8) -> (lowered: u8)
    ensures
        lowered == lower(b),
{
    if b'A' <= b && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

fn is_same_host(a: &[u8], b: &[u8]) -> (same: bool)
    ensures
        same == same_host(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a@.len(),
            a@.len() == b@.len(),
            forall|j: int| 0 <= j < i ==> lower(#[trigger] a@[j]) == lower(b@[j]),
        decreases a@.len() - i,
    {
        if lowered(a[i]) != lowered(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

pub fn path_is_allowed(paths: &[&[u8]], path: &[u8]) -> (allowed: bool)
    ensures
        allowed ==> exists|i: int|
            0 <= i < paths@.len() && path_is_bound(path@, (#[trigger] paths@[i])@),
{
    let mut i: usize = 0;
    while i < paths.len()
        invariant
            i <= paths@.len(),
        decreases paths@.len() - i,
    {
        if path::is_under(path, paths[i]) {
            assert(path_is_bound(path@, paths@[i as int]@));
            return true;
        }
        i += 1;
    }
    false
}

fn is_allowed(rule: &Rule, to: &Destination) -> (allowed: bool)
    ensures
        allowed ==> rule.allows(*to),
{
    if !rule.methods_allowed {
        return false;
    }
    match &rule.paths {
        Some(paths) => !rule.path_overridden && path_is_allowed(paths.as_slice(), to.path),
        None => true,
    }
}

fn is_listed(edits: &Vec<Edit>, rule: usize, location: usize) -> (listed: bool) {
    let mut i: usize = 0;
    while i < edits.len()
        invariant
            i <= edits@.len(),
        decreases edits@.len() - i,
    {
        if edits[i].rule == rule {
            if let Action::Replace { location: seen } = edits[i].action {
                if seen == location {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_replacing(edits: &Vec<Edit>, rule: usize) -> (replacing: bool)
    ensures
        replacing == exists|i: int| 0 <= i < edits@.len() && (#[trigger] edits@[i]).rule == rule,
{
    let mut i: usize = 0;
    while i < edits.len()
        invariant
            i <= edits@.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] edits@[j]).rule != rule,
        decreases edits@.len() - i,
    {
        if edits[i].rule == rule {
            return true;
        }
        i += 1;
    }
    false
}

fn is_covered(rule: &Rule, to: &Destination) -> (covered: bool)
    ensures
        covered ==> rule.covers(*to),
{
    let mut i: usize = 0;
    while i < rule.bindings.len()
        invariant
            i <= rule.bindings@.len(),
        decreases rule.bindings@.len() - i,
    {
        let binding = &rule.bindings[i];
        if covers(binding.host, binding.port, binding.path_prefix, to) {
            assert(rule.bindings@[i as int].covers(*to));
            return true;
        }
        i += 1;
    }
    false
}

pub open spec fn may_be_edited(
    rules: Seq<Rule>,
    to: Destination,
    attach: bool,
    edit: Edit,
    checked_policy: bool,
) -> bool {
    &&& edit.rule < rules.len()
    &&& rules[edit.rule as int].is_on
    &&& checked_policy ==> rules[edit.rule as int].allows(to)
    &&& match edit.action {
        Action::Replace { location } => rules[edit.rule as int].has_dummy
            && rules[edit.rule as int].covers_dummy_at(to, location),
        Action::Attach => attach && rules[edit.rule as int].attaches
            && rules[edit.rule as int].covers(to),
    }
}

fn add_replacements(
    rules: &Vec<Rule>,
    at: usize,
    to: &Destination,
    attach: Ghost<bool>,
    edits: &mut Vec<Edit>,
)
    requires
        at < rules@.len(),
        rules@[at as int].is_on,
        rules@[at as int].has_dummy,
        forall|i: int|
            0 <= i < old(edits)@.len() ==> may_be_edited(
                rules@,
                *to,
                attach@,
                #[trigger] old(edits)@[i],
                false,
            ),
    ensures
        forall|i: int|
            0 <= i < final(edits)@.len() ==> may_be_edited(
                rules@,
                *to,
                attach@,
                #[trigger] final(edits)@[i],
                false,
            ),
{
    let rule = &rules[at];
    let mut b: usize = 0;
    while b < rule.bindings.len()
        invariant
            b <= rule.bindings@.len(),
            at < rules@.len(),
            *rule == rules@[at as int],
            rule.is_on,
            rule.has_dummy,
            forall|i: int|
                0 <= i < edits@.len() ==> may_be_edited(
                    rules@,
                    *to,
                    attach@,
                    #[trigger] edits@[i],
                    false,
                ),
        decreases rule.bindings@.len() - b,
    {
        let binding = &rule.bindings[b];
        if covers(binding.host, binding.port, binding.path_prefix, to) {
            let mut s: usize = 0;
            while s < binding.spots.len()
                invariant
                    s <= binding.spots@.len(),
                    b < rule.bindings@.len(),
                    *binding == rule.bindings@[b as int],
                    binding.covers(*to),
                    at < rules@.len(),
                    *rule == rules@[at as int],
                    rule.is_on,
                    rule.has_dummy,
                    forall|i: int|
                        0 <= i < edits@.len() ==> may_be_edited(
                            rules@,
                            *to,
                            attach@,
                            #[trigger] edits@[i],
                            false,
                        ),
                decreases binding.spots@.len() - s,
            {
                let location = binding.spots[s].location;
                if binding.spots[s].has_dummy && !is_listed(edits, at, location) {
                    assert(binding.spots@[s as int].location == location);
                    assert(rule.bindings@[b as int].holds_dummy_at(location));
                    assert(rule.covers_dummy_at(*to, location));
                    edits.push(Edit { rule: at, action: Action::Replace { location } });
                }
                s += 1;
            }
        }
        b += 1;
    }
}

pub fn decide(rules: &Vec<Rule>, to: &Destination, attach: bool) -> (decision: Decision)
    ensures
        match decision {
            Decision::Inject(edits) => {
                &&& edits@.len() > 0
                &&& forall|i: int|
                    0 <= i < edits@.len() ==> (#[trigger] edits@[i]).rule < rules@.len()
                        && rules@[edits@[i].rule as int].may_apply(*to, edits@[i].action, attach)
                &&& forall|r: int|
                    0 <= r < rules@.len() && (#[trigger] rules@[r]).has_dummy ==> rules@[r].covers(
                        *to,
                    ) && rules@[r].is_on
            },
            Decision::Pass => forall|r: int|
                0 <= r < rules@.len() && (#[trigger] rules@[r]).has_dummy ==> rules@[r].covers(*to)
                    && rules@[r].is_on,
            Decision::Deny(r) | Decision::Off(r) | Decision::NotAllowed(r) => r < rules@.len(),
        },
{
    let mut edits: Vec<Edit> = Vec::new();
    let mut r: usize = 0;
    while r < rules.len()
        invariant
            r <= rules@.len(),
            forall|i: int|
                0 <= i < edits@.len() ==> may_be_edited(
                    rules@,
                    *to,
                    attach,
                    #[trigger] edits@[i],
                    false,
                ),
            forall|q: int|
                0 <= q < r && (#[trigger] rules@[q]).has_dummy ==> rules@[q].covers(*to)
                    && rules@[q].is_on,
        decreases rules@.len() - r,
    {
        if rules[r].has_dummy {
            if !is_covered(&rules[r], to) {
                return Decision::Deny(r);
            }
            if !rules[r].is_on {
                return Decision::Off(r);
            }
            add_replacements(rules, r, to, Ghost(attach), &mut edits);
        }
        r += 1;
    }
    if attach {
        let mut r: usize = 0;
        while r < rules.len()
            invariant
                attach,
                r <= rules@.len(),
                forall|i: int|
                    0 <= i < edits@.len() ==> may_be_edited(
                        rules@,
                        *to,
                        attach,
                        #[trigger] edits@[i],
                        false,
                    ),
            decreases rules@.len() - r,
        {
            if rules[r].attaches && rules[r].is_on && !is_replacing(&edits, r) && is_covered(
                &rules[r],
                to,
            ) {
                edits.push(Edit { rule: r, action: Action::Attach });
            }
            r += 1;
        }
    }
    let mut i: usize = 0;
    while i < edits.len()
        invariant
            i <= edits@.len(),
            forall|j: int|
                0 <= j < edits@.len() ==> may_be_edited(
                    rules@,
                    *to,
                    attach,
                    #[trigger] edits@[j],
                    j < i,
                ),
        decreases edits@.len() - i,
    {
        let rule = edits[i].rule;
        assert(may_be_edited(rules@, *to, attach, edits@[i as int], false));
        if !is_allowed(&rules[rule], to) {
            return Decision::NotAllowed(rule);
        }
        i += 1;
    }
    if edits.len() == 0 {
        Decision::Pass
    } else {
        assert forall|j: int| 0 <= j < edits@.len() implies (#[trigger] edits@[j]).rule
            < rules@.len() && rules@[edits@[j].rule as int].may_apply(
            *to,
            edits@[j].action,
            attach,
        ) by {
            assert(may_be_edited(rules@, *to, attach, edits@[j], j < i));
        }
        Decision::Inject(edits)
    }
}

}
