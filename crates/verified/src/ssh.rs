use vstd::prelude::*;

verus! {

pub struct Bind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub verified: bool,
    pub forwarding: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum BindRefusal {
    BadSignature,
    Forwarded,
    AlreadyBound,
    Poisoned,
}

#[derive(Clone, Copy, Debug)]
pub enum Refusal {
    NoSessionBind,
    BindFailed,
    Forwarded,
    HostKeyNotBound,
    NotUserAuth,
    SessionMismatch,
    UserNotAllowed,
    KeyMismatch,
    HostKeyMismatch,
    UnsupportedFlags,
}

enum State {
    Unbound,
    Bound { host_key: Vec<u8>, session_id: Vec<u8> },
    Forwarded,
    Poisoned,
}

pub enum Attempt {
    Undecodable,
    Bind { host_key: Seq<u8>, session_id: Seq<u8>, verified: bool, forwarding: bool },
}

pub struct Connection {
    state: State,
    attempts: Ghost<Seq<Attempt>>,
}

pub struct Request<'a> {
    pub data: &'a [u8],
    pub key: &'a [u8],
    pub algorithm: &'a [u8],
    pub flags: u32,
}

pub struct UserAuth<'a> {
    pub session_id: &'a [u8],
    pub user: &'a [u8],
    pub hostbound: bool,
    pub algorithm: &'a [u8],
    pub key: &'a [u8],
    pub host_key: &'a [u8],
}

pub open spec fn u32_bytes(n: int) -> Seq<u8> {
    seq![
        (n / 0x100_0000) as u8,
        (n / 0x1_0000 % 0x100) as u8,
        (n / 0x100 % 0x100) as u8,
        (n % 0x100) as u8,
    ]
}

#[verifier::opaque]
pub open spec fn field(bytes: Seq<u8>) -> Seq<u8> {
    u32_bytes(bytes.len() as int) + bytes
}

pub open spec fn service_name() -> Seq<u8> {
    seq![115u8, 115, 104, 45, 99, 111, 110, 110, 101, 99, 116, 105, 111, 110]
}

pub open spec fn publickey_name() -> Seq<u8> {
    seq![112u8, 117, 98, 108, 105, 99, 107, 101, 121]
}

pub open spec fn hostbound_name() -> Seq<u8> {
    seq![
        112u8, 117, 98, 108, 105, 99, 107, 101, 121, 45, 104, 111, 115, 116, 98, 111, 117, 110, 100,
        45, 118, 48, 48, 64, 111, 112, 101, 110, 115, 115, 104, 46, 99, 111, 109,
    ]
}

impl<'a> UserAuth<'a> {
    pub open spec fn encoding(self) -> Seq<u8> {
        field(self.session_id@) + seq![50u8] + field(self.user@) + field(service_name()) + field(
            self.method(),
        ) + seq![1u8] + field(self.algorithm@) + field(self.key@) + self.host_key_field()
    }

    pub open spec fn method(self) -> Seq<u8> {
        if self.hostbound {
            hostbound_name()
        } else {
            publickey_name()
        }
    }

    pub open spec fn host_key_field(self) -> Seq<u8> {
        if self.hostbound {
            field(self.host_key@)
        } else {
            Seq::empty()
        }
    }
}

pub open spec fn is_the_only_bind(
    attempts: Seq<Attempt>,
    host_key: Seq<u8>,
    session_id: Seq<u8>,
) -> bool {
    attempts == seq![
        Attempt::Bind { host_key, session_id, verified: true, forwarding: false },
    ]
}

pub open spec fn may_sign(
    attempts: Seq<Attempt>,
    request: Request,
    host_key: Seq<u8>,
    auth: UserAuth,
) -> bool {
    &&& is_the_only_bind(attempts, host_key, auth.session_id@)
    &&& request.data@ == auth.encoding()
    &&& auth.user@.len() > 0
    &&& auth.key@ == request.key@
    &&& auth.algorithm@ == request.algorithm@
    &&& auth.hostbound ==> auth.host_key@ == host_key
    &&& request.flags == 0
}

impl Connection {
    pub closed spec fn attempts(&self) -> Seq<Attempt> {
        self.attempts@
    }

    pub open spec fn is_bound_to(&self, host_key: Seq<u8>) -> bool {
        exists|session_id: Seq<u8>| #[trigger]
            is_the_only_bind(self.attempts(), host_key, session_id)
    }

    pub closed spec fn well_formed(&self) -> bool {
        match self.state {
            State::Unbound => self.attempts@.len() == 0,
            State::Bound { host_key, session_id } => is_the_only_bind(
                self.attempts@,
                host_key@,
                session_id@,
            ),
            State::Forwarded | State::Poisoned => self.attempts@.len() > 0
                && !exists|host_key: Seq<u8>, session_id: Seq<u8>|
                is_the_only_bind(self.attempts@, host_key, session_id),
        }
    }

    pub fn new() -> (connection: Self)
        ensures
            connection.well_formed(),
            connection.attempts().len() == 0,
    {
        Connection { state: State::Unbound, attempts: Ghost(Seq::empty()) }
    }

    pub fn bind(&mut self, bind: Bind) -> (result: Result<(), BindRefusal>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).attempts() == old(self).attempts().push(
                Attempt::Bind {
                    host_key: bind.host_key@,
                    session_id: bind.session_id@,
                    verified: bind.verified,
                    forwarding: bind.forwarding,
                },
            ),
            result.is_ok() ==> is_the_only_bind(
                final(self).attempts(),
                bind.host_key@,
                bind.session_id@,
            ),
    {
        let ghost before = self.attempts@;
        let ghost attempt = Attempt::Bind {
            host_key: bind.host_key@,
            session_id: bind.session_id@,
            verified: bind.verified,
            forwarding: bind.forwarding,
        };
        self.attempts = Ghost(before.push(attempt));
        proof {
            attempts_after(before, attempt);
        }
        let result = match &self.state {
            State::Unbound => if !bind.verified {
                Err(BindRefusal::BadSignature)
            } else if bind.forwarding {
                Err(BindRefusal::Forwarded)
            } else {
                Ok(())
            },
            State::Bound { .. } => Err(BindRefusal::AlreadyBound),
            State::Forwarded => Err(BindRefusal::Forwarded),
            State::Poisoned => Err(BindRefusal::Poisoned),
        };
        self.state = match result {
            Ok(()) => State::Bound { host_key: bind.host_key, session_id: bind.session_id },
            Err(BindRefusal::Forwarded) => State::Forwarded,
            Err(_) => State::Poisoned,
        };
        result
    }

    pub fn reject_undecodable(&mut self)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).attempts() == old(self).attempts().push(Attempt::Undecodable),
    {
        let ghost before = self.attempts@;
        self.attempts = Ghost(before.push(Attempt::Undecodable));
        proof {
            attempts_after(before, Attempt::Undecodable);
        }
        self.state = match &self.state {
            State::Forwarded => State::Forwarded,
            _ => State::Poisoned,
        };
    }

    pub fn host_key(&self) -> (host_key: Result<&[u8], Refusal>)
        requires
            self.well_formed(),
        ensures
            host_key matches Ok(bound) ==> self.is_bound_to(bound@),
    {
        match &self.state {
            State::Unbound => Err(Refusal::NoSessionBind),
            State::Poisoned => Err(Refusal::BindFailed),
            State::Forwarded => Err(Refusal::Forwarded),
            State::Bound { host_key, session_id } => {
                let bound = host_key.as_slice();
                assert(bound@ == host_key@);
                assert(is_the_only_bind(self.attempts(), bound@, session_id@));
                assert(self.is_bound_to(bound@));
                Ok(bound)
            },
        }
    }

    pub fn authorize<'r>(
        &self,
        request: &Request<'r>,
        bound_host_key: Option<&[u8]>,
        users: &[&[u8]],
    ) -> (outcome: (Option<UserAuth<'r>>, Option<Refusal>))
        requires
            self.well_formed(),
        ensures
            outcome.1.is_none() ==> {
                &&& bound_host_key.is_some()
                &&& outcome.0.is_some()
                &&& may_sign(
                    self.attempts(),
                    *request,
                    bound_host_key.unwrap()@,
                    outcome.0.unwrap(),
                )
                &&& exists|i: int|
                    0 <= i < users@.len() && (#[trigger] users@[i])@ == outcome.0.unwrap().user@
            },
    {
        let (host_key, session_id) = match &self.state {
            State::Unbound => return (None, Some(Refusal::NoSessionBind)),
            State::Poisoned => return (None, Some(Refusal::BindFailed)),
            State::Forwarded => return (None, Some(Refusal::Forwarded)),
            State::Bound { host_key, session_id } => (host_key.as_slice(), session_id.as_slice()),
        };
        match bound_host_key {
            Some(bound) if is_same(bound, host_key) => {},
            _ => return (None, Some(Refusal::HostKeyNotBound)),
        }
        let auth = match parse(request.data) {
            Some(auth) => auth,
            None => return (None, Some(Refusal::NotUserAuth)),
        };
        let refusal = if !is_same(auth.session_id, session_id) {
            Some(Refusal::SessionMismatch)
        } else if !is_listed(users, auth.user) {
            Some(Refusal::UserNotAllowed)
        } else if !is_same(auth.algorithm, request.algorithm) || !is_same(auth.key, request.key) {
            Some(Refusal::KeyMismatch)
        } else if auth.hostbound && !is_same(auth.host_key, host_key) {
            Some(Refusal::HostKeyMismatch)
        } else if request.flags != 0 {
            Some(Refusal::UnsupportedFlags)
        } else {
            None
        };
        (Some(auth), refusal)
    }
}

fn is_same(a: &[u8], b: &[u8]) -> (same: bool)
    ensures
        same == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a@.len(),
            a@.len() == b@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a@.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

fn is_listed(users: &[&[u8]], user: &[u8]) -> (listed: bool)
    ensures
        listed ==> exists|i: int| 0 <= i < users@.len() && (#[trigger] users@[i])@ == user@,
{
    let mut i: usize = 0;
    while i < users.len()
        invariant
            i <= users@.len(),
        decreases users@.len() - i,
    {
        if is_same(users[i], user) {
            assert(users@[i as int]@ == user@);
            return true;
        }
        i += 1;
    }
    false
}

proof fn a_length_has_one_encoding(b0: u8, b1: u8, b2: u8, b3: u8, len: u32)
    requires
        len == b0 * 0x100_0000 + b1 * 0x1_0000 + b2 * 0x100 + b3,
    ensures
        u32_bytes(len as int) == seq![b0, b1, b2, b3],
{
    assert(len / 0x100_0000 == b0);
    assert(len / 0x1_0000 == b0 * 0x100 + b1);
    assert(len / 0x100 == b0 * 0x1_0000 + b1 * 0x100 + b2);
    assert(len / 0x1_0000 % 0x100 == b1);
    assert(len / 0x100 % 0x100 == b2);
    assert(len % 0x100 == b3);
    assert(u32_bytes(len as int) =~= seq![b0, b1, b2, b3]);
}

fn read_field<'a>(data: &'a [u8], at: usize) -> (read: Option<(&'a [u8], usize)>)
    requires
        at <= data@.len(),
    ensures
        match read {
            Some((bytes, next)) => {
                &&& at <= next <= data@.len()
                &&& bytes@.len() <= u32::MAX
                &&& data@.subrange(at as int, next as int) == field(bytes@)
            },
            None => true,
        },
{
    if data.len() - at < 4 {
        return None;
    }
    let len = data[at] as u32 * 0x100_0000 + data[at + 1] as u32 * 0x1_0000 + data[at + 2] as u32
        * 0x100 + data[at + 3] as u32;
    let start = at + 4;
    proof {
        a_length_has_one_encoding(
            data@[at as int],
            data@[at + 1],
            data@[at + 2],
            data@[at + 3],
            len,
        );
    }
    if ((data.len() - start) as u64) < len as u64 {
        return None;
    }
    let next = start + len as usize;
    let bytes = vstd::slice::slice_subrange(data, start, next);
    assert(data@.subrange(at as int, start as int) =~= u32_bytes(len as int));
    assert(data@.subrange(at as int, next as int) =~= u32_bytes(len as int) + bytes@);
    assert(data@.subrange(at as int, next as int) == field(bytes@)) by {
        reveal(field);
    }
    Some((bytes, next))
}

fn read_byte(data: &[u8], at: usize, wanted: u8) -> (next: Option<usize>)
    requires
        at <= data@.len(),
    ensures
        match next {
            Some(next) => at < next <= data@.len() && data@.subrange(at as int, next as int)
                == seq![wanted],
            None => true,
        },
{
    if at < data.len() && data[at] == wanted {
        assert(data@.subrange(at as int, at + 1) =~= seq![wanted]);
        Some(at + 1)
    } else {
        None
    }
}

fn is_service(name: &[u8]) -> (is: bool)
    ensures
        is == (name@ == service_name()),
{
    let wanted: [u8; 14] = [115, 115, 104, 45, 99, 111, 110, 110, 101, 99, 116, 105, 111, 110];
    assert(wanted@ =~= service_name());
    is_same(name, wanted.as_slice())
}

fn is_publickey(name: &[u8]) -> (is: bool)
    ensures
        is == (name@ == publickey_name()),
{
    let wanted: [u8; 9] = [112, 117, 98, 108, 105, 99, 107, 101, 121];
    assert(wanted@ =~= publickey_name());
    is_same(name, wanted.as_slice())
}

fn is_hostbound(name: &[u8]) -> (is: bool)
    ensures
        is == (name@ == hostbound_name()),
{
    let wanted: [u8; 35] = [
        112, 117, 98, 108, 105, 99, 107, 101, 121, 45, 104, 111, 115, 116, 98, 111, 117, 110, 100,
        45, 118, 48, 48, 64, 111, 112, 101, 110, 115, 115, 104, 46, 99, 111, 109,
    ];
    assert(wanted@ =~= hostbound_name());
    is_same(name, wanted.as_slice())
}

fn parse<'a>(data: &'a [u8]) -> (auth: Option<UserAuth<'a>>)
    ensures
        auth.is_some() ==> data@ == auth.unwrap().encoding() && auth.unwrap().user@.len() > 0
            && auth.unwrap().is_encodable(),
{
    let ghost d = data@;
    let (session_id, a) = read_field(data, 0)?;
    let b = read_byte(data, a, 50)?;
    let (user, c) = read_field(data, b)?;
    let (service, e) = read_field(data, c)?;
    if !is_service(service) {
        return None;
    }
    let (method, f) = read_field(data, e)?;
    let g = read_byte(data, f, 1)?;
    let (algorithm, h) = read_field(data, g)?;
    let (key, i) = read_field(data, h)?;
    let hostbound = is_hostbound(method);
    if !hostbound && !is_publickey(method) {
        return None;
    }
    let (host_key, end) = if hostbound {
        read_field(data, i)?
    } else {
        (vstd::slice::slice_subrange(data, i, i), i)
    };
    if end != data.len() || user.len() == 0 {
        return None;
    }
    let auth = UserAuth { session_id, user, hostbound, algorithm, key, host_key };
    proof {
        let last = if hostbound {
            field(host_key@)
        } else {
            Seq::empty()
        };
        assert(d.subrange(i as int, end as int) =~= last);
        assert(d =~= d.subrange(0, a as int) + d.subrange(a as int, b as int) + d.subrange(
            b as int,
            c as int,
        ) + d.subrange(c as int, e as int) + d.subrange(e as int, f as int) + d.subrange(
            f as int,
            g as int,
        ) + d.subrange(g as int, h as int) + d.subrange(h as int, i as int) + d.subrange(
            i as int,
            end as int,
        ));
    }
    Some(auth)
}

impl<'a> UserAuth<'a> {
    pub open spec fn is_encodable(self) -> bool {
        &&& self.session_id@.len() <= u32::MAX
        &&& self.user@.len() <= u32::MAX
        &&& self.algorithm@.len() <= u32::MAX
        &&& self.key@.len() <= u32::MAX
        &&& self.host_key@.len() <= u32::MAX
    }
}

proof fn a_field_reads_one_way(a: Seq<u8>, b: Seq<u8>, after_a: Seq<u8>, after_b: Seq<u8>)
    requires
        a.len() <= u32::MAX,
        b.len() <= u32::MAX,
        field(a) + after_a == field(b) + after_b,
    ensures
        a == b,
        after_a == after_b,
{
    reveal(field);
    let left = field(a) + after_a;
    let right = field(b) + after_b;
    let (m, n) = (a.len() as int, b.len() as int);
    assert(left[0] == u32_bytes(m)[0] && left[1] == u32_bytes(m)[1] && left[2] == u32_bytes(m)[2]
        && left[3] == u32_bytes(m)[3]);
    assert(right[0] == u32_bytes(n)[0] && right[1] == u32_bytes(n)[1] && right[2] == u32_bytes(n)[2]
        && right[3] == u32_bytes(n)[3]);
    assert(m == n);
    assert(a =~= left.subrange(4, 4 + m));
    assert(b =~= right.subrange(4, 4 + n));
    assert(after_a =~= left.skip(4 + m));
    assert(after_b =~= right.skip(4 + n));
}

pub proof fn signed_data_reads_one_way(a: UserAuth, b: UserAuth)
    requires
        a.is_encodable(),
        b.is_encodable(),
        a.encoding() == b.encoding(),
    ensures
        a.session_id@ == b.session_id@,
        a.user@ == b.user@,
        a.hostbound == b.hostbound,
        a.algorithm@ == b.algorithm@,
        a.key@ == b.key@,
        a.hostbound ==> a.host_key@ == b.host_key@,
{
    let (a7, b7) = (a.host_key_field(), b.host_key_field());
    let (a6, b6) = (field(a.key@) + a7, field(b.key@) + b7);
    let (a5, b5) = (field(a.algorithm@) + a6, field(b.algorithm@) + b6);
    let (a4, b4) = (seq![1u8] + a5, seq![1u8] + b5);
    let (a3, b3) = (field(a.method()) + a4, field(b.method()) + b4);
    let (a2, b2) = (field(service_name()) + a3, field(service_name()) + b3);
    let (a1, b1) = (field(a.user@) + a2, field(b.user@) + b2);
    let (a0, b0) = (seq![50u8] + a1, seq![50u8] + b1);
    assert(a.encoding() =~= field(a.session_id@) + a0);
    assert(b.encoding() =~= field(b.session_id@) + b0);
    a_field_reads_one_way(a.session_id@, b.session_id@, a0, b0);
    assert(a1 =~= a0.skip(1) && b1 =~= b0.skip(1));
    a_field_reads_one_way(a.user@, b.user@, a2, b2);
    a_field_reads_one_way(service_name(), service_name(), a3, b3);
    a_field_reads_one_way(a.method(), b.method(), a4, b4);
    assert(hostbound_name().len() == 35 && publickey_name().len() == 9);
    assert(a5 =~= a4.skip(1) && b5 =~= b4.skip(1));
    a_field_reads_one_way(a.algorithm@, b.algorithm@, a6, b6);
    a_field_reads_one_way(a.key@, b.key@, a7, b7);
    if a.hostbound {
        assert(a7 + Seq::<u8>::empty() =~= a7 && b7 + Seq::<u8>::empty() =~= b7);
        a_field_reads_one_way(a.host_key@, b.host_key@, Seq::empty(), Seq::empty());
    }
}

proof fn attempts_after(before: Seq<Attempt>, attempt: Attempt)
    ensures
        before.push(attempt).len() > 0,
        before.len() > 0 ==> forall|host_key: Seq<u8>, session_id: Seq<u8>|
            !#[trigger] is_the_only_bind(before.push(attempt), host_key, session_id),
        before.len() == 0 ==> before.push(attempt) == seq![attempt],
        forall|host_key: Seq<u8>, session_id: Seq<u8>| #[trigger]
            is_the_only_bind(before.push(attempt), host_key, session_id) ==> attempt
                == (Attempt::Bind { host_key, session_id, verified: true, forwarding: false }),
{
    let after = before.push(attempt);
    if before.len() == 0 {
        assert(after =~= seq![attempt]);
    }
    assert forall|host_key: Seq<u8>, session_id: Seq<u8>| #[trigger]
        is_the_only_bind(after, host_key, session_id) implies before.len() == 0 && attempt
        == (Attempt::Bind { host_key, session_id, verified: true, forwarding: false }) by {
        assert(after.last() == attempt);
        assert(after.len() == 1);
        assert(after[0] == (Attempt::Bind {
            host_key,
            session_id,
            verified: true,
            forwarding: false,
        }));
    }
}

}
