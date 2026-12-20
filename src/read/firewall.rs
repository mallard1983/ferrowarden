//! The host's nftables rules, and a copy of them in a network of the call's
//! own (the power `firewall`).
//!
//! The kernel asks for `CAP_NET_ADMIN` to list the rules, and the same
//! capability changes them. So the command never has it in the host's
//! network. The helper reads the rules itself ([`Rules::of_this_network`],
//! which sends only requests that list), and puts them into a new, empty
//! network ([`Rules::put_into_this_network`]), where the command may list
//! them.
//!
//! The kernel lists an object in the form in which it takes a new one, but
//! for what only a listing has (handles and counts of users), and for two
//! things in a rule ([`Object::takeable`]). Nothing else is decoded here. **A copy that is not the whole is refused.** An attribute
//! this file does not know is a refusal, so is any object the kernel does not
//! take, and in the end the copy is read back and compared.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::{reason, refuse, Refusal};
use crate::install::fsx::errno;

/// The longest the reading takes, however often the rules change meanwhile,
/// and the longest the copy takes.
pub(crate) const COPY_TIME: Duration = Duration::from_secs(10);
/// The most bytes the rules may be.
const MAX_BYTES: usize = 32 * 1024 * 1024;
/// The most bytes of one message. An attribute has at most 64 KiB, and the
/// kernel ends a message of a listing long before this.
const MAX_MESSAGE: usize = 256 * 1024;

// `linux/netlink.h`, `linux/netfilter/nfnetlink.h`.
const REQUEST: u16 = 0x1;
const DUMP: u16 = 0x300;
/// The list changed while the kernel wrote it.
const INTERRUPTED: u16 = 0x10;
const CREATE: u16 = 0x400;
const APPEND: u16 = 0x800;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;
const NFTABLES: u16 = 10;
/// The flags in the type of an attribute.
const NOT_TYPE: u16 = 0xc000;
/// Of a netlink header, and with the header of netfilter after it.
const HEADER: usize = 16;
const HEADERS: usize = 20;

// `linux/netfilter/nf_tables.h`. The name of the table is attribute 1 of
// everything, and the second name (the chain of a rule, the set of elements)
// is in `NAME_2` of sets, elements and rules.
const GET_GENERATION: u16 = 16;
const NAME_1: u16 = 1;
const NAME_2: u16 = 2;
const TABLE_FLAGS: u16 = 2;
const TABLE_OWNED: u32 = 0x2;
const CHAIN_NAME: u16 = 3;
const CHAIN_FLAGS: u16 = 10;
const CHAIN_BINDING: u32 = 0x4;
const SET_ID: u16 = 10;
const ELEMENTS: u16 = 3;
const ELEMENT_EXPIRATION: u16 = 5;
/// The least time that is left to an element in the copy, in milliseconds: one
/// tick of the slowest kernel clock. The kernel takes less than a tick for
/// nothing said, and gives the element its whole time again.
const LEAST_LEFT: u64 = 10;
const RULE_EXPRESSIONS: u16 = 4;
/// Which protocol a rule's parts from the older kind (`xt`) are for, and
/// whether for any other. The kernel needs it and does not list it.
const RULE_COMPAT: u16 = 5;
const IPV4: u8 = libc::AF_INET as u8;
const EXPRESSION_NAME: u16 = 1;
const EXPRESSION_DATA: u16 = 2;
/// What the kernel lists as 0 when it is not there, and then does not take
/// in every case: the timeout of a `dynset` (an addition to a set), the flags
/// of an `exthdr` (an option of TCP, say) and those of an `osf` (a guess at
/// the operating system). Without it, it is 0 again.
const NOT_THERE: &[(&[u8], u16)] = &[(b"dynset\0", 6), (b"exthdr\0", 5), (b"osf\0", 3)];
const DYNSET_FLAGS: u16 = 9;
const DYNSET_EXPRESSIONS: u16 = 10;
const DYNSET_HAS_EXPRESSIONS: u32 = 0x2;

/// One kind of object.
struct Kind {
    /// The message that makes one. The one that lists them is the next.
    new: u16,
    /// The attributes that make the object.
    made_of: &'static [u16],
    /// Those that only a listing has: handles, counts of users, padding.
    listing: &'static [u16],
}

const TABLES: usize = 0;
const CHAINS: usize = 1;
const SETS: usize = 4;
const SET_ELEMENTS: usize = 5;
const RULES: usize = 6;

/// In the order in which they are made: each needs only kinds before it.
const KINDS: [Kind; 7] = [
    Kind {
        new: 0,
        // Name, flags, the comment.
        made_of: &[1, 2, 6],
        // 7 is the socket of the program that holds the table.
        listing: &[3, 4, 5, 7],
    },
    Kind {
        new: 3,
        // Table, name, hook, policy, type, counters, flags, the comment.
        made_of: &[1, 3, 4, 5, 7, 8, 10, 12],
        listing: &[2, 6, 9],
    },
    // Named counters, quotas, limits and so on.
    Kind {
        new: 18,
        made_of: &[1, 2, 3, 4, 8],
        listing: &[5, 6, 7],
    },
    // Flowtables.
    Kind {
        new: 22,
        made_of: &[1, 2, 3, 7],
        listing: &[4, 5, 6],
    },
    Kind {
        new: 9,
        // All from the table to the garbage collection, then the comment,
        // the type of a map's objects and the expressions.
        made_of: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 17, 18],
        // 19 and 20: which of its structures the kernel picked, and how many
        // elements there are.
        listing: &[14, 16, 19, 20],
    },
    Kind {
        new: 12,
        made_of: &[1, 2, 3],
        listing: &[],
    },
    Kind {
        new: 6,
        // Table, chain, expressions, what an old module needs, the comment.
        made_of: &[1, 2, 4, 5, 7],
        listing: &[3, 6, 8],
    },
];

/// What the command's stderr begins with on a host that has rules of the
/// older kind too. They are not nftables rules, so no list of those has them,
/// and a reader must not take the list for all there is.
pub(crate) const OLDER_RULES: &str =
    "ferrowarden-read: this host also has tables of iptables-legacy, which are not shown\n";

/// Whether this network has tables of `iptables-legacy`. The files are there
/// when the kernel has the module, and name the tables in use.
pub(crate) fn older_rules() -> bool {
    ["ip", "ip6", "arp"].iter().any(|kind| {
        std::fs::read(format!("/proc/net/{kind}_tables_names")).is_ok_and(|names| !names.is_empty())
    })
}

const NOT_COPIED: Refusal = Refusal(reason::FIREWALL_NOT_COPIED);

/// Attributes one after another: the type with its flags, and the value.
type Attributes = Vec<(u16, Vec<u8>)>;

fn attributes(mut bytes: &[u8]) -> Result<Attributes, Refusal> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (Some(len), Some(kind)) = (u16_at(bytes, 0), u16_at(bytes, 2)) else {
            return Err(NOT_COPIED);
        };
        let len = usize::from(len);
        let value = bytes.get(4..len).ok_or(NOT_COPIED)?;
        out.push((kind, value.to_vec()));
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(out)
}

fn put(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), Refusal> {
    let len = u16::try_from(value.len() + 4).map_err(|_| NOT_COPIED)?;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
    Ok(())
}

fn written(attributes: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, Refusal> {
    let mut out = Vec::new();
    for (kind, value) in attributes {
        put(&mut out, *kind, value)?;
    }
    Ok(out)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn find(attributes: &[(u16, Vec<u8>)], kind: u16) -> Option<&[u8]> {
    attributes
        .iter()
        .find(|(k, _)| k & !NOT_TYPE == kind)
        .map(|(_, v)| v.as_slice())
}

/// The value of an attribute that is a number, 0 when there is none.
fn number(attributes: &[(u16, Vec<u8>)], kind: u16) -> u32 {
    find(attributes, kind)
        .and_then(|v| v.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

/// A table, a chain and so on, as the kernel takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Object {
    family: u8,
    attributes: Attributes,
}

impl Object {
    /// One that a listing named. An attribute nobody knows is a refusal: it
    /// may be what a reader of the rules had to know.
    fn listed(kind: &Kind, family: u8, body: &[u8]) -> Result<Self, Refusal> {
        let mut attributes = attributes(body)?;
        for (name, _) in &attributes {
            let name = name & !NOT_TYPE;
            if !kind.made_of.contains(&name) && !kind.listing.contains(&name) {
                return Err(NOT_COPIED);
            }
        }
        attributes.retain(|(name, _)| kind.made_of.contains(&(name & !NOT_TYPE)));
        Ok(Self { family, attributes })
    }

    fn name(&self, kind: u16) -> Vec<u8> {
        find(&self.attributes, kind).unwrap_or_default().to_vec()
    }

    /// The family, the table and one more name.
    fn key(&self, second: u16) -> Key {
        (self.family, self.name(NAME_1), self.name(second))
    }
}

type Key = (u8, Vec<u8>, Vec<u8>);

/// The elements of one set, in the order of their bytes, and whether each
/// goes by itself after a time.
type Elements = Vec<(Vec<u8>, bool)>;

/// All rules of one network, and when each list of elements was asked for.
pub(crate) struct Rules([Vec<Object>; 7], Vec<Instant>);

impl Rules {
    /// Those of the network this process is in.
    pub(crate) fn of_this_network(until: Instant) -> Result<Self, Refusal> {
        Self::told_by(&Socket::new(until)?)
    }

    fn told_by(socket: &Socket) -> Result<Self, Refusal> {
        loop {
            let before = socket.generation()?;
            let rules = Self::read(socket)?;
            if let (Some(rules), true) = (rules, socket.generation()? == before) {
                return Ok(rules);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How many tables of this name there are, and chains and rules in it.
    #[cfg(test)]
    pub(crate) fn named(&self, table: &str) -> [usize; 3] {
        let table = format!("{table}\0").into_bytes();
        [TABLES, CHAINS, RULES].map(|at| {
            self.0[at]
                .iter()
                .filter(|o| o.name(NAME_1) == table)
                .count()
        })
    }

    /// `None` when they changed while one kind was listed.
    fn read(socket: &Socket) -> Result<Option<Self>, Refusal> {
        // When each list of elements was asked for, and so what time was left.
        let mut asked_at = Vec::new();
        let mut rules: [Vec<Object>; 7] = Default::default();
        let mut bytes = 0;
        // A table that a program holds goes when the program ends, and one
        // device's chains go with the device. The kernel does not count either
        // as a change, but the list of tables is another then: each is listed
        // with its handle and with how much is in it.
        let tables = |bytes: &mut usize| socket.list(KINDS[TABLES].new + 1, 0, &[], bytes);
        let Some(before) = tables(&mut bytes)? else {
            return Ok(None);
        };
        for (at, kind) in KINDS.iter().enumerate() {
            // Elements are listed one set at a time, all else at once.
            let mut asked = vec![(0, Vec::new())];
            if at == SET_ELEMENTS {
                asked.clear();
                for set in &rules[SETS] {
                    let mut which = Vec::new();
                    for name in [NAME_1, NAME_2] {
                        put(&mut which, name, &set.name(name))?;
                    }
                    asked.push((set.family, which));
                }
            }
            for (family, which) in asked {
                let now = Instant::now();
                let Some(listed) = socket.list(kind.new + 1, family, &which, &mut bytes)? else {
                    return Ok(None);
                };
                for (family, body) in listed {
                    let mut object = Object::listed(kind, family, &body)?;
                    match at {
                        TABLES => object.disown(),
                        RULES => object.takeable()?,
                        _ => {}
                    }
                    let empty = find(&object.attributes, ELEMENTS).is_none_or(<[u8]>::is_empty);
                    if at != SET_ELEMENTS || !empty {
                        rules[at].push(object);
                        if at == SET_ELEMENTS {
                            asked_at.push(now);
                        }
                    }
                }
            }
        }
        let same = tables(&mut bytes)?.is_some_and(|after| after == before);
        Ok(same.then_some(Self(rules, asked_at)))
    }

    /// Makes these rules in the network this process is in, which has none,
    /// and makes sure that they are all there. `enter` is called in between:
    /// the socket needs a capability of the host for its size, and after that
    /// some rules are only taken from the user namespace of the network (those
    /// for the owner of a socket, `-m owner`).
    pub(crate) fn put_into_this_network(
        &self,
        until: Instant,
        enter: impl FnOnce() -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let socket = Socket::new(until)?;
        enter()?;
        socket.make(&self.batch()?)?;
        if self.same_as(&Self::told_by(&socket)?)? {
            Ok(())
        } else {
            Err(NOT_COPIED)
        }
    }

    /// The one transaction that makes all of it.
    fn batch(&self) -> Result<Vec<u8>, Refusal> {
        let mut out = Vec::new();
        let edge = |out: &mut Vec<u8>, kind: u16| message(out, kind, REQUEST, 0, NFTABLES, &[]);
        edge(&mut out, BATCH_BEGIN)?;
        let mut sets = 0u32;
        for (at, kind) in KINDS.iter().enumerate() {
            let objects = if at == RULES {
                self.rules_in_order()
            } else {
                self.0[at].iter().collect()
            };
            for (n, object) in objects.into_iter().enumerate() {
                let mut body = if at == SET_ELEMENTS {
                    let passed = self.1.get(n).map_or(Duration::ZERO, Instant::elapsed);
                    written(&aged(&object.attributes, passed)?)?
                } else {
                    written(&object.attributes)?
                };
                if at == SETS {
                    // The kernel wants a number for it, to be used in this
                    // transaction alone.
                    sets += 1;
                    put(&mut body, SET_ID, &sets.to_be_bytes())?;
                }
                let more = if at == RULES { APPEND } else { 0 };
                let flags = REQUEST | CREATE | more;
                let kind = NFTABLES << 8 | kind.new;
                message(&mut out, kind, flags, object.family, 0, &body)?;
            }
        }
        edge(&mut out, BATCH_END)?;
        Ok(out)
    }

    /// The rules, chain after chain. A chain without a name of its own
    /// (`jump { ... }`) takes no more rules once the rule that holds it is
    /// there, so its rules come before that one. Where the order is wrong the
    /// kernel refuses, so it is enough to look for the chain's name.
    fn rules_in_order(&self) -> Vec<&Object> {
        let inner: Vec<Key> = self.0[CHAINS]
            .iter()
            .filter(|c| number(&c.attributes, CHAIN_FLAGS) & CHAIN_BINDING != 0)
            .map(|c| c.key(CHAIN_NAME))
            .collect();
        if inner.is_empty() {
            return self.0[RULES].iter().collect();
        }
        let mut of: BTreeMap<Key, Vec<&Object>> = BTreeMap::new();
        for rule in &self.0[RULES] {
            of.entry(rule.key(NAME_2)).or_default().push(rule);
        }
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for chain in of.keys() {
            chain_in_order(chain, &of, &inner, &mut seen, &mut out);
        }
        out
    }

    /// Whether `copy` is the same. Elements may come in another order, and
    /// those that go by themselves may be gone.
    fn same_as(&self, copy: &Self) -> Result<bool, Refusal> {
        let all_but_elements = (0..KINDS.len()).filter(|at| *at != SET_ELEMENTS);
        for at in all_but_elements {
            if self.0[at] != copy.0[at] {
                return Ok(false);
            }
        }
        let (here, there) = (self.elements()?, copy.elements()?);
        if there.keys().any(|set| !here.contains_key(set)) {
            return Ok(false);
        }
        let none = Vec::new();
        Ok(here.iter().all(|(set, elements)| {
            let mut copied = there.get(set).unwrap_or(&none).iter().peekable();
            let found = elements.iter().all(|element| {
                let same = copied.next_if(|c| c.0 == element.0).is_some();
                same || element.1
            });
            found && copied.next().is_none()
        }))
    }

    fn elements(&self) -> Result<BTreeMap<Key, Elements>, Refusal> {
        let mut out: BTreeMap<Key, Elements> = BTreeMap::new();
        for object in &self.0[SET_ELEMENTS] {
            let set = out.entry(object.key(NAME_2)).or_default();
            for (_, element) in attributes(find(&object.attributes, ELEMENTS).unwrap_or_default())?
            {
                let mut parts = attributes(&element)?;
                let all = parts.len();
                // The time that is left goes down meanwhile.
                parts.retain(|(kind, _)| kind & !NOT_TYPE != ELEMENT_EXPIRATION);
                set.push((written(&parts)?, parts.len() < all));
            }
        }
        out.values_mut().for_each(|set| set.sort_unstable());
        Ok(out)
    }
}

impl Object {
    /// Takes the mark off a table that a running program holds for itself.
    /// The mark changes no packet, and would end the copy with the socket
    /// that made it.
    fn disown(&mut self) {
        for (name, value) in &mut self.attributes {
            if *name & !NOT_TYPE == TABLE_FLAGS {
                if let Ok(flags) = value.as_slice().try_into().map(u32::from_be_bytes) {
                    *value = (flags & !TABLE_OWNED).to_be_bytes().to_vec();
                }
            }
        }
    }

    /// Gives a rule the form in which the kernel takes it, where that is not
    /// the one in which it lists it: without what is [`NOT_THERE`], and with
    /// the flag that a `dynset` with a list of expressions needs. And with
    /// the protocol, if it has parts that `iptables` made.
    fn takeable(&mut self) -> Result<(), Refusal> {
        if let Some(protocol) = self.protocol_of_older_parts()? {
            let mut compat = Vec::new();
            put(&mut compat, 1, &u32::from(protocol).to_be_bytes())?;
            put(&mut compat, 2, &[0; 4])?;
            self.attributes
                .push((RULE_COMPAT | libc::NLA_F_NESTED as u16, compat));
        }
        for (name, value) in &mut self.attributes {
            if *name & !NOT_TYPE != RULE_EXPRESSIONS {
                continue;
            }
            let mut expressions = attributes(value)?;
            for (_, expression) in &mut expressions {
                let mut parts = attributes(expression)?;
                let name = find(&parts, EXPRESSION_NAME).unwrap_or_default().to_vec();
                if !NOT_THERE.iter().any(|(of, _)| *of == name) {
                    continue;
                }
                for (kind, data) in &mut parts {
                    if *kind & !NOT_TYPE == EXPRESSION_DATA {
                        *data = written(&takeable(&name, attributes(data)?))?;
                    }
                }
                *expression = written(&parts)?;
            }
            *value = written(&expressions)?;
        }
        Ok(())
    }

    /// The protocol that a rule with a `match` or a `target` asks for before
    /// it comes to that: a load of the packet's protocol, and then a
    /// comparison that it is this one. `iptables -p` is made into these.
    fn protocol_of_older_parts(&self) -> Result<Option<u8>, Refusal> {
        let Some(expressions) = find(&self.attributes, RULE_EXPRESSIONS) else {
            return Ok(None);
        };
        let (mut loaded, mut protocol) = (false, None);
        for (_, expression) in attributes(expressions)? {
            let parts = attributes(&expression)?;
            let data = attributes(find(&parts, EXPRESSION_DATA).unwrap_or_default())?;
            match find(&parts, EXPRESSION_NAME).unwrap_or_default() {
                b"match\0" | b"target\0" => return Ok(protocol),
                // `meta l4proto`, and the same byte of an IPv4 packet.
                b"meta\0" => loaded = number(&data, 2) == 16,
                b"payload\0" => {
                    let place = [2, 3, 4].map(|at| number(&data, at));
                    loaded = self.family == IPV4 && place == [1, 9, 1];
                }
                b"cmp\0" if loaded && number(&data, 2) == 0 => {
                    let value = attributes(find(&data, 3).unwrap_or_default())?;
                    if let Some(&[one]) = find(&value, 1) {
                        protocol = Some(one);
                    }
                }
                _ => loaded = false,
            }
        }
        Ok(None)
    }

    /// Whether a rule may lead to the chain `name` (which ends in a zero).
    fn may_name(&self, name: &[u8]) -> bool {
        !name.is_empty()
            && find(&self.attributes, RULE_EXPRESSIONS)
                .is_some_and(|e| e.windows(name.len()).any(|w| w == name))
    }
}

/// The elements of a set as they are when `passed` has gone by since they were
/// listed. One whose time is over gets [`LEAST_LEFT`], and the kernel takes it
/// away: it knows which other one ends the range that this one begins.
fn aged(set: &[(u16, Vec<u8>)], passed: Duration) -> Result<Attributes, Refusal> {
    let passed = u64::try_from(passed.as_millis()).unwrap_or(u64::MAX);
    let mut set = set.to_vec();
    for (kind, elements) in &mut set {
        if *kind & !NOT_TYPE != ELEMENTS {
            continue;
        }
        let mut all = attributes(elements)?;
        for (_, element) in &mut all {
            let mut parts = attributes(element)?;
            for (kind, left) in &mut parts {
                if *kind & !NOT_TYPE == ELEMENT_EXPIRATION {
                    let was: [u8; 8] = left.as_slice().try_into().map_err(|_| NOT_COPIED)?;
                    let now = u64::from_be_bytes(was).saturating_sub(passed);
                    *left = now.max(LEAST_LEFT).to_be_bytes().to_vec();
                }
            }
            *element = written(&parts)?;
        }
        *elements = written(&all)?;
    }
    Ok(set)
}

/// The attributes of the expression `name` as [`Object::takeable`] says.
fn takeable(name: &[u8], mut parts: Attributes) -> Attributes {
    parts.retain(|(kind, value)| {
        let kind = kind & !NOT_TYPE;
        !NOT_THERE.contains(&(name, kind)) || value.iter().any(|byte| *byte != 0)
    });
    if name == b"dynset\0" && find(&parts, DYNSET_EXPRESSIONS).is_some() {
        let flags = number(&parts, DYNSET_FLAGS) | DYNSET_HAS_EXPRESSIONS;
        parts.retain(|(kind, _)| kind & !NOT_TYPE != DYNSET_FLAGS);
        parts.push((DYNSET_FLAGS, flags.to_be_bytes().to_vec()));
    }
    parts
}

/// The rules of `chain`, after those of every `inner` chain they lead to.
fn chain_in_order<'a, 'k>(
    chain: &'k Key,
    of: &BTreeMap<Key, Vec<&'a Object>>,
    inner: &'k [Key],
    seen: &mut BTreeSet<&'k Key>,
    out: &mut Vec<&'a Object>,
) {
    if !seen.insert(chain) {
        return;
    }
    let rules = of.get(chain).map_or(&[][..], Vec::as_slice);
    for other in inner {
        let beside = (other.0, &other.1) == (chain.0, &chain.1);
        if beside && rules.iter().any(|rule| rule.may_name(&other.2)) {
            chain_in_order(other, of, inner, seen, out);
        }
    }
    out.extend(rules);
}

/// Adds one message of netfilter to `out`.
fn message(
    out: &mut Vec<u8>,
    kind: u16,
    flags: u16,
    family: u8,
    resource: u16,
    body: &[u8],
) -> Result<(), Refusal> {
    let len = u32::try_from(HEADERS + body.len()).map_err(|_| NOT_COPIED)?;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    // The sequence number, and the sender, which the kernel fills in.
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&[family, 0]);
    out.extend_from_slice(&resource.to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(4), 0);
    Ok(())
}

/// What the kernel sent: the type, the flags, and what follows the header.
type Message<'a> = (u16, u16, &'a [u8]);

fn messages(mut bytes: &[u8]) -> Result<Vec<Message<'_>>, Refusal> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (Some(len), Some(kind), Some(flags)) =
            (u32_at(bytes, 0), u16_at(bytes, 4), u16_at(bytes, 6))
        else {
            return Err(NOT_COPIED);
        };
        let len = len as usize;
        out.push((kind, flags, bytes.get(HEADER..len).ok_or(NOT_COPIED)?));
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(out)
}

/// What a list request gives: the family and the attributes of each.
type Listed = Vec<(u8, Vec<u8>)>;

/// A netfilter socket in the network this process was in when it was made.
struct Socket {
    fd: OwnedFd,
    /// No answer is waited for after this.
    until: Instant,
}

impl Socket {
    fn new(until: Instant) -> Result<Self, Refusal> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        // SAFETY: a plain call with integers.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(NOT_COPIED);
        }
        // SAFETY: the call succeeded, so `fd` is a new descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let socket = Self { fd, until };
        // Room for an answer while the one before it is being read, and for
        // the one message that has the whole copy.
        let room = libc::c_int::try_from(MAX_BYTES).map_err(|_| NOT_COPIED)?;
        socket.set(libc::SO_RCVBUFFORCE, &room)?;
        socket.set(libc::SO_SNDBUFFORCE, &room)?;
        Ok(socket)
    }

    fn set<T>(&self, option: libc::c_int, value: &T) -> Result<(), Refusal> {
        // SAFETY: `value` is valid for its own size, and the kernel only
        // reads it.
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                std::ptr::from_ref(value).cast(),
                std::mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(NOT_COPIED)
        }
    }

    /// Sends to the kernel, which is done with it when this returns.
    fn send(&self, bytes: &[u8]) -> Result<(), Refusal> {
        // SAFETY: `bytes` is valid for its length. A socket that is not
        // connected sends to the kernel.
        let sent =
            unsafe { libc::send(self.fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if usize::try_from(sent) == Ok(bytes.len()) {
            Ok(())
        } else {
            Err(NOT_COPIED)
        }
    }

    /// What has come, or `None` when there is nothing and `flags` say not to
    /// wait. An answer that did not fit is an error, and one that has not
    /// come in time is a refusal.
    fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
        flags: libc::c_int,
    ) -> Result<Option<&'a [u8]>, Refusal> {
        let waits = flags & libc::MSG_DONTWAIT == 0;
        if waits {
            let left = self.until.saturating_duration_since(Instant::now());
            // A wait of 0 would be one without an end.
            if left < Duration::from_millis(1) {
                return refuse(reason::FIREWALL_CHANGING);
            }
            let wait = libc::timeval {
                tv_sec: libc::time_t::try_from(left.as_secs()).map_err(|_| NOT_COPIED)?,
                tv_usec: left.subsec_micros().into(),
            };
            self.set(libc::SO_RCVTIMEO, &wait)?;
        }
        // SAFETY: `buffer` is valid for writes of its length. With MSG_TRUNC
        // the answer is the length the message had.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                flags | libc::MSG_TRUNC,
            )
        };
        match usize::try_from(n) {
            Ok(n) => buffer.get(..n).map(Some).ok_or(NOT_COPIED),
            Err(_) if errno() != libc::EAGAIN => Err(NOT_COPIED),
            Err(_) if waits => refuse(reason::FIREWALL_CHANGING),
            Err(_) => Ok(None),
        }
    }

    /// The number that goes up with every change of the rules.
    fn generation(&self) -> Result<u32, Refusal> {
        let mut ask = Vec::new();
        let kind = NFTABLES << 8 | GET_GENERATION;
        message(&mut ask, kind, REQUEST, 0, 0, &[])?;
        self.send(&ask)?;
        let mut buffer = vec![0; MAX_MESSAGE];
        let answer = self.receive(&mut buffer, 0)?.ok_or(NOT_COPIED)?;
        let (kind, _, body) = *messages(answer)?.first().ok_or(NOT_COPIED)?;
        if kind != NFTABLES << 8 | (GET_GENERATION - 1) {
            return Err(NOT_COPIED);
        }
        let attributes = attributes(body.get(4..).ok_or(NOT_COPIED)?)?;
        let number = find(&attributes, 1).and_then(|v| v.try_into().ok());
        number.map(u32::from_be_bytes).ok_or(NOT_COPIED)
    }

    /// Everything the list request `get` gives. `None` when it changed
    /// meanwhile. `bytes` counts all of them.
    fn list(
        &self,
        get: u16,
        family: u8,
        which: &[u8],
        bytes: &mut usize,
    ) -> Result<Option<Listed>, Refusal> {
        let mut ask = Vec::new();
        let kind = NFTABLES << 8 | get;
        message(&mut ask, kind, REQUEST | DUMP, family, 0, which)?;
        self.send(&ask)?;
        let mut buffer = vec![0; MAX_MESSAGE];
        let mut out = Vec::new();
        let mut whole = true;
        loop {
            let answer = self.receive(&mut buffer, 0)?.ok_or(NOT_COPIED)?;
            *bytes += answer.len();
            if *bytes > MAX_BYTES / 2 {
                return Err(NOT_COPIED);
            }
            for (kind, flags, body) in messages(answer)? {
                whole &= flags & INTERRUPTED == 0;
                if kind == DONE || kind == ERROR {
                    // Both begin with the error, 0 for none. A set that went
                    // away since it was listed is a change too.
                    return match u32_at(body, 0).map(u32::cast_signed) {
                        Some(0) => Ok(whole.then_some(out)),
                        Some(e) if -e == libc::ENOENT || -e == libc::EINTR => Ok(None),
                        _ => Err(NOT_COPIED),
                    };
                }
                let family = *body.first().ok_or(NOT_COPIED)?;
                out.push((family, body.get(4..).ok_or(NOT_COPIED)?.to_vec()));
            }
        }
    }

    /// Sends a transaction. Any error of it is a refusal.
    fn make(&self, batch: &[u8]) -> Result<(), Refusal> {
        self.send(batch)?;
        let mut buffer = vec![0; MAX_MESSAGE];
        // The kernel has carried it out by now, and every error waits here.
        while let Some(answer) = self.receive(&mut buffer, libc::MSG_DONTWAIT)? {
            for (kind, _, body) in messages(answer)? {
                if kind == ERROR && u32_at(body, 0) != Some(0) {
                    return Err(NOT_COPIED);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(parts: &[(u16, &[u8])]) -> Object {
        Object {
            family: 2,
            attributes: parts.iter().map(|(k, v)| (*k, v.to_vec())).collect(),
        }
    }

    fn nested(parts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, value) in parts {
            put(&mut out, *kind, value).unwrap();
        }
        out
    }

    fn with(at: usize, objects: Vec<Object>) -> Rules {
        let mut rules = Rules(Default::default(), Vec::new());
        rules.0[at] = objects;
        rules
    }

    #[test]
    fn an_attribute_nobody_knows_is_a_refusal() {
        let table = &KINDS[TABLES];
        let body = nested(&[(1, b"t\0"), (2, &[0; 4]), (3, &[0; 4]), (4, &[0; 8])]);
        // What only a listing has is left out.
        let got = Object::listed(table, 2, &body).unwrap();
        assert_eq!(got, object(&[(1, b"t\0"), (2, &[0; 4])]));
        let body = nested(&[(1, b"t\0"), (8, b"new")]);
        assert_eq!(Object::listed(table, 2, &body), Err(NOT_COPIED));
        // With the flag of a nested one too.
        let body = nested(&[(1, b"t\0"), (0x8000 | 8, b"new")]);
        assert_eq!(Object::listed(table, 2, &body), Err(NOT_COPIED));
    }

    #[test]
    fn broken_bytes_are_a_refusal() {
        for bad in [
            &[1u8, 0, 1][..],
            // Shorter than its own header, and longer than what is there.
            &[3, 0, 1, 0],
            &[9, 0, 1, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(attributes(bad), Err(NOT_COPIED), "{bad:?}");
        }
        let mut good = Vec::new();
        message(&mut good, 7, 0, 2, 0, b"body").unwrap();
        assert_eq!(messages(&good).unwrap()[0].0, 7);
        for cut in 1..good.len() {
            assert!(messages(&good[..cut]).is_err(), "{cut}");
        }
        good[0] = 15;
        assert!(messages(&good).is_err());
        // Longer than an attribute can be.
        assert!(put(&mut Vec::new(), 1, &vec![0; 65532]).is_err());
    }

    #[test]
    fn a_copy_that_is_not_the_same_is_seen() {
        let element = |key: &[u8], expires: bool| {
            let mut parts = vec![(1, key)];
            if expires {
                parts.push((ELEMENT_EXPIRATION, &[0, 0, 0, 9]));
            }
            nested(&parts)
        };
        let set = |elements: &[Vec<u8>]| {
            let list: Vec<(u16, &[u8])> = elements.iter().map(|e| (1, e.as_slice())).collect();
            object(&[(1, b"t\0"), (2, b"s\0"), (3, &nested(&list))])
        };
        let (a, b) = (element(b"a", false), element(b"b", false));
        let timed = element(b"c", true);
        let host = with(
            SET_ELEMENTS,
            vec![set(&[a.clone(), b.clone(), timed.clone()])],
        );
        let same = |copy: Vec<Object>| host.same_as(&with(SET_ELEMENTS, copy)).unwrap();
        // In another order, in two parts, and without the one that expired.
        assert!(same(vec![set(&[timed.clone(), b.clone(), a.clone()])]));
        assert!(same(vec![
            set(std::slice::from_ref(&b)),
            set(std::slice::from_ref(&a))
        ]));
        // One is missing, changed, more, or there twice.
        assert!(!same(vec![set(&[a.clone(), timed])]));
        assert!(!same(vec![]));
        assert!(!same(vec![set(&[a.clone(), element(b"x", false)])]));
        let more = element(b"d", false);
        assert!(!same(vec![set(&[a.clone(), b.clone(), more])]));
        assert!(!same(vec![set(&[a.clone(), a.clone(), b.clone()])]));
        let mut other = set(&[a, b]);
        other.attributes[1].1 = b"other\0".to_vec();
        assert!(!same(vec![other]));

        // All else has to be the same in the same order.
        let rule = |e: &[u8]| object(&[(1, b"t\0"), (2, b"c\0"), (4, e)]);
        let host = with(RULES, vec![rule(b"1"), rule(b"2")]);
        let same = |copy: Vec<Object>| host.same_as(&with(RULES, copy)).unwrap();
        assert!(same(vec![rule(b"1"), rule(b"2")]));
        assert!(!same(vec![rule(b"1")]));
        assert!(!same(vec![rule(b"2"), rule(b"1")]));
        assert!(!same(vec![rule(b"1"), rule(b"3")]));
    }

    #[test]
    fn the_rules_of_an_inner_chain_come_first() {
        let chain =
            |name: &[u8], flags: u32| object(&[(1, b"t\0"), (3, name), (10, &flags.to_be_bytes())]);
        let rule = |of: &[u8], to: &[u8]| object(&[(1, b"t\0"), (2, of), (4, to)]);
        let mut rules = with(
            CHAINS,
            vec![chain(b"in\0", 1), chain(b"__1\0", 4), chain(b"__12\0", 4)],
        );
        let all = [
            rule(b"in\0", b"jump __1\0"),
            rule(b"in\0", b"last"),
            rule(b"__1\0", b"jump __12\0"),
            rule(b"__12\0", b"inmost"),
        ];
        rules.0[RULES] = all.to_vec();
        assert_eq!(rules.rules_in_order(), [&all[3], &all[2], &all[0], &all[1]]);
        // Two that lead to each other do not go round for ever.
        rules.0[RULES].push(rule(b"__12\0", b"jump __1\0"));
        assert_eq!(rules.rules_in_order().len(), 5);
    }

    #[test]
    fn the_time_of_an_element_goes_on() {
        let set = |left: [u64; 2]| {
            let [a, b] = left.map(u64::to_be_bytes);
            let first = nested(&[(1, b"key a"), (4, b"timeout"), (5, &a)]);
            let second = nested(&[(1, b"key b"), (5, &b)]);
            let lasting = nested(&[(1, b"key c")]);
            let all = nested(&[(0x8001, &first), (0x8001, &second), (0x8001, &lasting)]);
            vec![(1, b"t\0".to_vec()), (2, b"s\0".to_vec()), (0x8003, all)]
        };
        let after = |ms| aged(&set([5000, 1000]), Duration::from_millis(ms)).unwrap();
        assert_eq!(after(0), set([5000, 1000]));
        assert_eq!(after(400), set([4600, 600]));
        // Less than a tick would be its whole time again.
        assert_eq!(after(995), set([4005, LEAST_LEFT]));
        assert_eq!(after(60_000), set([LEAST_LEFT, LEAST_LEFT]));
    }

    #[test]
    fn a_rule_with_older_parts_says_its_protocol() {
        let part = |name: &[u8], data: &[u8]| nested(&[(1, name), (0x8002, data)]);
        let be = u32::to_be_bytes;
        let rule = |parts: &[Vec<u8>]| {
            let parts: Vec<(u16, &[u8])> = parts.iter().map(|p| (1, p.as_slice())).collect();
            object(&[(1, b"t\0"), (2, b"c\0"), (0x8004, &nested(&parts))])
        };
        let l4proto = part(b"meta\0", &nested(&[(2, &be(16)), (1, &be(1))]));
        let mark = part(b"meta\0", &nested(&[(2, &be(3)), (1, &be(1))]));
        let of_ip = |at| {
            let place = [(1, be(1)), (2, be(1)), (3, be(at)), (4, be(1))];
            let place = place.each_ref().map(|(k, v)| (*k, v.as_slice()));
            part(b"payload\0", &nested(&place))
        };
        let is = |op, value: &[u8]| {
            let data = nested(&[(1, &be(1)), (2, &be(op)), (0x8003, &nested(&[(1, value)]))]);
            part(b"cmp\0", &data)
        };
        let xt = part(b"match\0", &nested(&[(1, b"multiport\0")]));
        let said = |parts: &[Vec<u8>]| {
            let mut rule = rule(parts);
            rule.takeable().unwrap();
            find(&rule.attributes, RULE_COMPAT).map(<[u8]>::to_vec)
        };
        let tcp = Some(nested(&[(1, &be(6)), (2, &be(0))]));
        assert_eq!(said(&[l4proto.clone(), is(0, &[6]), xt.clone()]), tcp);
        // With something between, and as the byte of an IPv4 packet.
        let [load, its, other] = [l4proto.clone(), is(0, &[6]), is(0, &[7; 4])];
        assert_eq!(said(&[load, its, mark.clone(), other, xt.clone()]), tcp);
        assert_eq!(said(&[of_ip(9), is(0, &[6]), xt.clone()]), tcp);
        // No older part, every other protocol, another value, another byte.
        assert_eq!(said(&[l4proto.clone(), is(0, &[6])]), None);
        assert_eq!(said(&[l4proto, is(1, &[6]), xt.clone()]), None);
        assert_eq!(said(&[mark, is(0, &[6]), xt.clone()]), None);
        assert_eq!(said(&[of_ip(8), is(0, &[6]), xt]), None);
    }

    #[test]
    fn every_list_of_elements_has_its_own_time() {
        let set = |name: &[u8]| {
            let element = nested(&[(1, b"key"), (5, &1_000_000u64.to_be_bytes())]);
            object(&[
                (1, b"t\0"),
                (2, name),
                (0x8003, &nested(&[(0x8001, &element)])),
            ])
        };
        let now = Instant::now();
        let mut rules = Rules(Default::default(), vec![now, now]);
        rules.0[SET_ELEMENTS] = vec![set(b"a\0"), set(b"b\0")];
        let over = |rules: &Rules| {
            let batch = rules.batch().unwrap();
            let least = LEAST_LEFT.to_be_bytes();
            batch.windows(8).filter(|w| **w == least).count()
        };
        // The batch has the same bytes elsewhere too.
        let before = over(&rules);
        rules.1[0] = now.checked_sub(Duration::from_secs(2000)).unwrap();
        assert_eq!(over(&rules), before + 1);
    }

    #[test]
    fn a_rule_that_adds_to_a_set_is_made_takeable() {
        let rule = |name: &[u8], data: &[(u16, &[u8])]| {
            let expression = nested(&[(1, name), (0x8002, &nested(data))]);
            let first = nested(&[(1, b"meta\0")]);
            object(&[
                (1, b"t\0"),
                (2, b"c\0"),
                (0x8004, &nested(&[(1, &first), (1, &expression)])),
            ])
        };
        let (none, some, flags) = ([0u8; 8], [0, 0, 0, 0, 0, 0, 0, 9], [0u8, 0, 0, 1]);
        let become_takeable = |mut rule: Object| {
            rule.takeable().unwrap();
            rule
        };
        // No timeout goes; one that is there stays.
        let got = become_takeable(rule(b"dynset\0", &[(1, b"s\0"), (6, &none), (9, &flags)]));
        assert_eq!(got, rule(b"dynset\0", &[(1, b"s\0"), (9, &flags)]));
        let timed = rule(b"dynset\0", &[(1, b"s\0"), (6, &some), (9, &flags)]);
        assert_eq!(become_takeable(timed.clone()), timed);
        // A list of expressions is said to be there, beside the other flag.
        let got = become_takeable(rule(b"dynset\0", &[(9, &flags), (10, b"list")]));
        assert_eq!(got, rule(b"dynset\0", &[(10, b"list"), (9, &[0, 0, 0, 3])]));
        // An option of TCP that is set, and one that is looked for.
        let got = become_takeable(rule(b"exthdr\0", &[(5, &none[..4]), (7, &flags)]));
        assert_eq!(got, rule(b"exthdr\0", &[(7, &flags)]));
        let found = rule(b"exthdr\0", &[(1, &flags), (5, &flags)]);
        assert_eq!(become_takeable(found.clone()), found);
        // Another expression is left as it is.
        let other = rule(b"lookup\0", &[(6, &none)]);
        assert_eq!(become_takeable(other.clone()), other);
    }

    #[test]
    fn a_table_that_a_program_holds_is_let_go() {
        let mut table = object(&[(1, b"t\0"), (2, &7u32.to_be_bytes())]);
        table.disown();
        assert_eq!(table.attributes[1].1, 5u32.to_be_bytes());
    }
}
