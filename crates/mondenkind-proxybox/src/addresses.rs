//! The addresses handed out for names granted over raw TCP.
//!
//! Raw TCP carries no name, so a connection's name must be known before it is made: the DNS
//! answers each such name with an address of ProxyBox's own, from a range nothing real lives
//! in, and the environment's network leads connections to that range back to ProxyBox. The
//! book here is the mapping, one address a name, the same across restarts (clients cache
//! answers) and across environments (an address says what, not who; the policy is checked
//! for the connecting environment every time).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};

use ipnet::Ipv4Net;
use mondenkind_core::DomainName;
use mondenkind_store::{Store, StoreError};
use tracing::{info, warn};

/// The book, shared between the DNS and the proxies.
pub type SharedAddressBook = Arc<Mutex<AddressBook>>;

#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("every address in {0} has been handed out; widen [tcp] addresses")]
    Exhausted(Ipv4Net),
    #[error("store: {0}")]
    Store(#[from] StoreError),
}

/// Names and the addresses standing for them.
pub struct AddressBook {
    range: Ipv4Net,
    by_name: HashMap<DomainName, Ipv4Addr>,
    by_address: HashMap<Ipv4Addr, DomainName>,
    /// Where to look for the next free address: handed out in order, so that the store and
    /// the logs read naturally; wraps around when the end is reached.
    next: u32,
    store: Option<Arc<Store>>,
}

impl AddressBook {
    /// A book over `range` that remembers nothing; for tests.
    pub fn in_memory(range: Ipv4Net) -> Self {
        Self {
            range,
            by_name: HashMap::new(),
            by_address: HashMap::new(),
            next: first_usable(range),
            store: None,
        }
    }

    /// The book as the store has it, handing out new addresses from `range` and recording
    /// them. Addresses recorded outside `range` keep answering for their names, so that a
    /// change of range breaks no cached answer, but no new ones come from there.
    pub fn load(store: Arc<Store>, range: Ipv4Net) -> Result<Self, StoreError> {
        let mut book = Self::in_memory(range);
        let mut outside = 0;
        for (address, name) in store.tcp_addresses()? {
            if !range.contains(&address) {
                outside += 1;
            }
            book.by_name.insert(name.clone(), address);
            book.by_address.insert(address, name);
        }
        if outside > 0 {
            warn!(
                %range,
                outside,
                "addresses recorded outside the configured range still answer for their names"
            );
        }
        info!(%range, names = book.by_name.len(), "tcp address book loaded");
        book.store = Some(store);
        Ok(book)
    }

    pub fn range(&self) -> Ipv4Net {
        self.range
    }

    /// The address standing for `name`, handed out now if it has none yet.
    pub fn address_for(&mut self, name: &DomainName) -> Result<Ipv4Addr, AddressError> {
        if let Some(address) = self.by_name.get(name) {
            return Ok(*address);
        }
        let address = self.free_address()?;
        if let Some(store) = &self.store {
            store.record_tcp_address(address, name)?;
        }
        self.by_name.insert(name.clone(), address);
        self.by_address.insert(address, name.clone());
        info!(%name, %address, "address handed out for a name granted over raw tcp");
        Ok(address)
    }

    /// The name `address` stands for, if it was handed out.
    pub fn name_of(&self, address: Ipv4Addr) -> Option<&DomainName> {
        self.by_address.get(&address)
    }

    /// Whether `address` is one that could be handed out, known or not.
    pub fn is_in_range(&self, address: Ipv4Addr) -> bool {
        self.range.contains(&address)
    }

    fn free_address(&mut self) -> Result<Ipv4Addr, AddressError> {
        let first = first_usable(self.range);
        let last = last_usable(self.range);
        let count = last - first + 1;
        for _ in 0..count {
            let candidate = Ipv4Addr::from(self.next);
            self.next = if self.next >= last {
                first
            } else {
                self.next + 1
            };
            if !self.by_address.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(AddressError::Exhausted(self.range))
    }
}

/// The first address handed out: the one after the network address.
fn first_usable(range: Ipv4Net) -> u32 {
    u32::from(range.network()) + 1
}

/// The last address handed out: the one before the broadcast address.
fn last_usable(range: Ipv4Net) -> u32 {
    u32::from(range.broadcast()) - 1
}

/// Locks `book`, poisoned or not: the book is consistent after every step.
pub fn lock(book: &SharedAddressBook) -> MutexGuard<'_, AddressBook> {
    book.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    #[test]
    fn addresses_are_handed_out_in_order_once_per_name() {
        let mut book = AddressBook::in_memory("198.18.0.0/16".parse().unwrap());
        let db = book.address_for(&name("db.example.net")).unwrap();
        let cache = book.address_for(&name("cache.example.net")).unwrap();
        assert_eq!(db, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(cache, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(book.address_for(&name("db.example.net")).unwrap(), db);
        assert_eq!(book.name_of(db), Some(&name("db.example.net")));
        assert_eq!(book.name_of(Ipv4Addr::new(198, 18, 0, 3)), None);
        assert!(book.is_in_range(Ipv4Addr::new(198, 18, 255, 254)));
        assert!(!book.is_in_range(Ipv4Addr::new(198, 19, 0, 1)));
    }

    #[test]
    fn a_full_range_is_an_error_and_frees_nothing() {
        // A /29 holds six usable addresses.
        let mut book = AddressBook::in_memory("198.18.0.0/29".parse().unwrap());
        for i in 1..=6 {
            let address = book
                .address_for(&name(&format!("h{i}.example.net")))
                .unwrap();
            assert_eq!(address, Ipv4Addr::new(198, 18, 0, i));
        }
        let error = book.address_for(&name("one-more.example.net")).unwrap_err();
        assert!(matches!(error, AddressError::Exhausted(_)), "{error}");
        assert_eq!(
            book.name_of(Ipv4Addr::new(198, 18, 0, 6)),
            Some(&name("h6.example.net"))
        );
    }

    #[test]
    fn the_store_remembers_the_book() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let range: Ipv4Net = "198.18.0.0/16".parse().unwrap();
        let mut book = AddressBook::load(store.clone(), range).unwrap();
        let db = book.address_for(&name("db.example.net")).unwrap();
        let cache = book.address_for(&name("cache.example.net")).unwrap();

        let mut reloaded = AddressBook::load(store.clone(), range).unwrap();
        assert_eq!(reloaded.name_of(db), Some(&name("db.example.net")));
        assert_eq!(
            reloaded.address_for(&name("cache.example.net")).unwrap(),
            cache
        );
        // New names continue after the ones recorded.
        assert_eq!(
            reloaded.address_for(&name("new.example.net")).unwrap(),
            Ipv4Addr::new(198, 18, 0, 3)
        );

        // A narrower range keeps old answers valid but hands out from the new range.
        let mut moved = AddressBook::load(store, "10.200.0.0/24".parse().unwrap()).unwrap();
        assert_eq!(moved.name_of(db), Some(&name("db.example.net")));
        assert_eq!(moved.address_for(&name("db.example.net")).unwrap(), db);
        assert_eq!(
            moved.address_for(&name("other.example.net")).unwrap(),
            Ipv4Addr::new(10, 200, 0, 1)
        );
    }
}
