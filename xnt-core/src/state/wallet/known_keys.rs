//! The keys a wallet has handed out, indexed for fast lookup.
//!
//! A wallet can hold a great many keys. Going through all of them for every
//! announcement of every transaction, or for every UTXO whose key is needed,
//! does not scale. An announcement names its receiver by a receiver identifier
//! and a UTXO names its lock by the hash of its lock script, so both lookups
//! are answered here with a hash map instead.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::Hash;

use tasm_lib::prelude::Digest;
use tasm_lib::twenty_first::math::b_field_element::BFieldElement;

use super::address::SpendingKey;

/// The lists of keys a wallet knows.
///
/// The order of the variants is the order in which the wallet goes through its
/// keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum KeyList {
    Generation,
    Symmetric,
    Dctidh,

    /// dCTIDH keys of the legacy (pre-v0.3) lock derivation. For scanning and
    /// spending only, never handed out as receiving keys.
    LegacyDctidh,
    ViewingAddress,
}

impl KeyList {
    const ALL: [Self; 5] = [
        Self::Generation,
        Self::Symmetric,
        Self::Dctidh,
        Self::LegacyDctidh,
        Self::ViewingAddress,
    ];
}

/// Where a known key is: its list, and its index in that list.
///
/// Positions are ordered like the keys are when the wallet goes through all of
/// them, list by list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct KeyPosition {
    pub(super) list: KeyList,
    pub(super) index: usize,
}

/// The positions of the keys that share a receiver identifier or a lock script
/// hash, in ascending order. Almost always a single one.
#[derive(Debug, Clone)]
enum Positions {
    One(KeyPosition),
    Many(Vec<KeyPosition>),
}

impl Positions {
    fn insert(&mut self, position: KeyPosition) {
        match self {
            Self::One(first) => {
                let mut both = vec![*first, position];
                both.sort_unstable();
                *self = Self::Many(both);
            }
            Self::Many(positions) => {
                let at = positions.partition_point(|p| *p < position);
                positions.insert(at, position);
            }
        }
    }

    fn as_slice(&self) -> &[KeyPosition] {
        match self {
            Self::One(position) => std::slice::from_ref(position),
            Self::Many(positions) => positions,
        }
    }
}

/// All keys a wallet knows, list by list in derivation order, and indexed by
/// receiver identifier and by lock script hash.
///
/// Keys can only be added through this type, so the indices cannot miss a
/// key. A key missing from them would mean funds that go unnoticed.
#[derive(Default)]
pub(super) struct KnownKeys {
    generation: Vec<SpendingKey>,
    symmetric: Vec<SpendingKey>,
    dctidh: Vec<SpendingKey>,
    legacy_dctidh: Vec<SpendingKey>,
    viewing_address: Vec<SpendingKey>,

    by_receiver_identifier: HashMap<BFieldElement, Positions>,
    by_lock_script_hash: HashMap<Digest, Positions>,
}

impl KnownKeys {
    /// The keys of the given list, in derivation order.
    pub(super) fn list(&self, list: KeyList) -> &[SpendingKey] {
        match list {
            KeyList::Generation => &self.generation,
            KeyList::Symmetric => &self.symmetric,
            KeyList::Dctidh => &self.dctidh,
            KeyList::LegacyDctidh => &self.legacy_dctidh,
            KeyList::ViewingAddress => &self.viewing_address,
        }
    }

    fn list_mut(&mut self, list: KeyList) -> &mut Vec<SpendingKey> {
        match list {
            KeyList::Generation => &mut self.generation,
            KeyList::Symmetric => &mut self.symmetric,
            KeyList::Dctidh => &mut self.dctidh,
            KeyList::LegacyDctidh => &mut self.legacy_dctidh,
            KeyList::ViewingAddress => &mut self.viewing_address,
        }
    }

    /// The number of known keys, of all lists.
    pub(super) fn len(&self) -> usize {
        KeyList::ALL
            .into_iter()
            .map(|list| self.list(list).len())
            .sum()
    }

    /// Append a key to the given list.
    pub(super) fn push(&mut self, list: KeyList, key: SpendingKey) {
        let position = KeyPosition {
            list,
            index: self.list(list).len(),
        };
        Self::index(
            &mut self.by_receiver_identifier,
            key.receiver_identifier(),
            position,
        );
        Self::index(
            &mut self.by_lock_script_hash,
            key.lock_script_hash(),
            position,
        );
        self.list_mut(list).push(key);
    }

    /// Append keys to the given list, in the order given.
    pub(super) fn extend(&mut self, list: KeyList, keys: impl IntoIterator<Item = SpendingKey>) {
        for key in keys {
            self.push(list, key);
        }
    }

    /// Forget the keys of the given list.
    #[cfg(test)]
    pub(super) fn clear(&mut self, list: KeyList) {
        self.list_mut(list).clear();

        let mut rebuilt = Self::default();
        for kept_list in KeyList::ALL {
            rebuilt.extend(kept_list, std::mem::take(self.list_mut(kept_list)));
        }
        *self = rebuilt;
    }

    fn index<K: Eq + Hash>(map: &mut HashMap<K, Positions>, key: K, position: KeyPosition) {
        match map.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(Positions::One(position));
            }
            Entry::Occupied(mut entry) => entry.get_mut().insert(position),
        }
    }

    fn at<'a, K: Eq + Hash + 'a>(
        &'a self,
        map: &'a HashMap<K, Positions>,
        key: K,
    ) -> impl Iterator<Item = (KeyPosition, &'a SpendingKey)> + 'a {
        map.get(&key)
            .map(Positions::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|position| (*position, &self.list(position.list)[position.index]))
    }

    /// The known keys with the given receiver identifier, in the order of
    /// their positions.
    pub(super) fn with_receiver_identifier(
        &self,
        receiver_identifier: BFieldElement,
    ) -> impl Iterator<Item = (KeyPosition, &SpendingKey)> + '_ {
        self.at(&self.by_receiver_identifier, receiver_identifier)
    }

    /// The known keys with the given lock script hash, in the order of their
    /// positions.
    pub(super) fn with_lock_script_hash(
        &self,
        lock_script_hash: Digest,
    ) -> impl Iterator<Item = (KeyPosition, &SpendingKey)> + '_ {
        self.at(&self.by_lock_script_hash, lock_script_hash)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use itertools::Itertools;

    use super::*;
    use crate::state::wallet::wallet_entropy::WalletEntropy;

    /// A few keys of every list, added in an order that mixes the lists.
    fn known_keys() -> KnownKeys {
        let wallet = WalletEntropy::devnet_wallet();
        let mut known_keys = KnownKeys::default();
        for i in 0..4 {
            known_keys.push(
                KeyList::ViewingAddress,
                wallet.nth_viewing_address_key(i).into(),
            );
            known_keys.push(KeyList::Symmetric, wallet.nth_symmetric_key(i).into());
            known_keys.push(
                KeyList::Generation,
                wallet.nth_generation_spending_key(i).into(),
            );
        }
        for i in 0..2 {
            let (key, legacy) = wallet.nth_dctidh_spending_key_with_legacy(i);
            known_keys.push(KeyList::LegacyDctidh, legacy.into());
            known_keys.push(KeyList::Dctidh, key.into());
        }

        known_keys
    }

    /// All keys with their positions, in the order of the positions.
    fn all_keys(known_keys: &KnownKeys) -> Vec<(KeyPosition, &SpendingKey)> {
        KeyList::ALL
            .into_iter()
            .flat_map(|list| {
                known_keys
                    .list(list)
                    .iter()
                    .enumerate()
                    .map(move |(index, key)| (KeyPosition { list, index }, key))
            })
            .collect()
    }

    #[test]
    fn lists_keep_derivation_order() {
        let wallet = WalletEntropy::devnet_wallet();
        let known_keys = known_keys();

        let generation_keys = (0..4)
            .map(|i| SpendingKey::from(wallet.nth_generation_spending_key(i)))
            .collect_vec();
        assert_eq!(generation_keys, known_keys.list(KeyList::Generation));
        assert_eq!(4, known_keys.list(KeyList::Symmetric).len());
        assert_eq!(4, known_keys.list(KeyList::ViewingAddress).len());
        assert_eq!(2, known_keys.list(KeyList::Dctidh).len());
        assert_eq!(2, known_keys.list(KeyList::LegacyDctidh).len());
    }

    #[test]
    fn every_key_is_found_by_receiver_identifier_and_by_lock_script_hash() {
        let known_keys = known_keys();
        let all_keys = all_keys(&known_keys);
        assert_eq!(16, all_keys.len());

        for (_, key) in &all_keys {
            // What going through all keys finds, in that order.
            let same_receiver = all_keys
                .iter()
                .filter(|(_, k)| k.receiver_identifier() == key.receiver_identifier())
                .copied()
                .collect_vec();
            let same_lock = all_keys
                .iter()
                .filter(|(_, k)| k.lock_script_hash() == key.lock_script_hash())
                .copied()
                .collect_vec();
            assert!(!same_receiver.is_empty());
            assert!(!same_lock.is_empty());

            assert_eq!(
                same_receiver,
                known_keys
                    .with_receiver_identifier(key.receiver_identifier())
                    .collect_vec()
            );
            assert_eq!(
                same_lock,
                known_keys
                    .with_lock_script_hash(key.lock_script_hash())
                    .collect_vec()
            );
        }
    }

    #[test]
    fn unknown_keys_are_not_found() {
        let known_keys = known_keys();
        let foreign_key = SpendingKey::from(WalletEntropy::devnet_wallet().nth_symmetric_key(99));

        assert_eq!(
            0,
            known_keys
                .with_receiver_identifier(foreign_key.receiver_identifier())
                .count()
        );
        assert_eq!(
            0,
            known_keys
                .with_lock_script_hash(foreign_key.lock_script_hash())
                .count()
        );
        assert_eq!(
            0,
            KnownKeys::default()
                .with_lock_script_hash(foreign_key.lock_script_hash())
                .count()
        );
    }

    #[test]
    fn keys_sharing_an_identifier_are_all_found_in_position_order() {
        let wallet = WalletEntropy::devnet_wallet();
        let key = SpendingKey::from(wallet.nth_symmetric_key(0));

        // The same key in three places, added out of order.
        let mut known_keys = KnownKeys::default();
        known_keys.push(KeyList::ViewingAddress, key.clone());
        known_keys.push(KeyList::Symmetric, wallet.nth_symmetric_key(1).into());
        known_keys.push(KeyList::Symmetric, key.clone());
        known_keys.push(KeyList::Generation, key.clone());

        let expected_positions = vec![
            KeyPosition {
                list: KeyList::Generation,
                index: 0,
            },
            KeyPosition {
                list: KeyList::Symmetric,
                index: 1,
            },
            KeyPosition {
                list: KeyList::ViewingAddress,
                index: 0,
            },
        ];
        let by_receiver = known_keys
            .with_receiver_identifier(key.receiver_identifier())
            .collect_vec();
        let by_lock = known_keys
            .with_lock_script_hash(key.lock_script_hash())
            .collect_vec();
        assert_eq!(
            expected_positions,
            by_receiver.iter().map(|(p, _)| *p).collect_vec()
        );
        assert_eq!(
            expected_positions,
            by_lock.iter().map(|(p, _)| *p).collect_vec()
        );
        assert!(by_receiver.iter().all(|(_, k)| **k == key));
    }

    #[test]
    fn clearing_a_list_forgets_only_its_keys() {
        let mut known_keys = known_keys();
        let legacy_key = known_keys.list(KeyList::LegacyDctidh)[0].clone();
        let other_keys = all_keys(&known_keys)
            .into_iter()
            .filter(|(position, _)| position.list != KeyList::LegacyDctidh)
            .map(|(position, key)| (position, key.clone()))
            .collect_vec();

        known_keys.clear(KeyList::LegacyDctidh);

        assert!(known_keys.list(KeyList::LegacyDctidh).is_empty());
        assert_eq!(
            0,
            known_keys
                .with_lock_script_hash(legacy_key.lock_script_hash())
                .count()
        );
        for (position, key) in &other_keys {
            assert_eq!(
                vec![(*position, key)],
                known_keys
                    .with_lock_script_hash(key.lock_script_hash())
                    .collect_vec()
            );
        }
    }
}
