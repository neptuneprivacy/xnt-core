//! implements wallet keys and addresses.
//!
//! naming: it would make more sense for this module to be named 'key' or 'keys'
//! and it will probably be renamed in a future commit.
//!
//! (especially since we now have a key type with no corresponding address)
mod addressable_key;
mod common;
pub mod dctidh_address;
mod dctidh_sampler;
pub mod encrypted_utxo_notification;
pub mod generation_address;
mod receiving_address;
pub mod symmetric_key;
pub mod viewing_address;

pub use addressable_key::KeyType;
pub use addressable_key::SpendingKey;
pub use common::bfes_to_bytes;
pub use common::ciphertext_from_announcement;
pub use common::receiver_identifier_from_announcement;
pub use common::SubAddress;
pub use generation_address::GenerationSubAddress;
pub use receiving_address::ReceivingAddress;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use generation_address::GenerationReceivingAddress;
    use proptest_arbitrary_interop::arb;
    use symmetric_key::SymmetricKey;
    use test_strategy::proptest;

    use num_traits::Zero;

    use super::*;
    use crate::application::config::network::Network;
    use crate::prelude::twenty_first::prelude::BFieldElement;
    use crate::protocol::consensus::transaction::announcement::Announcement;
    use crate::state::wallet::wallet_entropy::WalletEntropy;
    use crate::state::Digest;

    /// tests bech32m serialize, deserialize with a symmetric key
    #[proptest]
    fn test_bech32m_conversion_symmetric(#[strategy(arb())] seed: Digest) {
        worker::test_bech32m_conversion(SymmetricKey::from_seed(seed).into());
    }

    /// tests bech32m serialize, deserialize with an asymmetric (generation) key
    #[proptest]
    fn test_bech32m_conversion_generation(#[strategy(arb())] seed: Digest) {
        worker::test_bech32m_conversion(GenerationReceivingAddress::derive_from_seed(seed).into());
    }

    /// tests bech32m serialize, deserialize with a viewing address
    #[proptest]
    fn test_bech32m_conversion_viewing_address(#[strategy(arb())] seed: Digest) {
        worker::test_bech32m_conversion(
            viewing_address::ViewingAddressKey::from_seed(seed)
                .to_address()
                .into(),
        );
    }

    /// A key of every type, derived from the given seed.
    fn keys_from_seed(seed: Digest) -> Vec<SpendingKey> {
        vec![
            generation_address::GenerationSpendingKey::derive_from_seed(seed).into(),
            SymmetricKey::from_seed(seed).into(),
            dctidh_address::dCTIDHSpendingKey::derive_from_seed(seed).into(),
            dctidh_address::dCTIDHSpendingKey::legacy_from_seed(seed).into(),
            viewing_address::ViewingAddressKey::from_seed(seed).into(),
        ]
    }

    #[test]
    fn cached_lock_script_hash_matches_freshly_built() {
        for seed in [Digest::default(), Digest::default().hash()] {
            for key in keys_from_seed(seed) {
                assert_eq!(
                    key.lock_script().hash(),
                    key.lock_script_hash(),
                    "cached lock_script_hash must match freshly built hash for {}",
                    KeyType::from(&key)
                );
            }
        }
    }

    #[test]
    fn key_serialization_is_seed_only() {
        // Guards wallet-database compatibility: the cached fields are derived
        // from the seed and must never appear in the serialized form.
        // Each key must serialize to exactly its seed, so on-disk
        // representations are unchanged by the caching.
        for seed in [Digest::default(), Digest::default().hash()] {
            let seed_bytes = bincode::serialize(&seed).unwrap();
            for key in keys_from_seed(seed) {
                let key_bytes = match &key {
                    SpendingKey::Generation(k) => bincode::serialize(k).unwrap(),
                    SpendingKey::Symmetric(k) => bincode::serialize(k).unwrap(),
                    SpendingKey::dCTIDH(k) => bincode::serialize(k).unwrap(),
                    SpendingKey::ViewingAddressKey(k) => bincode::serialize(k).unwrap(),
                };
                assert_eq!(
                    seed_bytes,
                    key_bytes,
                    "{} key must serialize to exactly its seed",
                    KeyType::from(&key)
                );
            }
        }
    }

    #[test]
    fn deserialized_key_has_cached_lock_script_hash() {
        let seed = Digest::default().hash();
        for key in keys_from_seed(seed) {
            // A legacy-derivation key is never serialized.
            if key.is_legacy() {
                continue;
            }
            let from_bincode: SpendingKey =
                bincode::deserialize(&bincode::serialize(&key).unwrap()).unwrap();
            assert_eq!(key, from_bincode);
            assert_eq!(key.lock_script().hash(), from_bincode.lock_script_hash());

            let from_json: SpendingKey =
                serde_json::from_str(&serde_json::to_string(&key).unwrap()).unwrap();
            assert_eq!(key, from_json);
            assert_eq!(key.lock_script().hash(), from_json.lock_script_hash());
        }
    }

    /// Scanning with a key finds exactly what it found when a key went
    /// through all announcements in one go.
    #[proptest(cases = 2)]
    fn scan_for_announced_utxos_is_unchanged(
        #[strategy(arb())] wallet_entropy: WalletEntropy,
        #[strategy(arb())] foreign_lock_script_hash: Digest,
    ) {
        worker::scan_for_announced_utxos_is_unchanged(wallet_entropy, foreign_lock_script_hash);
    }

    #[proptest(cases = 3)]
    fn announced_utxo_with_foreign_lock_script_is_rejected(
        #[strategy(arb())] wallet_entropy: WalletEntropy,
        #[strategy(arb())] foreign_lock_script_hash: Digest,
    ) {
        let keys = [
            SpendingKey::from(wallet_entropy.nth_generation_spending_key(0)),
            SpendingKey::from(wallet_entropy.nth_symmetric_key(0)),
            SpendingKey::from(wallet_entropy.nth_dctidh_spending_key(0)),
            SpendingKey::from(wallet_entropy.nth_viewing_address_key(0)),
        ];
        for key in keys {
            worker::announced_utxo_with_foreign_lock_script_is_rejected(
                key,
                foreign_lock_script_hash,
            )
        }
    }

    /// A payment to a *subaddress* is locked to the base address's lock
    /// script, so the lock-script check in
    /// [`SpendingKey::scan_for_announced_utxos`] must still let it through.
    /// Were it not to, real incoming funds would be silently dropped.
    #[proptest(cases = 3)]
    fn subaddress_payment_is_still_caught(
        #[strategy(arb())] wallet_entropy: WalletEntropy,
        #[strategy(arb())] payment_id: BFieldElement,
    ) {
        // A subaddress' payment id must be non-zero.
        let payment_id = if payment_id.is_zero() {
            BFieldElement::new(1)
        } else {
            payment_id
        };

        let generation_key = wallet_entropy.nth_generation_spending_key(0);
        let generation_subaddress =
            GenerationSubAddress::new(generation_key.to_address(), payment_id).unwrap();

        let dctidh_key = wallet_entropy.nth_dctidh_spending_key(0);
        let dctidh_subaddress =
            dctidh_address::dCTIDHSubAddress::new(dctidh_key.to_address(), payment_id).unwrap();

        let cases: [(SpendingKey, ReceivingAddress); 2] = [
            (generation_key.into(), generation_subaddress.into()),
            (dctidh_key.into(), dctidh_subaddress.into()),
        ];
        for (base_key, subaddress) in cases {
            worker::subaddress_payment_is_still_caught(base_key, subaddress, payment_id);
        }
    }

    mod worker {
        use rand::random;

        use super::*;
        use crate::api::export::NativeCurrencyAmount;
        use crate::api::export::Timestamp;
        use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel;
        use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernelProxy;
        use crate::protocol::consensus::transaction::utxo::Utxo;
        use crate::state::wallet::incoming_utxo::IncomingUtxo;
        use crate::state::wallet::utxo_notification::UtxoNotificationPayload;

        /// How a key scanned for announced UTXOs when it went through all
        /// announcements in one go, with the hash of a freshly built lock
        /// script. The reference for
        /// [`SpendingKey::scan_for_announced_utxos`].
        fn reference_scan(key: &SpendingKey, tx_kernel: &TransactionKernel) -> Vec<IncomingUtxo> {
            let receiver_identifier = key.receiver_identifier();
            let receiver_preimage = key.privacy_preimage();
            let lock_script_hash = key.lock_script().hash();

            tx_kernel
                .announcements
                .iter()
                .filter(|pa| key.matches_announcement_key_type(pa))
                .filter(|pa| {
                    matches!(
                        common::receiver_identifier_from_announcement(pa),
                        Ok(r) if r == receiver_identifier
                    )
                })
                .filter_map(|pa| common::ciphertext_from_announcement(pa).ok())
                .filter_map(|c| key.decrypt(&c).ok())
                .filter(|(utxo, _, _)| utxo.lock_script_hash() == lock_script_hash)
                .map(|(utxo, sender_randomness, payment_id)| IncomingUtxo {
                    utxo,
                    sender_randomness,
                    receiver_preimage,
                    is_guesser_fee: false,
                    payment_id,
                })
                .collect()
        }

        /// What can be compared of an [IncomingUtxo].
        fn comparable(
            incoming_utxos: Vec<IncomingUtxo>,
        ) -> Vec<(Utxo, Digest, Digest, bool, BFieldElement)> {
            incoming_utxos
                .into_iter()
                .map(|incoming| {
                    (
                        incoming.utxo,
                        incoming.sender_randomness,
                        incoming.receiver_preimage,
                        incoming.is_guesser_fee,
                        incoming.payment_id,
                    )
                })
                .collect()
        }

        pub fn scan_for_announced_utxos_is_unchanged(
            wallet_entropy: WalletEntropy,
            foreign_lock_script_hash: Digest,
        ) {
            let announce = |address: &ReceivingAddress, lock_script_hash: Digest| {
                let utxo =
                    Utxo::new_native_currency(lock_script_hash, NativeCurrencyAmount::coins(3));
                address
                    .generate_announcement(UtxoNotificationPayload::new(utxo, random()))
                    .unwrap()
            };

            let generation_key = wallet_entropy.nth_generation_spending_key(0);
            let (dctidh_key, legacy_dctidh_key) =
                wallet_entropy.nth_dctidh_spending_key_with_legacy(0);
            let keys: Vec<SpendingKey> = vec![
                generation_key.into(),
                wallet_entropy.nth_generation_spending_key(1).into(),
                wallet_entropy.nth_symmetric_key(0).into(),
                dctidh_key.into(),
                legacy_dctidh_key.into(),
                wallet_entropy.nth_viewing_address_key(0).into(),
                wallet_entropy.nth_viewing_address_key(1).into(),
            ];

            let mut announcements = vec![];
            for key in &keys {
                let address: ReceivingAddress = if key.is_legacy() {
                    // The address a pre-v0.3 release handed out for this key.
                    legacy_dctidh_key.pre_v0_3_address().into()
                } else {
                    key.clone().to_address()
                };

                // a payment to the key,
                announcements.push(announce(&address, key.lock_script_hash()));

                // an announcement to the key of a UTXO that it cannot spend,
                announcements.push(announce(&address, foreign_lock_script_hash));

                // and an announcement to the key that cannot be decrypted.
                announcements.push(Announcement::new(vec![
                    KeyType::from(key).into(),
                    key.receiver_identifier(),
                    BFieldElement::new(1),
                    BFieldElement::new(2),
                ]));
            }

            // payments to subaddresses, which the base keys receive,
            let payment_id = BFieldElement::new(42);
            let generation_subaddress =
                GenerationSubAddress::new(generation_key.to_address(), payment_id).unwrap();
            let dctidh_subaddress =
                dctidh_address::dCTIDHSubAddress::new(dctidh_key.to_address(), payment_id).unwrap();
            announcements.push(announce(
                &generation_subaddress.into(),
                SpendingKey::from(generation_key).lock_script_hash(),
            ));
            announcements.push(announce(
                &dctidh_subaddress.into(),
                SpendingKey::from(dctidh_key).lock_script_hash(),
            ));

            // and a payment to someone else.
            let foreign_address: ReceivingAddress =
                GenerationReceivingAddress::derive_from_seed(random()).into();
            announcements.push(announce(
                &foreign_address,
                foreign_address.lock_script_hash(),
            ));

            let kernel = kernel_with(announcements);
            let mut num_caught = 0;
            for key in &keys {
                let caught = key.scan_for_announced_utxos(&kernel);
                num_caught += caught.len();
                assert_eq!(
                    comparable(reference_scan(key, &kernel)),
                    comparable(caught),
                    "{} key",
                    KeyType::from(key)
                );
            }

            // one payment per key, and one per subaddress
            assert_eq!(keys.len() + 2, num_caught);
        }

        pub fn subaddress_payment_is_still_caught(
            base_key: SpendingKey,
            subaddress: ReceivingAddress,
            payment_id: BFieldElement,
        ) {
            let sender_randomness: Digest = random();

            // Pay to the subaddress exactly as a sender would.
            let utxo = Utxo::new_native_currency(
                subaddress.lock_script_hash(),
                NativeCurrencyAmount::coins(7),
            );
            let payload = UtxoNotificationPayload::new(utxo.clone(), sender_randomness);
            let announcement = subaddress.generate_announcement(payload).unwrap();

            // The *base* key is the one the wallet scans with.
            let caught = base_key.scan_for_announced_utxos(&kernel_with(vec![announcement]));

            assert_eq!(
                1,
                caught.len(),
                "payment to subaddress must be caught by the base key"
            );
            assert_eq!(utxo, caught[0].utxo);
            assert_eq!(sender_randomness, caught[0].sender_randomness);
            assert_eq!(
                payment_id, caught[0].payment_id,
                "subaddress payment id must survive scanning"
            );
        }

        /// A transaction kernel holding nothing but the given announcements.
        fn kernel_with(announcements: Vec<Announcement>) -> TransactionKernel {
            TransactionKernelProxy {
                inputs: vec![],
                outputs: vec![],
                announcements,
                fee: NativeCurrencyAmount::coins(0),
                coinbase: None,
                timestamp: Timestamp::millis(0),
                mutator_set_hash: Digest::default(),
                merge_bit: false,
            }
            .into_kernel()
        }

        pub fn announced_utxo_with_foreign_lock_script_is_rejected(
            key: SpendingKey,
            foreign_lock_script_hash: Digest,
        ) {
            let sender_randomness: Digest = random();
            let address = key.clone().to_address();
            let kernel_with_announcement = |utxo: Utxo| {
                let payload = UtxoNotificationPayload::new(utxo, sender_randomness);
                let announcement = address.generate_announcement(payload).unwrap();
                TransactionKernelProxy {
                    inputs: vec![],
                    outputs: vec![],
                    announcements: vec![announcement],
                    fee: NativeCurrencyAmount::coins(0),
                    coinbase: None,
                    timestamp: Timestamp::millis(0),
                    mutator_set_hash: Digest::default(),
                    merge_bit: false,
                }
                .into_kernel()
            };

            let foreign_utxo = Utxo::new_native_currency(
                foreign_lock_script_hash,
                NativeCurrencyAmount::coins(10),
            );
            assert!(
                key.scan_for_announced_utxos(&kernel_with_announcement(foreign_utxo))
                    .is_empty(),
                "announced UTXO with foreign lock script must be rejected"
            );

            let own_utxo = Utxo::new_native_currency(
                address.lock_script_hash(),
                NativeCurrencyAmount::coins(10),
            );
            let caught = key.scan_for_announced_utxos(&kernel_with_announcement(own_utxo));
            assert_eq!(
                1,
                caught.len(),
                "announced UTXO with own lock script must be caught"
            );
        }

        /// tests bech32m serialize, deserialize for [ReceivingAddress]
        pub fn test_bech32m_conversion(receiving_address: ReceivingAddress) {
            // 1. serialize address to bech32m
            let encoded = receiving_address.to_bech32m(Network::Testnet(0)).unwrap();

            // 2. deserialize bech32m back into an address
            let receiving_address_again =
                ReceivingAddress::from_bech32m(&encoded, Network::Testnet(0)).unwrap();

            // 3. verify both addresses match
            assert_eq!(receiving_address, receiving_address_again);
        }
    }
}
