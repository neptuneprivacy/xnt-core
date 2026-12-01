use anyhow::bail;
use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::triton_vm::prelude::Digest;
use tracing::warn;

use super::common;
use super::dctidh_address;
use super::generation_address;
use super::receiving_address::ReceivingAddress;
use super::symmetric_key;
use super::viewing_address;
use crate::application::config::network::Network;
use crate::protocol::consensus::transaction::announcement::Announcement;
use crate::protocol::consensus::transaction::lock_script::LockScript;
use crate::protocol::consensus::transaction::lock_script::LockScriptAndWitness;
use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel;
use crate::protocol::consensus::transaction::utxo::Utxo;
use crate::state::wallet::incoming_utxo::IncomingUtxo;
use crate::BFieldElement;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, strum::EnumString)]
#[cfg_attr(test, derive(strum::EnumIter))]
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
#[repr(u8)]
pub enum KeyType {
    /// [generation_address] built on [crate::prelude::twenty_first::math::lattice::kem]
    ///
    /// wraps a symmetric key built on aes-256-gcm
    Generation = generation_address::GENERATION_FLAG_U8,

    /// [symmetric_key] built on aes-256-gcm
    Symmetric = symmetric_key::SYMMETRIC_KEY_FLAG_U8,

    /// [generation_address] subaddress with payment_id
    #[strum(serialize = "generation_subaddress", serialize = "GenerationSubAddr")]
    GenerationSubAddr = generation_address::GENERATION_SUBADDR_FLAG_U8,

    /// [dctidh_address] shorter address
    #[strum(serialize = "dctidh")]
    dCTIDH = dctidh_address::CTIDH_FLAG_U8,

    /// [dctidh_address] subaddress with payment_id
    #[strum(serialize = "dctidh_subaddress", serialize = "dCTIDHSubAddr")]
    dCTIDHSubAddr = dctidh_address::CTIDH_SUBADDR_FLAG_U8,

    /// An address format that leaks transaction information to anyone who
    /// knows the address, if on-chain announcements are used.
    ///
    /// The notification encryption key is derived from the address through
    /// symmetric crypto only.
    ///
    /// This address format should not be reused to request payments from
    /// multiple parties.
    ///
    /// Attacker only needs to know the address in order to see the entire
    /// onchain transaction history of that address.
    #[strum(serialize = "viewing_address", serialize = "ViewingAddress")]
    ViewingAddress = viewing_address::VIEWING_ADDRESS_FLAG_U8,
}

impl KeyType {
    /// Returns true if this key type uses subaddress format (has payment_id)
    pub fn is_subaddress(&self) -> bool {
        matches!(self, Self::GenerationSubAddr | Self::dCTIDHSubAddr)
    }

    /// Returns the base key type (without subaddress)
    pub fn base_type(&self) -> Self {
        match self {
            Self::Generation | Self::GenerationSubAddr => Self::Generation,
            Self::Symmetric => Self::Symmetric,
            Self::dCTIDH | Self::dCTIDHSubAddr => Self::dCTIDH,
            Self::ViewingAddress => Self::ViewingAddress,
        }
    }
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Generation => write!(f, "Generation"),
            Self::Symmetric => write!(f, "Symmetric"),
            Self::GenerationSubAddr => write!(f, "GenerationSubAddr"),
            Self::dCTIDH => write!(f, "dCTIDH"),
            Self::dCTIDHSubAddr => write!(f, "dCTIDHSubAddr"),
            Self::ViewingAddress => write!(f, "ViewingAddress"),
        }
    }
}

impl From<&ReceivingAddress> for KeyType {
    fn from(addr: &ReceivingAddress) -> Self {
        match addr {
            ReceivingAddress::Generation(_) => Self::Generation,
            ReceivingAddress::Symmetric(_) => Self::Symmetric,
            ReceivingAddress::GenerationSubAddr(_) => Self::GenerationSubAddr,
            ReceivingAddress::dCTIDH(_) => Self::dCTIDH,
            ReceivingAddress::dCTIDHSubAddr(_) => Self::dCTIDHSubAddr,
            ReceivingAddress::ViewingAddress(_) => Self::ViewingAddress,
        }
    }
}

impl From<&SpendingKey> for KeyType {
    fn from(addr: &SpendingKey) -> Self {
        match addr {
            SpendingKey::Generation(_) => Self::Generation,
            SpendingKey::Symmetric(_) => Self::Symmetric,
            SpendingKey::dCTIDH(_) => Self::dCTIDH,
            SpendingKey::ViewingAddressKey(_) => Self::ViewingAddress,
        }
    }
}

impl From<KeyType> for BFieldElement {
    fn from(key_type: KeyType) -> Self {
        (key_type as u8).into()
    }
}

impl TryFrom<&Announcement> for KeyType {
    type Error = anyhow::Error;

    fn try_from(pa: &Announcement) -> Result<Self> {
        match common::key_type_from_announcement(pa) {
            Ok(kt) if kt == Self::Generation.into() => Ok(Self::Generation),
            Ok(kt) if kt == Self::Symmetric.into() => Ok(Self::Symmetric),
            Ok(kt) if kt == Self::GenerationSubAddr.into() => Ok(Self::GenerationSubAddr),
            Ok(kt) if kt == Self::dCTIDH.into() => Ok(Self::dCTIDH),
            Ok(kt) if kt == Self::dCTIDHSubAddr.into() => Ok(Self::dCTIDHSubAddr),
            Ok(kt) if kt == Self::ViewingAddress.into() => Ok(Self::ViewingAddress),
            _ => bail!("encountered Announcement of unknown type"),
        }
    }
}

impl KeyType {
    /// returns all available `AddressableKeyType`
    pub fn all_types() -> Vec<KeyType> {
        vec![
            Self::Generation,
            Self::Symmetric,
            Self::GenerationSubAddr,
            Self::dCTIDH,
            Self::dCTIDHSubAddr,
            Self::ViewingAddress,
        ]
    }
}

/// Represents cryptographic data necessary for spending funds (or, more
/// specifically, for unlocking UTXOs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendingKey {
    /// a key from [generation_address]
    Generation(generation_address::GenerationSpendingKey),

    /// a [symmetric_key]
    Symmetric(symmetric_key::SymmetricKey),

    /// a [dctidh_address] key
    dCTIDH(dctidh_address::dCTIDHSpendingKey),

    /// A key for a "viewing address"
    ViewingAddressKey(viewing_address::ViewingAddressKey),
}

impl std::hash::Hash for SpendingKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.privacy_preimage(), state)
    }
}

impl From<generation_address::GenerationSpendingKey> for SpendingKey {
    fn from(key: generation_address::GenerationSpendingKey) -> Self {
        Self::Generation(key)
    }
}

impl From<symmetric_key::SymmetricKey> for SpendingKey {
    fn from(key: symmetric_key::SymmetricKey) -> Self {
        Self::Symmetric(key)
    }
}

impl From<dctidh_address::dCTIDHSpendingKey> for SpendingKey {
    fn from(key: dctidh_address::dCTIDHSpendingKey) -> Self {
        Self::dCTIDH(key)
    }
}

impl From<viewing_address::ViewingAddressKey> for SpendingKey {
    fn from(key: viewing_address::ViewingAddressKey) -> Self {
        Self::ViewingAddressKey(key)
    }
}

// future improvements: a strong argument can be made that this type
// (and the key types it wraps) should not have any methods with
// outside types as parameters.  for example:
//
// pub(crate) fn scan_for_announced_utxos(
//     &self,
//     tx_kernel: &TransactionKernel,
// ) -> Vec<IncomingUtxo> {
//
// this method is dealing with types far outside the concern of
// a key, which means this method belongs elsewhere.
impl SpendingKey {
    /// returns the address that corresponds to this spending key.
    pub fn to_address(self) -> ReceivingAddress {
        match self {
            Self::Generation(k) => k.to_address().into(),
            Self::Symmetric(k) => k.into(),
            Self::dCTIDH(k) => k.to_address().into(),
            Self::ViewingAddressKey(k) => k.to_address().into(),
        }
    }

    /// Export the viewing key that corresponds to this spending key, encoded as
    /// bech32m.
    ///
    /// A viewing key grants the ability to recognize incoming UTXOs without the
    /// ability to spend them. Only some key types support viewing keys; for the
    /// rest this returns an error. Currently the generation and viewing address
    /// key types are supported.
    ///
    /// Viewing keys also do not grant the ability to check if received UTXOs
    /// have been spent. For that you would need the receiver preimage in
    /// addition to the viewing key.
    pub fn to_viewing_key_bech32m(&self, network: Network) -> Result<String> {
        match self {
            Self::Generation(k) => k.viewing_key().to_bech32m(network),
            // For a viewing address, the address *is* the viewing key.
            Self::ViewingAddressKey(k) => Ok(k.to_address().to_bech32m(network)),
            Self::dCTIDH(_) => bail!(
                "Key type {} does not support viewing keys.",
                KeyType::from(self)
            ),
            Self::Symmetric(_) => bail!(
                "Key type {} does not, cannot, and should not support viewing keys",
                KeyType::from(self)
            ),
        }
    }

    /// Return the lock script and its witness
    pub(crate) fn lock_script_and_witness(&self) -> LockScriptAndWitness {
        match self {
            SpendingKey::Generation(generation_spending_key) => {
                generation_spending_key.lock_script_and_witness()
            }
            SpendingKey::Symmetric(symmetric_key) => symmetric_key.lock_script_and_witness(),
            SpendingKey::dCTIDH(dctidh_key) => dctidh_key.lock_script_and_witness(),
            SpendingKey::ViewingAddressKey(key) => key.lock_script_and_witness(),
        }
    }

    pub fn lock_script(&self) -> LockScript {
        LockScript {
            program: self.lock_script_and_witness().program,
        }
    }

    pub fn lock_script_hash(&self) -> Digest {
        match self {
            SpendingKey::Generation(k) => k.lock_script_hash(),
            SpendingKey::Symmetric(k) => k.lock_script_hash(),
            SpendingKey::dCTIDH(k) => k.lock_script_hash(),
            SpendingKey::ViewingAddressKey(k) => k.lock_script_hash(),
        }
    }

    /// True for dCTIDH keys derived with the legacy (pre-v0.3) lock
    /// derivation. Such keys only recognize and spend UTXOs received at
    /// legacy-format addresses and have no receiving address; see
    /// [dctidh_address::legacy_dctidh_cutoff] for the heights at which such
    /// UTXOs are recognized.
    pub fn is_legacy(&self) -> bool {
        match self {
            Self::dCTIDH(k) => k.is_legacy(),
            Self::Generation(_) | Self::Symmetric(_) | Self::ViewingAddressKey(_) => false,
        }
    }

    /// Return the privacy preimage if this spending key has a corresponding
    /// receiving address.
    ///
    /// note: The hash of the preimage is available in the receiving address
    /// as the privacy_digest
    pub fn privacy_preimage(&self) -> Digest {
        match self {
            Self::Generation(k) => k.receiver_preimage(),
            Self::Symmetric(k) => k.receiver_preimage(),
            Self::dCTIDH(k) => k.receiver_preimage(),
            Self::ViewingAddressKey(k) => k.receiver_preimage(),
        }
    }

    /// Return the receiver_identifier if this spending key has a corresponding
    /// receiving address.
    ///
    /// The receiver identifier is a public (=readably by anyone) fingerprint of
    /// the beneficiary's receiving address. It is used to efficiently scan
    /// incoming blocks for new UTXOs that are destined for this key.
    ///
    /// However, the fingerprint can *also* be used to link different payments
    /// to the same address as payments to the same person. Users who want to
    /// avoid this linkability must generate a new address. Down the line we
    /// expect to support address formats that do not come with fingerprints,
    /// and users can enable them for better privacy in exchange for the
    /// increased workload associated with detecting incoming UTXOs.
    pub fn receiver_identifier(&self) -> BFieldElement {
        match self {
            Self::Generation(k) => k.receiver_identifier(),
            Self::Symmetric(k) => k.receiver_identifier(),
            Self::dCTIDH(k) => k.receiver_identifier(),
            Self::ViewingAddressKey(k) => k.receiver_identifier(),
        }
    }

    /// Decrypt a slice of BFieldElement into a [Utxo] and [Digest] representing
    /// `sender_randomness`, if this spending key has a corresponding receiving
    /// address.
    ///
    /// # Return Value
    ///
    ///  - `None` if this spending key has no associated receiving address.
    ///  - `Some(Err(..))` if decryption failed.
    ///  - `Some(Ok(..))` if decryption succeeds.
    ///
    /// Returns (utxo, sender_randomness, payment_id)
    /// payment_id is 0 for base addresses, non-zero for subaddresses
    pub fn decrypt(&self, ciphertext_bfes: &[BFieldElement]) -> Result<(Utxo, Digest, BFieldElement)> {
        match self {
            Self::Generation(k) => k.decrypt(ciphertext_bfes),
            Self::Symmetric(k) => k.decrypt(ciphertext_bfes).map_err(anyhow::Error::new),
            Self::dCTIDH(k) => k.decrypt(ciphertext_bfes),
            Self::ViewingAddressKey(k) => k.to_address().decrypt(ciphertext_bfes),
        }
    }

    /// Scans all announcements in a `Transaction` and return all
    /// UTXOs that are recognized by this spending key.
    ///
    /// Announcements whose UTXO is not locked to this key are ignored, as the
    /// key cannot spend such UTXOs.
    ///
    /// Note that a single `Transaction` may represent an entire block.
    ///
    /// # Side Effects
    ///
    ///  - Logs a warning for any announcement targeted at this key that cannot
    ///    be decrypted.
    pub(crate) fn scan_for_announced_utxos(
        &self,
        tx_kernel: &TransactionKernel,
    ) -> Vec<IncomingUtxo> {
        let receiver_identifier = self.receiver_identifier();

        // for all announcements
        tx_kernel
            .announcements
            .iter()

            // ... that match the receiver_id of this key
            .filter(|pa| {
                matches!(common::receiver_identifier_from_announcement(pa), Ok(r) if r == receiver_identifier)
            })

            // ... and announce a UTXO to this key
            .filter_map(|pa| self.incoming_utxo_from_announcement(pa))
            .collect()
    }

    /// Decrypt a single announcement with this key, if it is of this key's type
    /// and decryptable, and if this key can spend the announced UTXO.
    ///
    /// The caller is responsible for having matched the announcement's receiver
    /// identifier to this key; this method only checks the key-type flag,
    /// attempts decryption, and checks the lock of the announced UTXO.
    ///
    /// # Side Effects
    ///
    ///  - Logs a warning if the announcement cannot be decrypted.
    pub(crate) fn incoming_utxo_from_announcement(
        &self,
        announcement: &Announcement,
    ) -> Option<IncomingUtxo> {
        // the announcement must be marked as encrypted to our key type
        // (including subaddress types)
        if !self.matches_announcement_key_type(announcement) {
            return None;
        }

        // ... extract ciphertext
        let ciphertext = self.ok_warn(common::ciphertext_from_announcement(announcement))?;

        // ... which can be decrypted with this key (payment_id is inside ciphertext)
        let (utxo, sender_randomness, payment_id) = self.ok_warn(self.decrypt(&ciphertext))?;

        // ... and whose lock script this key can actually satisfy. A third
        // party can craft an announcement that decrypts under this key but
        // whose UTXO is locked by a foreign script; tracking it would
        // inflate the wallet balance with unspendable funds.
        if utxo.lock_script_hash() != self.lock_script_hash() {
            return None;
        }

        // and join those with the receiver digest to get a commitment
        // Note: the commitment is computed in the same way as in the mutator set.
        Some(IncomingUtxo {
            utxo,
            sender_randomness,
            receiver_preimage: self.privacy_preimage(),
            is_guesser_fee: false,
            payment_id,
        })
    }

    /// converts a result into an Option and logs a warning on any error
    fn ok_warn<T>(&self, result: Result<T>) -> Option<T> {
        match result {
            Ok(v) => Some(v),
            Err(e) => {
                warn!("possible loss of funds! skipping announcement for {:?} key with receiver_identifier: {}.  error: {}", KeyType::from(self), self.receiver_identifier(), e.to_string());
                None
            }
        }
    }

    /// returns true if the [Announcement] has a type-flag that matches the type of this key
    ///
    /// A spending key matches both base address announcements AND subaddress announcements
    /// of the same underlying key type (e.g., Generation key matches both Generation and
    /// GenerationSubAddr announcements).
    pub(super) fn matches_announcement_key_type(&self, pa: &Announcement) -> bool {
        let Ok(announcement_kt) = KeyType::try_from(pa) else {
            return false;
        };
        let my_kt = KeyType::from(self);

        // Match if the base types are the same
        announcement_kt.base_type() == my_kt.base_type()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::str::FromStr;

    use strum::IntoEnumIterator;

    use super::*;

    #[test]
    fn keytype_from_str_works_when_all_lowercase() {
        assert_eq!(
            KeyType::Generation,
            KeyType::from_str("generation").unwrap()
        );
        assert_eq!(KeyType::Symmetric, KeyType::from_str("symmetric").unwrap());
        assert_eq!(KeyType::dCTIDH, KeyType::from_str("dctidh").unwrap());
        assert_eq!(
            KeyType::ViewingAddress,
            KeyType::from_str("viewing_address").unwrap()
        );
        assert_eq!(
            KeyType::GenerationSubAddr,
            KeyType::from_str("generation_subaddress").unwrap()
        );
        assert_eq!(
            KeyType::dCTIDHSubAddr,
            KeyType::from_str("dctidh_subaddress").unwrap()
        );
        assert!(KeyType::from_str("generation address").is_err());
    }

    #[test]
    fn keytype_string_roundtrip() {
        for v in KeyType::iter() {
            let as_str = v.to_string();
            println!("as_str: {as_str}");
            assert_eq!(v, KeyType::from_str(&as_str).unwrap());
        }
    }

    #[test]
    fn viewing_key_export_supported_for_generation_and_viewing_address_only() {
        let network = Network::Main;
        let seed = Digest::default();

        // Generation and viewing address support viewing keys and export as
        // bech32m with the expected human-readable prefixes.
        let generation_vk = SpendingKey::from(
            generation_address::GenerationSpendingKey::derive_from_seed(seed),
        )
        .to_viewing_key_bech32m(network)
        .unwrap();
        assert!(generation_vk.starts_with(generation_address::GENERATION_VIEWING_KEY_HRP_PREFIX));

        let viewing_address_vk =
            SpendingKey::from(viewing_address::ViewingAddressKey::from_seed(seed))
                .to_viewing_key_bech32m(network)
                .unwrap();
        assert!(viewing_address_vk.starts_with(viewing_address::VIEWING_ADDRESS_HRP_PREFIX));

        // dCTIDH does not support viewing keys.
        assert!(
            SpendingKey::from(dctidh_address::dCTIDHSpendingKey::derive_from_seed(seed))
                .to_viewing_key_bech32m(network)
                .is_err()
        );

        // Symmetric does not and may not support viewing keys.
        assert!(
            SpendingKey::from(symmetric_key::SymmetricKey::from_seed(seed))
                .to_viewing_key_bech32m(network)
                .is_err()
        );
    }
}
