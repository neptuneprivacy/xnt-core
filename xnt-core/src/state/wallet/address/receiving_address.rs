//! provides an abstraction over key and address types.

use anyhow::bail;
use anyhow::Result;
#[cfg(any(test, feature = "arbitrary-impls"))]
use arbitrary::Arbitrary;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::triton_vm::prelude::Digest;

use super::common::SubAddress;
use super::dctidh_address;
use super::generation_address;
use super::symmetric_key;
use super::viewing_address;
use crate::api::export::KeyType;
use crate::application::config::network::Network;
use crate::protocol::consensus::transaction::announcement::Announcement;
use crate::state::wallet::utxo_notification::UtxoNotificationPayload;
use crate::BFieldElement;

// note: assigning the flags to `KeyType` variants as discriminants has bonus
// that we get a compiler verification that values do not conflict.  which is
// nice since they are (presently) defined in separate files.
//
// anyway it is a desirable property that KeyType variants match the values
// actually stored in Announcement.

/// Represents any type of Neptune receiving Address.
///
/// This enum provides an abstraction API for Address types, so that
/// a method or struct may simply accept a `ReceivingAddress` and be
/// forward-compatible with new types of Address as they are implemented.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "arbitrary-impls"), derive(Arbitrary))]
pub enum ReceivingAddress {
    /// a [generation_address]
    Generation(Box<generation_address::GenerationReceivingAddress>),

    /// a [symmetric_key] acting as an address.
    Symmetric(symmetric_key::SymmetricKey),

    /// a [generation_address] subaddress with payment_id
    GenerationSubAddr(generation_address::GenerationSubAddress),

    /// a [dctidh_address] shorter address
    dCTIDH(Box<dctidh_address::dCTIDHReceivingAddress>),

    /// a [dctidh_address] subaddress with payment_id
    dCTIDHSubAddr(dctidh_address::dCTIDHSubAddress),

    /// An address that should only be known by sender and receiver.
    ///
    /// Any attacker in possession of the address can decrypt all announcement
    /// to the address and thus read the address' entire transaction history,
    /// assuming onchain announcements are used.
    ViewingAddress(viewing_address::ViewingAddress),
}

impl From<generation_address::GenerationReceivingAddress> for ReceivingAddress {
    fn from(a: generation_address::GenerationReceivingAddress) -> Self {
        Self::Generation(Box::new(a))
    }
}

impl From<&generation_address::GenerationReceivingAddress> for ReceivingAddress {
    fn from(a: &generation_address::GenerationReceivingAddress) -> Self {
        Self::Generation(Box::new(*a))
    }
}

impl From<symmetric_key::SymmetricKey> for ReceivingAddress {
    fn from(k: symmetric_key::SymmetricKey) -> Self {
        Self::Symmetric(k)
    }
}

impl From<&symmetric_key::SymmetricKey> for ReceivingAddress {
    fn from(k: &symmetric_key::SymmetricKey) -> Self {
        Self::Symmetric(*k)
    }
}

impl From<generation_address::GenerationSubAddress> for ReceivingAddress {
    fn from(a: generation_address::GenerationSubAddress) -> Self {
        Self::GenerationSubAddr(a)
    }
}

impl From<dctidh_address::dCTIDHReceivingAddress> for ReceivingAddress {
    fn from(a: dctidh_address::dCTIDHReceivingAddress) -> Self {
        Self::dCTIDH(Box::new(a))
    }
}

impl From<&dctidh_address::dCTIDHReceivingAddress> for ReceivingAddress {
    fn from(a: &dctidh_address::dCTIDHReceivingAddress) -> Self {
        Self::dCTIDH(Box::new(*a))
    }
}

impl From<dctidh_address::dCTIDHSubAddress> for ReceivingAddress {
    fn from(a: dctidh_address::dCTIDHSubAddress) -> Self {
        Self::dCTIDHSubAddr(a)
    }
}

impl From<viewing_address::ViewingAddress> for ReceivingAddress {
    fn from(value: viewing_address::ViewingAddress) -> Self {
        Self::ViewingAddress(value)
    }
}

impl TryFrom<ReceivingAddress> for generation_address::GenerationReceivingAddress {
    type Error = anyhow::Error;

    fn try_from(a: ReceivingAddress) -> Result<Self> {
        let ReceivingAddress::Generation(a) = a else {
            bail!("not a generation address");
        };

        Ok(*a)
    }
}

impl ReceivingAddress {
    /// returns `receiver_identifier`
    pub fn receiver_identifier(&self) -> BFieldElement {
        match self {
            Self::Generation(a) => a.receiver_identifier(),
            Self::Symmetric(a) => a.receiver_identifier(),
            Self::GenerationSubAddr(a) => a.receiver_identifier(),
            Self::dCTIDH(a) => a.receiver_identifier(),
            Self::dCTIDHSubAddr(a) => a.receiver_identifier(),
            Self::ViewingAddress(a) => a.receiver_id(),
        }
    }

    /// Get payment_id if this is a subaddress
    pub fn payment_id(&self) -> Option<u64> {
        match self {
            Self::GenerationSubAddr(a) => Some(a.payment_id_u64()),
            Self::dCTIDHSubAddr(a) => Some(a.payment_id_u64()),
            Self::Generation(_)
            | Self::Symmetric(_)
            | Self::dCTIDH(_)
            | Self::ViewingAddress(_) => None,
        }
    }

    /// generates a [Announcement] for an output Utxo
    ///
    /// The announcement contains a [`Vec<BFieldElement>`] with fields:
    ///   0    --> type flag.  (flag of key type)
    ///   1    --> receiver_identifier  (fingerprint derived from seed)
    ///   2..n --> ciphertext (encrypted utxo + sender_randomness)
    ///
    /// Fields |0,1| enable the receiver to determine the ciphertext
    /// is intended for them and decryption should be attempted.
    ///
    /// Fails if the notification cannot be encrypted to this address, see
    /// [Self::validate_as_recipient].
    pub(crate) fn generate_announcement(
        &self,
        utxo_notification_payload: UtxoNotificationPayload,
    ) -> Result<Announcement> {
        match self {
            ReceivingAddress::Generation(generation_receiving_address) => {
                Ok(generation_receiving_address.generate_announcement(&utxo_notification_payload))
            }
            ReceivingAddress::Symmetric(symmetric_key) => {
                Ok(symmetric_key.generate_announcement(&utxo_notification_payload))
            }
            ReceivingAddress::GenerationSubAddr(subaddr) => {
                subaddr.generate_announcement(&utxo_notification_payload)
            }
            ReceivingAddress::dCTIDH(dctidh) => {
                dctidh.generate_announcement(&utxo_notification_payload)
            }
            ReceivingAddress::dCTIDHSubAddr(subaddr) => {
                subaddr.generate_announcement(&utxo_notification_payload)
            }
            ReceivingAddress::ViewingAddress(addr) => {
                Ok(addr.generate_announcement(&utxo_notification_payload))
            }
        }
    }

    /// Fails if the notification cannot be encrypted to this address, see
    /// [Self::validate_as_recipient].
    pub(crate) fn private_notification(
        &self,
        utxo_notification_payload: UtxoNotificationPayload,
        network: Network,
    ) -> Result<String> {
        match self {
            ReceivingAddress::Generation(generation_receiving_address) => {
                Ok(generation_receiving_address
                    .private_utxo_notification(&utxo_notification_payload, network))
            }
            ReceivingAddress::Symmetric(symmetric_key) => {
                Ok(symmetric_key.private_utxo_notification(&utxo_notification_payload, network))
            }
            ReceivingAddress::GenerationSubAddr(subaddr) => {
                // Use the base address's private notification for now
                Ok(subaddr
                    .base()
                    .private_utxo_notification(&utxo_notification_payload, network))
            }
            ReceivingAddress::dCTIDH(dctidh) => {
                dctidh.private_utxo_notification(&utxo_notification_payload, network)
            }
            ReceivingAddress::dCTIDHSubAddr(subaddr) => {
                subaddr
                    .base()
                    .private_utxo_notification(&utxo_notification_payload, network)
            }
            ReceivingAddress::ViewingAddress(addr) => {
                Ok(addr.private_utxo_notification(&utxo_notification_payload, network))
            }
        }
    }

    /// Check that funds can be sent to this address and that UTXO
    /// notifications can be encrypted to it.
    ///
    /// For dCTIDH addresses this refuses legacy-format locks and invalid public
    /// keys, see [dctidh_address::dCTIDHReceivingAddress::validate_encryption_key]
    /// for the cost. Other address types always pass.
    pub fn validate_as_recipient(&self) -> Result<()> {
        match self {
            Self::dCTIDH(a) => a.validate_encryption_key(),
            Self::dCTIDHSubAddr(a) => a.base().validate_encryption_key(),
            Self::Generation(_)
            | Self::Symmetric(_)
            | Self::GenerationSubAddr(_)
            | Self::ViewingAddress(_) => Ok(()),
        }
    }

    /// Deserialize a [ReceivingAddress] without the checks that the
    /// `Deserialize` implementation of a dCTIDH address applies.
    ///
    /// Only for records the wallet wrote itself, such as the notification
    /// targets of past transactions, which may name legacy-format dCTIDH
    /// addresses. Same serialized layout as the derived implementation.
    pub(crate) fn deserialize_unchecked<'de, D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "ReceivingAddress")]
        #[allow(non_camel_case_types)]
        enum Unchecked {
            Generation(Box<generation_address::GenerationReceivingAddress>),
            Symmetric(symmetric_key::SymmetricKey),
            GenerationSubAddr(Box<generation_address::GenerationSubAddress>),
            dCTIDH(dctidh_address::UncheckedReceivingAddress),
            dCTIDHSubAddr(dctidh_address::UncheckedSubAddress),
            ViewingAddress(viewing_address::ViewingAddress),
        }

        Ok(match Unchecked::deserialize(deserializer)? {
            Unchecked::Generation(a) => Self::Generation(a),
            Unchecked::Symmetric(k) => Self::Symmetric(k),
            Unchecked::GenerationSubAddr(a) => Self::GenerationSubAddr(*a),
            Unchecked::dCTIDH(a) => Self::dCTIDH(Box::new(a.into())),
            Unchecked::dCTIDHSubAddr(a) => Self::dCTIDHSubAddr(a.into()),
            Unchecked::ViewingAddress(a) => Self::ViewingAddress(a),
        })
    }

    /// returns a privacy digest which is the post-image of privacy preimage of
    /// the matching [SpendingKey](super::SpendingKey)
    pub fn privacy_digest(&self) -> Digest {
        match self {
            Self::Generation(a) => a.receiver_postimage(),
            Self::Symmetric(k) => k.receiver_postimage(),
            Self::GenerationSubAddr(a) => a.base().receiver_postimage(),
            Self::dCTIDH(a) => a.receiver_postimage(),
            Self::dCTIDHSubAddr(a) => a.base().receiver_postimage(),
            Self::ViewingAddress(a) => a.receiver_postimage(),
        }
    }

    /// encrypts a [Utxo] and `sender_randomness` secret for purpose of transferring to payment recipient
    #[cfg(test)]
    pub(crate) fn encrypt(
        &self,
        utxo_notification_payload: &UtxoNotificationPayload,
    ) -> Result<Vec<BFieldElement>> {
        match self {
            Self::Generation(a) => Ok(a.encrypt(utxo_notification_payload)),
            Self::Symmetric(a) => Ok(a.encrypt(utxo_notification_payload)),
            Self::GenerationSubAddr(a) => a.encrypt(utxo_notification_payload),
            Self::dCTIDH(a) => a.encrypt(utxo_notification_payload),
            Self::dCTIDHSubAddr(a) => a.encrypt(utxo_notification_payload),
            Self::ViewingAddress(a) => Ok(a.encrypt(utxo_notification_payload)),
        }
    }

    /// encodes this address as bech32m
    ///
    /// For any key-type, the resulting bech32m can be provided as input to
    /// Self::from_bech32m() and will generate the original ReceivingAddress.
    ///
    /// Security: for key-type==Symmetric the resulting string exposes
    /// the secret-key.  As such, great care must be taken and it should
    /// never be used for display purposes.
    ///
    /// For most uses, prefer [Self::to_display_bech32m()] instead.
    pub fn to_bech32m(&self, network: Network) -> Result<String> {
        match self {
            Self::Generation(k) => k.to_bech32m(network),
            Self::Symmetric(k) => k.to_bech32m(network),
            Self::GenerationSubAddr(k) => k.to_bech32m(network),
            Self::dCTIDH(k) => k.to_bech32m(network),
            Self::dCTIDHSubAddr(k) => k.to_bech32m(network),
            Self::ViewingAddress(a) => Ok(a.to_bech32m(network)),
        }
    }

    /// returns an abbreviated bech32m encoded address.
    ///
    /// This method *may* reveal secret-key information for some key-types.  For
    /// general display purposes, prefer
    /// [Self::to_display_bech32m_abbreviated()].
    ///
    /// The idea is that this suitable for human recognition purposes
    ///
    /// ```text
    /// format:  <hrp><start>...<end>
    ///
    ///   [4 or 6] human readable prefix. 4 for symmetric-key, 6 for generation.
    ///   12 start of address.
    ///   12 end of address.
    /// ```
    pub fn to_bech32m_abbreviated(&self, network: Network) -> Result<String> {
        Ok(self.bech32m_abbreviate(self.to_bech32m(network)?, network))
    }

    /// returns a bech32m string suitable for display purposes.
    ///
    /// This method does not reveal secret-key information for any key-type.
    ///
    /// The resulting bech32m string is not guaranteed to result in the same
    /// [ReceivingAddress] if provided as input to [Self::from_bech32m()].  For
    /// that, [Self::to_bech32m()] should be used instead.
    ///
    /// For [Self::Generation] keys, this is equivalent to calling [Self::to_bech32m()].
    /// For [Self::Symmetric] keys, this returns the privacy_preimage hash bech32m encoded
    /// instead of the key itself.
    pub fn to_display_bech32m(&self, network: Network) -> anyhow::Result<String> {
        match self {
            Self::Generation(k) => k.to_bech32m(network),
            Self::Symmetric(k) => k.to_display_bech32m(network),
            Self::GenerationSubAddr(k) => k.to_bech32m(network),
            Self::dCTIDH(k) => k.to_bech32m(network),
            Self::dCTIDHSubAddr(k) => k.to_bech32m(network),
            Self::ViewingAddress(a) => Ok(a.to_bech32m(network)),
        }
    }

    /// returns an abbreviated address suitable for display purposes.
    ///
    /// This method does not reveal secret-key information for any key-type.
    ///
    /// The idea is that this suitable for human recognition purposes
    ///
    /// ```text
    /// format:  <hrp><start>...<end>
    ///
    ///   [4 or 6] human readable prefix. 4 for symmetric-key, 6 for generation.
    ///   12 start of address.
    ///   12 end of address.
    /// ```
    pub fn to_display_bech32m_abbreviated(&self, network: Network) -> Result<String> {
        Ok(self.bech32m_abbreviate(self.to_display_bech32m(network)?, network))
    }

    /// Largest byte index <= `n` that is a UTF-8 character boundary (avoids splitting emoji).
    fn floor_char_boundary(s: &str, n: usize) -> usize {
        let n = n.min(s.len());
        let mut i = n;
        while i > 0 && !s.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    fn bech32m_abbreviate(&self, bech32m: String, network: Network) -> String {
        let first_len = self.get_hrp(network).len() + 12usize;
        let last_len = 12usize;

        if bech32m.len() <= first_len + last_len {
            return bech32m;
        }

        let first_end = Self::floor_char_boundary(&bech32m, first_len);
        let last_start = Self::floor_char_boundary(&bech32m, bech32m.len().saturating_sub(last_len));

        let (first, _) = bech32m.split_at(first_end);
        let (_, last) = bech32m.split_at(last_start);

        format!("{first}...{last}")
    }

    /// parses an address from its bech32m encoding
    pub fn from_bech32m(encoded: &str, network: Network) -> Result<Self> {
        // Try generation subaddress first (prefix: xntsa)
        if let Ok(subaddr) =
            generation_address::GenerationSubAddress::from_bech32m(encoded, network)
        {
            return Ok(subaddr.into());
        }

        // Try CTIDH subaddress (prefix: xntcta) - check before base CTIDH address
        if let Ok(subaddr) = dctidh_address::dCTIDHSubAddress::from_bech32m(encoded, network) {
            return Ok(subaddr.into());
        }

        // Try generation address
        if let Ok(addr) =
            generation_address::GenerationReceivingAddress::from_bech32m(encoded, network)
        {
            return Ok(addr.into());
        }

        // Try CTIDH address (prefix: xntct)
        if let Ok(addr) = dctidh_address::dCTIDHReceivingAddress::from_bech32m(encoded, network) {
            return Ok(addr.into());
        }

        // Try viewing address (prefix: xntview)
        if let Ok(addr) = viewing_address::ViewingAddress::from_bech32m(encoded, network) {
            return Ok(addr.into());
        }

        // Try symmetric key
        let key = symmetric_key::SymmetricKey::from_bech32m(encoded, network)?;
        Ok(key.into())
    }

    /// returns human-readable-prefix (hrp) for a given network
    pub fn get_hrp(&self, network: Network) -> String {
        match self {
            Self::Generation(_) => generation_address::GenerationReceivingAddress::get_hrp(network),
            Self::Symmetric(_) => symmetric_key::SymmetricKey::get_hrp(network).to_string(),
            Self::GenerationSubAddr(_) => {
                generation_address::GenerationSubAddress::get_hrp(network)
            }
            Self::dCTIDH(_) => dctidh_address::dCTIDHReceivingAddress::get_hrp(network),
            Self::dCTIDHSubAddr(_) => dctidh_address::dCTIDHSubAddress::get_hrp(network),
            Self::ViewingAddress(_) => viewing_address::ViewingAddress::get_hrp(network),
        }
    }

    /// Returns the address's lock script hash.
    ///
    /// In the general case, only the receiver knows the lock script.
    pub fn lock_script_hash(&self) -> Digest {
        match self {
            Self::Generation(x) => x.lock_script().hash(),
            Self::Symmetric(x) => x.lock_script().hash(),
            Self::GenerationSubAddr(x) => x.base().lock_script().hash(),
            Self::dCTIDH(x) => x.lock_script().hash(),
            Self::dCTIDHSubAddr(x) => x.base().lock_script().hash(),
            Self::ViewingAddress(x) => x.lock_script().hash(),
        }
    }

    /// returns true if the [Announcement] has a type-flag that matches the type of this address.
    pub fn matches_announcement_key_type(&self, pa: &Announcement) -> bool {
        matches!(KeyType::try_from(pa), Ok(kt) if kt == KeyType::from(self))
    }
}
