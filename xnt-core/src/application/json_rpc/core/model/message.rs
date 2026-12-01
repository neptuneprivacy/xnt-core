use serde::Deserialize;
use serde::Serialize;
use serde_tuple::Deserialize_tuple;
use serde_tuple::Serialize_tuple;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldElement;

use crate::application::json_rpc::core::model::block::body::*;
use crate::application::json_rpc::core::model::block::header::*;
use crate::application::json_rpc::core::model::block::transaction_kernel::*;
use crate::application::json_rpc::core::model::block::*;
use crate::application::json_rpc::core::model::common::*;
use crate::application::json_rpc::core::model::mining::template::RpcBlockTemplate;
use crate::application::json_rpc::core::model::wallet::block::*;
use crate::application::json_rpc::core::model::wallet::mutator_set::*;
use crate::application::json_rpc::core::model::wallet::transaction::RpcTransaction;
use crate::application::json_rpc::core::model::wallet::transaction::RpcTransactionProof;
use crate::application::rpc::server::network_overview_data::NetworkOverviewData;

use crate::protocol::consensus::block::block_height::BlockHeight;
use crate::protocol::consensus::block::difficulty_control::Difficulty;
use crate::protocol::consensus::block::mutator_set_update::MutatorSetUpdate;
use crate::protocol::consensus::consensus_rule_set::ConsensusRuleSet;
use crate::protocol::proof_abstractions::timestamp::Timestamp;
use crate::state::mempool::mempool_event::AddReason;
use crate::state::mempool::mempool_event::MempoolEventBatch;
use crate::state::mempool::mempool_event::MempoolEventInfo;
use crate::state::mempool::mempool_event::RemovalReason;
use crate::state::transaction::transaction_kernel_id::TransactionKernelId;
use crate::state::wallet::address::KeyType;
use crate::util_types::mutator_set::mutator_set_accumulator::MutatorSetAccumulator;

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkResponse {
    pub network: String,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct HeightRequest {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeightResponse {
    pub height: RpcBlockHeight,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipDigestRequest {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipDigestResponse {
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipResponse {
    pub block: RpcBlock,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipProofRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipProofResponse {
    pub proof: RpcBlockProof,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipKernelRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipKernelResponse {
    pub kernel: RpcBlockKernel,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipHeaderRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipHeaderResponse {
    pub header: RpcBlockHeader,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipBodyRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipBodyResponse {
    pub body: RpcBlockBody,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipTransactionKernelRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipTransactionKernelResponse {
    pub kernel: RpcTransactionKernel,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TipAnnouncementsRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TipAnnouncementsResponse {
    pub announcements: Vec<RpcAnnouncement>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockDigestRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockDigestResponse {
    pub digest: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockDigestsRequest {
    pub height: BFieldElement,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockDigestsResponse {
    pub digests: Vec<Digest>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockResponse {
    pub block: Option<RpcBlock>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockProofRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockProofResponse {
    pub proof: Option<RpcBlockProof>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockKernelRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockKernelResponse {
    pub kernel: Option<RpcBlockKernel>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockHeaderRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockHeaderResponse {
    pub header: Option<RpcBlockHeader>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockBodyRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockBodyResponse {
    pub body: Option<RpcBlockBody>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockTransactionKernelRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockTransactionKernelResponse {
    pub kernel: Option<RpcTransactionKernel>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockAnnouncementsRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockAnnouncementsResponse {
    pub announcements: Option<Vec<RpcAnnouncement>>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct IsBlockCanonicalRequest {
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsBlockCanonicalResponse {
    pub canonical: bool,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetUtxoDigestRequest {
    pub leaf_index: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetUtxoDigestResponse {
    pub digest: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindUtxoLeafIndexRequest {
    pub utxo_digest: Digest,

    #[serde(default)]
    pub from_leaf_index: Option<u64>,

    #[serde(default)]
    pub to_leaf_index: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindUtxoLeafIndexResponse {
    pub leaf_index: Option<u64>,
    pub mempool: bool,
    pub block_height: Option<BlockHeight>,
    pub block_digest: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct FindUtxoOriginRequest {
    pub addition_record: RpcAdditionRecord,

    #[serde(default)]
    pub search_depth: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindUtxoOriginResponse {
    pub block: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockInfoRequest {
    pub selector: RpcBlockSelector,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockInfoInput {
    pub n: usize,
    pub leaf_index: u64,
    pub utxo_digest: Digest,
    pub sender_randomness: Digest,
    pub confirmed_height: BlockHeight,
    pub utxo: ApiUtxo,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockInfoOutput {
    pub n: usize,
    pub leaf_index: u64,
    pub utxo_digest: Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_randomness: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiving_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_digest: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_identifier: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utxo: Option<ApiUtxo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockInfo {
    pub height: BlockHeight,
    pub digest: Digest,
    pub timestamp: Timestamp,
    pub difficulty: Difficulty,
    pub size: usize,
    pub fee: String,
    pub inputs: Vec<BlockInfoInput>,
    pub outputs: Vec<BlockInfoOutput>,
}

pub type BlockInfoResponse = Option<BlockInfo>;

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlocksRequest {
    pub from_height: RpcBlockHeight,
    pub to_height: RpcBlockHeight,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlocksResponse {
    pub blocks: Vec<RpcWalletBlock>,
}

#[derive(Clone, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct RestoreMembershipProofRequest {
    pub absolute_index_sets: Vec<RpcAbsoluteIndexSet>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreMembershipProofResponse {
    pub snapshot: RpcMsMembershipSnapshot,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetArchivalMutatorSetRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetArchivalMutatorSetResponse {
    pub archival_mutator_set: RpcMutatorSetAccumulator,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetMutatorSetUpdateRequest {
    pub mutator_set_hash: Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetMutatorSetUpdateResponse {
    /// `None` unless the mutator set is the tip's or one of its 100 latest ancestors'.
    pub update: Option<RpcMutatorSetUpdateToTip>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcMutatorSetUpdateToTip {
    pub old_mutator_set: RpcMutatorSetAccumulator,
    pub removals: Vec<RpcRemovalRecord>,
    pub additions: Vec<RpcAdditionRecord>,
    pub tip_height: BlockHeight,
    pub next_block_consensus_rule_set: ConsensusRuleSet,
}

impl From<RpcMutatorSetUpdateToTip> for (MutatorSetAccumulator, MutatorSetUpdate) {
    fn from(update: RpcMutatorSetUpdateToTip) -> Self {
        (
            update.old_mutator_set.into(),
            MutatorSetUpdate::new(
                update.removals.into_iter().map(Into::into).collect(),
                update.additions.into_iter().map(Into::into).collect(),
            ),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitTransactionRequest {
    pub transaction: RpcTransaction,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitTransactionResponse {
    pub success: bool,
}

#[derive(Clone, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockTemplateRequest {
    pub guesser_address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockTemplateResponse {
    pub template: Option<RpcBlockTemplate>,
}

#[derive(Clone, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct SubmitBlockRequest {
    pub template: RpcBlock,
    pub pow: RpcBlockPow,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitBlockResponse {
    pub success: bool,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct TransactionsRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionsResponse {
    pub transactions: Vec<RpcTransactionKernelId>,

    /// The transactions of the era before the next hard fork, which the node
    /// holds apart from its mempool. Absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy_transactions: Vec<RpcTransactionKernelId>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionKernelRequest {
    pub id: RpcTransactionKernelId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionKernelResponse {
    pub kernel: Option<RpcTransactionKernel>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionProofRequest {
    pub id: RpcTransactionKernelId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionProofResponse {
    pub proof: Option<RpcTransactionProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetMempoolEventsRequest {
    pub from_height: Option<BlockHeight>,
    pub to_height: Option<BlockHeight>,
    pub commitment: Option<Digest>,
    pub txid: Option<TransactionKernelId>,
    pub reason: Option<String>,
    pub limit: Option<usize>,
    pub page: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetMempoolEventsResponse {
    pub total: usize,
    pub page: usize,
    pub limit: usize,
    pub events: Vec<RpcMempoolEventBatch>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcMempoolEventBatch {
    pub block_height: BlockHeight,
    pub events: Vec<RpcMempoolEventInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RpcMempoolEventInfo {
    Add {
        txid: RpcTransactionKernelId,
        kernel: RpcTransactionKernel,
        reason: AddReason,
    },
    Remove {
        txid: RpcTransactionKernelId,
        kernel: RpcTransactionKernel,
        reason: RemovalReason,
    },
}

impl From<&MempoolEventBatch> for RpcMempoolEventBatch {
    fn from(batch: &MempoolEventBatch) -> Self {
        Self {
            block_height: batch.block_height,
            events: batch.events.iter().map(RpcMempoolEventInfo::from).collect(),
        }
    }
}

impl From<&MempoolEventInfo> for RpcMempoolEventInfo {
    fn from(event: &MempoolEventInfo) -> Self {
        match event {
            MempoolEventInfo::Add { txid, kernel, reason } => RpcMempoolEventInfo::Add {
                txid: (*txid).into(),
                kernel: RpcTransactionKernel::from(kernel),
                reason: *reason,
            },
            MempoolEventInfo::Remove { txid, kernel, reason } => RpcMempoolEventInfo::Remove {
                txid: (*txid).into(),
                kernel: RpcTransactionKernel::from(kernel),
                reason: *reason,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateAddressRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateAddressResponse {
    pub address: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CountSentTransactionsAtBlockRequest {
    pub block: RpcBlockSelector,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CountSentTransactionsAtBlockResponse {
    pub count: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBalanceRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBalanceResponse {
    /// Confirmed, available balance. Excludes funds at legacy-format dCTIDH
    /// locks.
    pub balance: String,
    /// Confirmed funds at legacy-format dCTIDH locks, if any. These should be
    /// moved to a current-format address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_balance: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRequest {
    pub leaf_index: Option<u64>,
    pub utxo_digest: Option<Digest>,
    pub receiving_address: Option<String>,
    pub sender_randomness: Option<Digest>,
    pub confirmed_height: Option<BlockHeight>,
    pub spent_height: Option<BlockHeight>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    pub utxo_digest: Option<Digest>,
    pub leaf_index: u64,
    pub sender_randomness: Digest,
    pub digest: Digest,
    pub confirmed_height: BlockHeight,
    pub spent_height: Option<BlockHeight>,
    pub timestamp: Timestamp,
    pub receiving_address: Option<String>,
    pub utxo: ApiUtxo,
    /// Whether the UTXO is held at a legacy-format dCTIDH lock.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_legacy: bool,
}

pub type HistoryResponse = Vec<History>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentTxInput {
    pub leaf_index: u64,
    pub utxo_digest: Option<Digest>,
    pub utxo: ApiUtxo,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentTxOutput {
    pub utxo: ApiUtxo,
    pub utxo_digest: Digest,
    pub sender_randomness: Digest,
    pub receiver_digest: Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentTxToRespResponse {
    pub tx_inputs: Vec<SentTxInput>,
    pub tx_outputs: Vec<SentTxOutput>,
    pub fee: String,
    pub timestamp: Timestamp,
    pub tip_when_sent: Digest,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentTransactionRequest {
    pub sender_randomness: Option<Digest>,
    pub receiver_digest: Option<Digest>,
    pub lock_script_hash: Option<Digest>,
    pub utxo_digest: Option<Digest>,
    pub timestamp: Option<Timestamp>,
    pub limit: Option<u64>,
    pub page: Option<u64>,
}

pub type SentTransactionResponse = Vec<SentTxToRespResponse>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateAmountRequest {
    pub amount_string: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateAmountResponse {
    pub amount: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateAddressRequest {
    pub address_string: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateAddressResponse {
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_identifier: Option<u64>,
    /// For subaddresses only: the base address
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_address: Option<String>,
    /// For subaddresses only: the payment_id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnspentUtxosRequest {
    #[serde(default)]
    pub exclude_recent_blocks: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnspentUtxo {
    pub leaf_index: u64,
    pub lock_script_hash: Digest,
    pub amount: String,
    /// Whether the UTXO is held at a legacy-format dCTIDH lock. Such funds are
    /// not part of the available balance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_legacy: bool,
}

pub type UnspentUtxosResponse = Vec<UnspentUtxo>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiUtxo {
    pub lock_script_hash: Digest,
    pub amount: String,
    pub can_spend: bool,
    pub release_date: Option<Timestamp>,
    pub valid: bool,
}

impl ApiUtxo {
    pub fn new(utxo: &crate::protocol::consensus::transaction::utxo::Utxo) -> Self {
        Self {
            lock_script_hash: utxo.lock_script_hash(),
            amount: utxo.get_native_currency_amount().to_string(),
            can_spend: utxo.can_spend_at(Timestamp::now()),
            release_date: utxo.release_date(),
            valid: utxo.all_type_script_states_are_valid(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxRequest {
    pub amount: String,
    pub fee: String,
    pub to_address: String,
    #[serde(default)]
    pub exclude_recent_blocks: usize,
    /// Maximum number of input UTXOs to select. `None` means no limit.
    #[serde(default)]
    pub max_inputs: Option<usize>,
}

/// Key type of a wallet address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcKeyType {
    #[default]
    Generation,
    Symmetric,
    Dctidh,
    ViewingAddress,
}

impl From<RpcKeyType> for KeyType {
    fn from(key_type: RpcKeyType) -> Self {
        match key_type {
            RpcKeyType::Generation => KeyType::Generation,
            RpcKeyType::Symmetric => KeyType::Symmetric,
            RpcKeyType::Dctidh => KeyType::dCTIDH,
            RpcKeyType::ViewingAddress => KeyType::ViewingAddress,
        }
    }
}

impl From<KeyType> for RpcKeyType {
    fn from(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Generation | KeyType::GenerationSubAddr => RpcKeyType::Generation,
            KeyType::Symmetric => RpcKeyType::Symmetric,
            KeyType::dCTIDH | KeyType::dCTIDHSubAddr => RpcKeyType::Dctidh,
            KeyType::ViewingAddress => RpcKeyType::ViewingAddress,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxUtxo {
    pub lock_script_hash: Digest,
    pub amount: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxInput {
    pub leaf_index: u64,
    pub utxo_digest: Digest,
    pub utxo: SendTxUtxo,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxOutput {
    pub utxo: SendTxUtxo,
    pub utxo_digest: Digest,
    pub sender_randomness: Digest,
    pub is_owned: bool,
    pub is_change: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxResponse {
    pub timestamp: Timestamp,
    pub tip_when_sent: Digest,
    pub inputs: Vec<SendTxInput>,
    pub outputs: Vec<SendTxOutput>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateSubaddressRequest {
    pub payment_id: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateSubaddressResponse {
    pub address: String,
    pub payment_id: u64,
    pub base_address: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NthReceivingAddressRequest {
    /// Defaults to the generation key type.
    #[serde(default)]
    pub key_type: RpcKeyType,
    pub index: u64,
    /// Whether the wallet records the address, so that it recognizes funds
    /// sent to it. Defaults to `false`: a lookup that changes nothing.
    #[serde(default)]
    pub record: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NthReceivingAddressResponse {
    pub address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressIndexRequest {
    pub address: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressIndexResponse {
    /// `None` if the wallet has not generated the address.
    pub key_type: Option<RpcKeyType>,
    /// `None` if the wallet has not generated the address.
    pub index: Option<u64>,
    /// For subaddresses only: the payment_id
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetUtxosByReceiverRequest {
    pub receiver_id_hash: Digest,
    pub from_block_height: BlockHeight,
    pub to_block_height: BlockHeight,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcIndexedUtxo {
    pub block_height: BlockHeight,
    pub block_digest: Digest,
    pub ciphertext: Vec<BFieldElement>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetUtxosByReceiverResponse {
    pub utxos: Vec<RpcIndexedUtxo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetAoclLeafIndicesRequest {
    pub commitments: Vec<Digest>,
    /// Only leaves with a greater AOCL index.
    #[serde(default)]
    pub after: Option<u64>,
    /// Leaves per commitment, at most the default
    /// [`MAX_AOCL_LEAVES_PER_PAGE`](crate::application::json_rpc::core::api::rpc::MAX_AOCL_LEAVES_PER_PAGE).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetAoclLeafIndicesResponse {
    /// The latest leaf index in each commitment's page.
    pub indices: Vec<Option<u64>>,
    /// A page of each commitment's leaves, ascending: identical outputs share one commitment.
    pub leaves: Vec<Vec<RpcAoclLeaf>>,
    /// The `after` of each commitment's next page, if more leaves remain.
    pub next: Vec<Option<u64>>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RpcAoclLeaf {
    pub aocl_leaf_index: u64,
    pub block_height: BlockHeight,
    pub block_digest: Digest,
}

impl From<crate::state::utxo_indexer::AoclLeaf> for RpcAoclLeaf {
    fn from(leaf: crate::state::utxo_indexer::AoclLeaf) -> Self {
        Self {
            aocl_leaf_index: leaf.aocl_leaf_index,
            block_height: leaf.block_height,
            block_digest: leaf.block_digest,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSpentStatusRequest {
    pub absolute_index_set_hashes: Vec<Digest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSpentStatusResponse {
    /// For each hash: Some(height) if spent (and not orphaned), None if unspent
    pub spent_at_heights: Vec<Option<BlockHeight>>,
}

#[derive(Clone, Copy, Debug, Serialize_tuple, Deserialize_tuple)]
#[serde(rename_all = "camelCase")]
pub struct NetworkOverviewRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkOverviewResponse {
    /// `None` if the libp2p network stack does not run on this node.
    pub network_overview: Option<NetworkOverviewData>,
}

impl From<crate::state::utxo_indexer::IndexedUtxo> for RpcIndexedUtxo {
    fn from(utxo: crate::state::utxo_indexer::IndexedUtxo) -> Self {
        RpcIndexedUtxo {
            block_height: utxo.block_height,
            block_digest: utxo.block_digest,
            ciphertext: utxo.ciphertext,
        }
    }
}
