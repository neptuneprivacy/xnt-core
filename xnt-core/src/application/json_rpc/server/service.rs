use std::collections::HashMap;

use async_trait::async_trait;
use futures::StreamExt;
use itertools::Itertools;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::twenty_first::prelude::Mmr;
use tracing::debug;

use crate::api::export::NativeCurrencyAmount;
use crate::api::export::ReceivingAddress;
use crate::api::export::Timestamp;
use crate::api::export::Transaction;
use crate::api::export::TransactionProof;
use crate::api::tx_initiation::builder::tx_output_list_builder::OutputFormat;
use crate::api::tx_initiation::legacy_era;
use crate::api::tx_initiation::send::TransactionSender;
use crate::api::wallet::Wallet;
use crate::application::json_rpc::core::api::rpc::*;

use crate::application::json_rpc::core::api::rpc::RpcError;
use crate::application::json_rpc::core::model::json::JsonError;

use crate::application::json_rpc::core::api::rpc::RpcApi;
use crate::application::json_rpc::core::api::rpc::RpcResult;
use crate::application::json_rpc::core::model::block::RpcBlock;
use crate::application::json_rpc::core::model::message::*;
use crate::application::json_rpc::core::model::mining::template::RpcBlockTemplate;
use crate::application::json_rpc::core::model::mining::template::RpcBlockTemplateMetadata;
use crate::application::json_rpc::core::model::wallet::mutator_set::RpcMsMembershipSnapshot;
use crate::application::json_rpc::server::rpc::RpcServer;
use crate::application::loops::channel::RPCServerToMain;
use crate::application::loops::main_loop::proof_upgrader::SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE;
use crate::application::rpc::server::network_overview_data::request_network_overview;
use crate::protocol::consensus::block::block_selector::BlockSelector;
use crate::protocol::consensus::block::Block;
use crate::protocol::consensus::block::FUTUREDATING_LIMIT;
use crate::protocol::consensus::consensus_rule_set::ConsensusRuleSet;

use crate::application::database::storage::storage_vec::traits::StorageVecStream;
use crate::state::utxo_indexer::AoclLeaf;
use crate::state::wallet::address::KeyType;
use crate::state::wallet::change_policy::ChangePolicy;
use crate::state::wallet::utxo_notification::UtxoNotificationMedium;

/// How many membership proofs are derived per acquisition of the state lock.
/// Deriving one reads from disk, and the lock blocks the application of new
/// tips, so the derivations of a request are spread over several acquisitions.
const RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE: usize = 16;

/// How many times membership-proof derivation is restarted when a new tip
/// arrives while it is running. Every proof in a response must be relative to
/// the same mutator set, so a new tip invalidates the proofs derived so far.
const RESTORE_MEMBERSHIP_PROOF_MAX_ATTEMPTS: usize = 3;

#[async_trait]
impl RpcApi for RpcServer {
    async fn network_call(&self, _: NetworkRequest) -> RpcResult<NetworkResponse> {
        Ok(NetworkResponse {
            network: self.state.cli().network.to_string(),
        })
    }

    async fn height_call(&self, _: HeightRequest) -> RpcResult<HeightResponse> {
        let state = self.state.lock_guard().await;

        Ok(HeightResponse {
            height: state.chain.light_state().kernel.header.height,
        })
    }

    async fn tip_digest_call(&self, _: TipDigestRequest) -> RpcResult<TipDigestResponse> {
        let state = self.state.lock_guard().await;
        let block = state.chain.light_state();

        Ok(TipDigestResponse {
            digest: block.hash(),
        })
    }

    async fn tip_call(&self, _: TipRequest) -> RpcResult<TipResponse> {
        let state = self.state.lock_guard().await;
        let block = state.chain.light_state();

        Ok(TipResponse {
            block: block.into(),
        })
    }

    async fn tip_proof_call(&self, _: TipProofRequest) -> RpcResult<TipProofResponse> {
        let state = self.state.lock_guard().await;
        let proof = &state.chain.light_state().proof;

        Ok(TipProofResponse {
            proof: proof.into(),
        })
    }

    async fn tip_kernel_call(&self, _: TipKernelRequest) -> RpcResult<TipKernelResponse> {
        let state = self.state.lock_guard().await;
        let kernel = &state.chain.light_state().kernel;

        Ok(TipKernelResponse {
            kernel: kernel.into(),
        })
    }

    async fn tip_header_call(&self, _: TipHeaderRequest) -> RpcResult<TipHeaderResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipHeaderResponse {
            header: state.chain.light_state().header().into(),
        })
    }

    async fn tip_body_call(&self, _: TipBodyRequest) -> RpcResult<TipBodyResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipBodyResponse {
            body: state.chain.light_state().body().into(),
        })
    }

    async fn tip_transaction_kernel_call(
        &self,
        _: TipTransactionKernelRequest,
    ) -> RpcResult<TipTransactionKernelResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipTransactionKernelResponse {
            kernel: state.chain.light_state().body().transaction_kernel().into(),
        })
    }

    async fn tip_announcements_call(
        &self,
        _: TipAnnouncementsRequest,
    ) -> RpcResult<TipAnnouncementsResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipAnnouncementsResponse {
            announcements: state
                .chain
                .light_state()
                .body()
                .transaction_kernel()
                .announcements
                .iter()
                .map(|a| a.clone().into())
                .collect(),
        })
    }

    async fn get_block_digest_call(
        &self,
        request: GetBlockDigestRequest,
    ) -> RpcResult<GetBlockDigestResponse> {
        let state = self.state.lock_guard().await;
        let digest = request.selector.as_digest(&state).await;

        Ok(GetBlockDigestResponse { digest })
    }

    async fn get_block_digests_call(
        &self,
        request: GetBlockDigestsRequest,
    ) -> RpcResult<GetBlockDigestsResponse> {
        let state = self.state.lock_guard().await;

        Ok(GetBlockDigestsResponse {
            digests: state
                .chain
                .archival_state()
                .block_height_to_block_digests(request.height.into())
                .await,
        })
    }

    async fn get_block_call(&self, request: GetBlockRequest) -> RpcResult<GetBlockResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let block = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(RpcBlock::from),
            None => None,
        };

        Ok(GetBlockResponse { block })
    }

    async fn get_block_proof_call(
        &self,
        request: GetBlockProofRequest,
    ) -> RpcResult<GetBlockProofResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let proof = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| (&b.proof).into()),
            None => None,
        };

        Ok(GetBlockProofResponse { proof })
    }

    async fn get_block_kernel_call(
        &self,
        request: GetBlockKernelRequest,
    ) -> RpcResult<GetBlockKernelResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let kernel = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| (&b.kernel).into()),
            None => None,
        };

        Ok(GetBlockKernelResponse { kernel })
    }

    async fn get_block_header_call(
        &self,
        request: GetBlockHeaderRequest,
    ) -> RpcResult<GetBlockHeaderResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let header = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.header().into()),
            None => None,
        };

        Ok(GetBlockHeaderResponse { header })
    }

    async fn get_block_body_call(
        &self,
        request: GetBlockBodyRequest,
    ) -> RpcResult<GetBlockBodyResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let body = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.body().into()),
            None => None,
        };

        Ok(GetBlockBodyResponse { body })
    }

    async fn get_block_transaction_kernel_call(
        &self,
        request: GetBlockTransactionKernelRequest,
    ) -> RpcResult<GetBlockTransactionKernelResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let kernel = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.body().transaction_kernel().into()),
            None => None,
        };

        Ok(GetBlockTransactionKernelResponse { kernel })
    }

    async fn get_block_announcements_call(
        &self,
        request: GetBlockAnnouncementsRequest,
    ) -> RpcResult<GetBlockAnnouncementsResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let announcements = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| {
                    b.body()
                        .transaction_kernel()
                        .announcements
                        .iter()
                        .map(|a| a.clone().into())
                        .collect::<Vec<_>>()
                }),
            None => None,
        };

        Ok(GetBlockAnnouncementsResponse { announcements })
    }

    async fn is_block_canonical_call(
        &self,
        request: IsBlockCanonicalRequest,
    ) -> RpcResult<IsBlockCanonicalResponse> {
        let state = self.state.lock_guard().await;

        Ok(IsBlockCanonicalResponse {
            canonical: state
                .chain
                .archival_state()
                .block_belongs_to_canonical_chain(request.digest)
                .await,
        })
    }

    async fn get_utxo_digest_call(
        &self,
        request: GetUtxoDigestRequest,
    ) -> RpcResult<GetUtxoDigestResponse> {
        let state = self.state.lock_guard().await;
        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;

        Ok(GetUtxoDigestResponse {
            digest: aocl.try_get_leaf(request.leaf_index).await,
        })
    }

    async fn find_utxo_leaf_index_call(
        &self,
        request: FindUtxoLeafIndexRequest,
    ) -> RpcResult<FindUtxoLeafIndexResponse> {
        let state = self.state.lock_guard().await;

        // Check if utxo_digest is in mempool first
        let in_mempool = state
            .mempool
            .fee_density_iter()
            .filter_map(|(txid, _)| state.mempool.get(txid))
            .chain(state.legacy_relay_pool.transactions())
            .any(|tx| {
                tx.kernel
                    .outputs
                    .iter()
                    .any(|o| o.canonical_commitment == request.utxo_digest)
            });

        if in_mempool {
            return Ok(FindUtxoLeafIndexResponse {
                leaf_index: None,
                mempool: true,
                block_height: None,
                block_digest: None,
            });
        }

        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;
        let num_leafs = aocl.num_leafs().await;

        let to_leaf_index = request.to_leaf_index.unwrap_or(num_leafs).min(num_leafs);
        let from_leaf_index = request.from_leaf_index.unwrap_or(0);

        let max_range: u64 = if self.unrestricted { u64::MAX } else { 10000 };
        let range = to_leaf_index.saturating_sub(from_leaf_index).min(max_range);
        let from_leaf_index = to_leaf_index.saturating_sub(range);

        match state
            .chain
            .archival_state()
            .find_utxo_leaf_index(request.utxo_digest, from_leaf_index, to_leaf_index)
            .await
        {
            Some((leaf_index, block_height, block_digest)) => Ok(FindUtxoLeafIndexResponse {
                leaf_index: Some(leaf_index),
                mempool: false,
                block_height: Some(block_height),
                block_digest: Some(block_digest),
            }),
            None => Ok(FindUtxoLeafIndexResponse {
                leaf_index: None,
                mempool: false,
                block_height: None,
                block_digest: None,
            }),
        }
    }

    async fn find_utxo_origin_call(
        &self,
        request: FindUtxoOriginRequest,
    ) -> RpcResult<FindUtxoOriginResponse> {
        let allowed_search_depth = if self.unrestricted {
            request.search_depth
        } else {
            Some(request.search_depth.unwrap_or(100).min(100))
        };

        let state = self.state.lock_guard().await;
        let block = state
            .chain
            .archival_state()
            .find_canonical_block_with_output(request.addition_record.into(), allowed_search_depth)
            .await;

        Ok(FindUtxoOriginResponse {
            block: block.map(|block| block.hash()),
        })
    }

    async fn block_info_call(&self, request: BlockInfoRequest) -> RpcResult<BlockInfoResponse> {
        let state = self.state.lock_guard().await;
        let network = self.state.cli().network;

        let Some(block_digest) = request.selector.as_digest(&state).await else {
            return Ok(None);
        };

        let Some(block) = state
            .chain
            .archival_state()
            .get_block(block_digest)
            .await
            .unwrap()
        else {
            return Ok(None);
        };

        let header = block.header();
        let tx_kernel = block.body().transaction_kernel.clone();

        let mut inputs = Vec::new();
        for (n, rr) in tx_kernel.inputs.iter().enumerate() {
            let index_set = &rr.absolute_indices;
            if let Some((mutxo, _)) = state
                .wallet_state
                .wallet_db
                .monitored_utxo_by_index_set(index_set)
                .await
            {
                let (_, _, confirmed_height) = mutxo.confirmed_in_block;

                inputs.push(BlockInfoInput {
                    n,
                    leaf_index: mutxo.aocl_leaf_index,
                    utxo_digest: mutxo.addition_record().canonical_commitment,
                    sender_randomness: mutxo.sender_randomness,
                    confirmed_height,
                    utxo: ApiUtxo::new(&mutxo.utxo),
                });
            }
        }

        // Get parent block to find starting AOCL index for outputs
        let parent_digest = header.prev_block_digest;
        let parent_aocl_num_leafs = if let Some(parent_block) = state
            .chain
            .archival_state()
            .get_block(parent_digest)
            .await
            .unwrap()
        {
            parent_block
                .mutator_set_accumulator_after()
                .map(|msa| msa.aocl.num_leafs())
                .unwrap_or(0)
        } else {
            0
        };

        // Collect known outputs from wallet
        let known_outputs: std::collections::HashMap<Digest, _> = state
            .wallet_state
            .scan_for_utxos_announced_to_known_keys(&tx_kernel, header.height)
            .map(|incoming| (incoming.addition_record().canonical_commitment, incoming))
            .collect();

        // Show all outputs, with wallet info when known
        let outputs: Vec<BlockInfoOutput> = tx_kernel
            .outputs
            .iter()
            .enumerate()
            .map(|(n, ar)| {
                let leaf_index = parent_aocl_num_leafs + n as u64;
                let utxo_digest = ar.canonical_commitment;

                if let Some(incoming) = known_outputs.get(&utxo_digest) {
                    // Only addressable keys may be rendered as a receiving
                    // address; legacy-derivation keys are for scanning and
                    // spending only.
                    let spending_key = state
                        .wallet_state
                        .find_addressable_spending_key_for_utxo(&incoming.utxo);
                    let receiving_address = spending_key
                        .as_ref()
                        .and_then(|key| key.clone().to_address().to_display_bech32m(network).ok());
                    let receiver_identifier = spending_key
                        .as_ref()
                        .map(|key| key.receiver_identifier().value());

                    BlockInfoOutput {
                        n,
                        leaf_index,
                        utxo_digest,
                        sender_randomness: Some(incoming.sender_randomness),
                        receiving_address,
                        receiver_digest: Some(incoming.receiver_preimage.hash()),
                        receiver_identifier,
                        utxo: Some(ApiUtxo::new(&incoming.utxo)),
                    }
                } else {
                    BlockInfoOutput {
                        n,
                        leaf_index,
                        utxo_digest,
                        sender_randomness: None,
                        receiving_address: None,
                        receiver_digest: None,
                        receiver_identifier: None,
                        utxo: None,
                    }
                }
            })
            .collect();

        Ok(Some(BlockInfo {
            height: header.height,
            digest: block.hash(),
            timestamp: header.timestamp,
            difficulty: header.difficulty,
            size: block.size(),
            fee: tx_kernel.fee.to_string(),
            inputs,
            outputs,
        }))
    }

    async fn get_blocks_call(&self, request: GetBlocksRequest) -> RpcResult<GetBlocksResponse> {
        // Reverse get_blocks is not supported yet.
        // Might be reconsidered after "succinctness" as it might give it a purpose.
        if request.to_height < request.from_height {
            return Ok(GetBlocksResponse { blocks: Vec::new() });
        }

        let max_blocks = if self.unrestricted { usize::MAX } else { 100 };

        let state = self.state.lock_guard().await;
        let mut blocks = Vec::new();
        let mut height = request.from_height;

        while height <= request.to_height && blocks.len() < max_blocks {
            let block_selector = BlockSelector::Height(height);
            let Some(digest) = block_selector.as_digest(&state).await else {
                break;
            };
            let Some(block) = state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
            else {
                break;
            };

            blocks.push((&block).into());
            height = height.next();
        }

        Ok(GetBlocksResponse { blocks })
    }

    async fn restore_membership_proof_call(
        &self,
        request: RestoreMembershipProofRequest,
    ) -> RpcResult<RestoreMembershipProofResponse> {
        let got = request.absolute_index_sets.len();
        if got > MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS {
            return Err(RpcError::TooManyAbsoluteIndexSets {
                max: MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS,
                got,
            });
        }
        if got > MAX_RESTRICTED_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS && !self.unrestricted {
            return Err(RpcError::RestoreMembershipProof(
                RestoreMembershipProofError::ExceedsAllowed,
            ));
        }

        // Ensure the read lock is not held too long: do derivation in chunks.
        // All authentication paths in the response must be relative to the same
        // mutator set. So verify that tip does not move in between chunks.
        for _ in 0..RESTORE_MEMBERSHIP_PROOF_MAX_ATTEMPTS {
            let (tip_hash, tip_height, tip_mutator_set) = {
                let state = self.state.lock_guard().await;
                let current_tip = state.chain.light_state();
                (
                    current_tip.hash(),
                    current_tip.header().height,
                    current_tip
                        .mutator_set_accumulator_after()
                        .expect("Tip must have valid MSA after"),
                )
            };

            let mut membership_proofs = Vec::with_capacity(got);
            let mut tip_moved = false;

            for (j, index_sets) in request
                .absolute_index_sets
                .chunks(RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE)
                .enumerate()
            {
                let state = self.state.lock_guard().await;
                if state.chain.light_state().hash() != tip_hash {
                    tip_moved = true;
                    break;
                }

                let ams = state.chain.archival_state().archival_mutator_set.ams();
                for (offset, index_set) in index_sets.iter().enumerate() {
                    match ams
                        .restore_membership_proof_privacy_preserving(*index_set)
                        .await
                    {
                        Ok(msmp) => membership_proofs.push(msmp.into()),
                        Err(err) => {
                            let index = j * RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE + offset;
                            debug!("Failed to restore MSMP for {index}: {err}");
                            return Err(RpcError::RestoreMembershipProof(
                                RestoreMembershipProofError::Failed(index),
                            ));
                        }
                    }
                }
            }

            if tip_moved {
                continue;
            }

            let snapshot = RpcMsMembershipSnapshot {
                synced_height: tip_height.into(),
                synced_hash: tip_hash,
                membership_proofs,
                synced_mutator_set: (&tip_mutator_set).into(),
            };

            return Ok(RestoreMembershipProofResponse { snapshot });
        }

        Err(RpcError::RestoreMembershipProof(
            RestoreMembershipProofError::TipMoved,
        ))
    }

    async fn submit_transaction_call(
        &self,
        request: SubmitTransactionRequest,
    ) -> RpcResult<SubmitTransactionResponse> {
        let transaction: Transaction = request.transaction.into();
        let network = self.state.cli().network;

        let tip_height = self
            .state
            .lock_guard()
            .await
            .chain
            .light_state()
            .header()
            .height;
        let consensus_rule_set = ConsensusRuleSet::infer_for_next_block(network, tip_height);

        // Before the fork, a transaction must meet the terms on which the
        // nodes of that era relay and upgrade it, and not come too close to
        // the fork.
        if consensus_rule_set.is_legacy_era()
            && !legacy_era::submitted_transaction_meets_terms(
                &transaction,
                network,
                tip_height,
                self.state.cli().fork_tx_cutoff_margin,
            )
        {
            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::BelowLegacyEraTerms,
            ));
        }

        if transaction.kernel.coinbase.is_some() {
            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::CoinbaseTransaction,
            ));
        }

        if transaction.kernel.fee.is_negative() {
            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::FeeNegative,
            ));
        }

        let timestamp = transaction.kernel.timestamp;
        let now = Timestamp::now();
        if timestamp >= now + FUTUREDATING_LIMIT {
            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::FutureDated,
            ));
        }

        let msa = self
            .state
            .lock_guard()
            .await
            .chain
            .light_state()
            .mutator_set_accumulator_after()
            .expect("Tip block must have mutator set");
        if !transaction.is_confirmable_relative_to(&msa) {
            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::NotConfirmable,
            ));
        }

        // The transaction must be valid under the rule set of the next block,
        // in which it is mined. Next to a hard fork, one valid on the other
        // side of it is reported as such. Checked last: it verifies proofs.
        if !transaction.is_valid(network, consensus_rule_set).await {
            let neighboring_rule_sets = [
                ConsensusRuleSet::infer_from(network, tip_height),
                ConsensusRuleSet::infer_for_next_block(network, tip_height.next()),
            ];
            for neighboring_rule_set in neighboring_rule_sets {
                if neighboring_rule_set != consensus_rule_set
                    && transaction.is_valid(network, neighboring_rule_set).await
                {
                    return Err(RpcError::SubmitTransaction(
                        SubmitTransactionError::OtherEra,
                    ));
                }
            }

            return Err(RpcError::SubmitTransaction(
                SubmitTransactionError::InvalidTransaction,
            ));
        }

        let response = self
            .to_main_tx
            .send(RPCServerToMain::SubmitTx(
                Box::new(transaction),
                consensus_rule_set,
            ))
            .await;

        Ok(SubmitTransactionResponse {
            success: response.is_ok(),
        })
    }

    async fn get_mempool_events_call(
        &self,
        request: GetMempoolEventsRequest,
    ) -> RpcResult<GetMempoolEventsResponse> {
        let state = self.state.lock_guard().await;
        let limit = request.limit.unwrap_or(50);
        let page = request.page.unwrap_or(0);

        let (events, total) = state.mempool.query_events(
            request.from_height,
            request.to_height,
            request.commitment,
            request.reason.as_deref(),
            request.txid,
            limit,
            page,
        );

        Ok(GetMempoolEventsResponse {
            total,
            page,
            limit,
            events: events.iter().map(RpcMempoolEventBatch::from).collect(),
        })
    }

    async fn get_block_template_call(
        &self,
        request: GetBlockTemplateRequest,
    ) -> RpcResult<GetBlockTemplateResponse> {
        let (maybe_proposal, tip) = {
            let global_state = self.state.lock_guard().await;
            let proposal = global_state.mining_state.block_proposal.map(|p| p.clone());
            let tip = *global_state.chain.light_state().header();

            (proposal, tip)
        };

        let Some(mut proposal) = maybe_proposal else {
            return Ok(GetBlockTemplateResponse { template: None });
        };

        let address =
            ReceivingAddress::from_bech32m(&request.guesser_address, self.state.cli().network)
                .map_err(|_| RpcError::InvalidAddress)?;
        proposal.set_header_guesser_address(address);

        let template = RpcBlockTemplate {
            block: RpcBlock::from(&proposal),
            metadata: RpcBlockTemplateMetadata::new(&proposal, tip.difficulty),
        };

        Ok(GetBlockTemplateResponse {
            template: Some(template),
        })
    }

    async fn submit_block_call(
        &self,
        request: SubmitBlockRequest,
    ) -> RpcResult<SubmitBlockResponse> {
        let mut template: Block = request.template.into();

        let network = self.state.cli().network;
        let tip = self.state.lock_guard().await.chain.light_state().clone();

        // The block comes from an external source, so it needs to be checked
        // for validity. Both checks run *after* the pow solution is inserted.
        template.set_header_pow(request.pow.into());

        if !template.has_proof_of_work(network, tip.header()) {
            return Err(RpcError::SubmitBlock(SubmitBlockError::InsufficientWork));
        }

        if !template.is_valid(&tip, Timestamp::now(), network).await {
            return Err(RpcError::SubmitBlock(SubmitBlockError::InvalidBlock));
        }

        // No time to waste! Inform main_loop!
        let solution = Box::new(template);
        let success = self
            .to_main_tx
            .send(RPCServerToMain::ProofOfWorkSolution(solution))
            .await
            .is_ok();

        Ok(SubmitBlockResponse { success })
    }

    async fn transactions_call(&self, _: TransactionsRequest) -> RpcResult<TransactionsResponse> {
        let state = self.state.lock_guard().await;
        let transactions = state
            .mempool
            .fee_density_iter()
            .map(|(txkid, _)| txkid)
            .collect();
        let legacy_transactions = state.legacy_relay_pool.txids_by_fee_density();

        Ok(TransactionsResponse {
            transactions,
            legacy_transactions,
        })
    }

    async fn get_transaction_kernel_call(
        &self,
        request: GetTransactionKernelRequest,
    ) -> RpcResult<GetTransactionKernelResponse> {
        let transaction = self
            .state
            .lock_guard()
            .await
            .mempool_or_legacy_pool_get(request.id)
            .cloned();

        Ok(GetTransactionKernelResponse {
            kernel: transaction.map(|t| (&t.kernel).into()),
        })
    }

    async fn get_transaction_proof_call(
        &self,
        request: GetTransactionProofRequest,
    ) -> RpcResult<GetTransactionProofResponse> {
        let transaction = self
            .state
            .lock_guard()
            .await
            .mempool_or_legacy_pool_get(request.id)
            .cloned();

        Ok(GetTransactionProofResponse {
            proof: transaction.and_then(|t| match t.proof {
                // Proofs of witness-backed transactions shouldn't be exposed.
                TransactionProof::Witness(_) => None,
                other => Some(other.into()),
            }),
        })
    }
    async fn generate_address_call(
        &self,
        _request: GenerateAddressRequest,
    ) -> RpcResult<GenerateAddressResponse> {
        let network = self.state.cli().network;

        let mut wallet = Wallet::from(self.state.clone());

        let receiving_address = wallet
            .next_receiving_address(KeyType::Generation)
            .await
            .map_err(|e| {
                RpcError::Server(JsonError::Custom {
                    code: -32000,
                    message: format!("Failed to generate address: {}", e),
                    data: None,
                })
            })?;

        let address_string = receiving_address.to_bech32m(network).map_err(|e| {
            RpcError::Server(JsonError::Custom {
                code: -32000,
                message: format!("Failed to encode address: {}", e),
                data: None,
            })
        })?;

        Ok(GenerateAddressResponse {
            address: address_string,
        })
    }

    async fn count_sent_transactions_at_block_call(
        &self,
        request: CountSentTransactionsAtBlockRequest,
    ) -> RpcResult<CountSentTransactionsAtBlockResponse> {
        let state = self.state.lock_guard().await;

        let Some(digest) = request.block.as_digest(&state).await else {
            return Ok(CountSentTransactionsAtBlockResponse { count: 0 });
        };

        let count = state
            .wallet_state
            .count_sent_transactions_at_block(digest)
            .await;

        Ok(CountSentTransactionsAtBlockResponse { count })
    }

    async fn get_balance_call(&self, _request: GetBalanceRequest) -> RpcResult<GetBalanceResponse> {
        let state = self.state.lock_guard().await;
        let wallet_status = state.get_wallet_status_for_tip().await;

        let confirmed_available = wallet_status.available_confirmed(Timestamp::now());
        let legacy = wallet_status.legacy_confirmed();

        Ok(GetBalanceResponse {
            balance: confirmed_available.to_string(),
            legacy_balance: legacy.is_positive().then(|| legacy.to_string()),
        })
    }

    async fn history_call(&self, request: HistoryRequest) -> RpcResult<HistoryResponse> {
        let state = self.state.lock_guard().await;
        let network = self.state.cli().network;

        let query_lock_script_hash = request
            .receiving_address
            .as_ref()
            .and_then(|addr| ReceivingAddress::from_bech32m(addr, network).ok())
            .map(|addr| addr.lock_script_hash());

        let tip_digest = state.chain.light_state().hash();
        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;
        let num_leafs = aocl.num_leafs().await;
        let current_msa = state
            .chain
            .light_state()
            .mutator_set_accumulator_after()
            .expect("block from state must have mutator set after");

        let legacy_dctidh_locks = state.wallet_state.legacy_dctidh_lock_hashes();
        let monitored_utxos = state.wallet_state.wallet_db.monitored_utxos();
        let stream = monitored_utxos.stream_values().await;
        futures::pin_mut!(stream);

        let mut history_rows = Vec::new();

        // Encoding an address is expensive, and many rows can share one.
        let mut receiving_addresses: HashMap<Digest, Option<String>> = HashMap::new();

        while let Some(mutxo) = stream.next().await {
            let Some(msmp) = mutxo.membership_proof_ref_for_block(tip_digest) else {
                continue;
            };

            let leaf_index = mutxo.aocl_leaf_index;
            let lock_script_hash = mutxo.utxo.lock_script_hash();
            let (block_digest, timestamp, confirmed_height) = mutxo.confirmed_in_block;

            let utxo_digest = if leaf_index > 0 && leaf_index < num_leafs {
                Some(aocl.get_leaf_async(leaf_index).await)
            } else {
                None
            };

            let spent_height = mutxo.spent_in_block.and_then(|(_, _, h)| {
                let is_spent = !current_msa.verify(Tip5::hash(&mutxo.utxo), msmp);
                is_spent.then_some(h)
            });

            let matches = request.leaf_index.is_none_or(|q| leaf_index == q)
                && request.utxo_digest.is_none_or(|q| utxo_digest == Some(q))
                && query_lock_script_hash.is_none_or(|q| lock_script_hash == q)
                && request
                    .sender_randomness
                    .is_none_or(|q| msmp.sender_randomness == q)
                && request
                    .confirmed_height
                    .is_none_or(|q| confirmed_height == q)
                && request.spent_height.is_none_or(|q| spent_height == Some(q));

            if !matches {
                continue;
            }

            let receiving_address = receiving_addresses
                .entry(lock_script_hash)
                .or_insert_with(|| {
                    state
                        .wallet_state
                        .find_addressable_spending_key_for_lock_script_hash(lock_script_hash)
                        .and_then(|key| key.to_address().to_display_bech32m(network).ok())
                })
                .clone();

            history_rows.push(History {
                leaf_index,
                utxo_digest,
                sender_randomness: msmp.sender_randomness,
                digest: block_digest,
                confirmed_height,
                spent_height,
                timestamp,
                receiving_address,
                utxo: ApiUtxo::new(&mutxo.utxo),
                is_legacy: legacy_dctidh_locks.contains(&lock_script_hash),
            });
        }

        Ok(history_rows)
    }

    async fn sent_transaction_call(
        &self,
        request: SentTransactionRequest,
    ) -> RpcResult<SentTransactionResponse> {
        let state = self.state.lock_guard().await;

        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;
        let num_leafs = aocl.num_leafs().await;

        let matches_filter = |tx: &crate::state::wallet::sent_transaction::SentTransaction| {
            request
                .sender_randomness
                .is_none_or(|q| tx.tx_outputs.iter().any(|o| o.sender_randomness() == q))
                && request
                    .receiver_digest
                    .is_none_or(|q| tx.tx_outputs.iter().any(|o| o.receiver_digest() == q))
                && request.lock_script_hash.is_none_or(|q| {
                    tx.tx_outputs
                        .iter()
                        .any(|o| o.utxo().lock_script_hash() == q)
                })
                && request.utxo_digest.is_none_or(|q| {
                    tx.tx_outputs
                        .iter()
                        .any(|o| o.addition_record().canonical_commitment == q)
                })
                && request.timestamp.is_none_or(|q| tx.timestamp == q)
        };

        let limit = request.limit.unwrap_or(100).min(1000) as usize;
        let page = request.page.unwrap_or(1);
        let offset = ((page.saturating_sub(1)) * limit as u64) as usize;

        let send_txs_db = state.wallet_state.wallet_db.sent_transactions();
        let stream = send_txs_db.stream_values().await;
        futures::pin_mut!(stream);

        let mut sent_txs = Vec::new();
        let mut i = 0;

        while let Some(tx) = stream.next().await {
            if !matches_filter(&tx) {
                continue;
            }

            i += 1;

            if i <= offset {
                continue;
            }

            if i > offset + limit {
                break;
            }

            let tx_outputs: Vec<SentTxOutput> = tx
                .tx_outputs
                .iter()
                .map(|o| SentTxOutput {
                    utxo: ApiUtxo::new(&o.utxo()),
                    utxo_digest: o.addition_record().canonical_commitment,
                    sender_randomness: o.sender_randomness(),
                    receiver_digest: o.receiver_digest(),
                })
                .collect();

            let tx_inputs: Vec<SentTxInput> =
                futures::future::join_all(tx.tx_inputs.iter().map(|(leaf_index, utxo)| async {
                    let utxo_digest = if *leaf_index > 0 && *leaf_index < num_leafs {
                        Some(aocl.get_leaf_async(*leaf_index).await)
                    } else {
                        None
                    };
                    SentTxInput {
                        leaf_index: *leaf_index,
                        utxo_digest,
                        utxo: ApiUtxo::new(utxo),
                    }
                }))
                .await;

            sent_txs.push(SentTxToRespResponse {
                tx_inputs,
                tx_outputs,
                fee: tx.fee.to_string(),
                timestamp: tx.timestamp,
                tip_when_sent: tx.tip_when_sent,
            });
        }

        Ok(sent_txs)
    }

    async fn validate_amount_call(
        &self,
        request: ValidateAmountRequest,
    ) -> RpcResult<ValidateAmountResponse> {
        let amount = NativeCurrencyAmount::coins_from_str(&request.amount_string)
            .ok()
            .map(|amt| amt.to_string());

        Ok(ValidateAmountResponse { amount })
    }

    async fn validate_address_call(
        &self,
        request: ValidateAddressRequest,
    ) -> RpcResult<ValidateAddressResponse> {
        use crate::state::wallet::address::SubAddress;
        let network = self.state.cli().network;

        // A symmetric key also parses, but it is a secret, not an address.
        let parsed = ReceivingAddress::from_bech32m(&request.address_string, network)
            .ok()
            .filter(|address| !matches!(address, ReceivingAddress::Symmetric(_)))
            .filter(|address| address.validate_as_recipient().is_ok());

        match parsed {
            Some(addr) => {
                let address = addr.to_bech32m(network).ok();
                let address_type = Some(match &addr {
                    ReceivingAddress::Generation(_) => "generation".to_string(),
                    ReceivingAddress::Symmetric(_) => "symmetric".to_string(),
                    ReceivingAddress::GenerationSubAddr(_) => "generation_subaddress".to_string(),
                    ReceivingAddress::dCTIDH(_) => "dctidh".to_string(),
                    ReceivingAddress::dCTIDHSubAddr(_) => "dctidh_subaddress".to_string(),
                    ReceivingAddress::ViewingAddress(_) => "viewing_address".to_string(),
                });
                let receiver_identifier = Some(addr.receiver_identifier().value());

                // For subaddresses, include base_address and payment_id
                let (base_address, payment_id) = match &addr {
                    ReceivingAddress::GenerationSubAddr(subaddr) => {
                        let (base, pid) = subaddr.clone().split();
                        (base.to_bech32m(network).ok(), Some(pid.value()))
                    }
                    ReceivingAddress::dCTIDHSubAddr(subaddr) => {
                        let (base, pid) = subaddr.clone().split();
                        (base.to_bech32m(network).ok(), Some(pid.value()))
                    }
                    _ => (None, None),
                };

                Ok(ValidateAddressResponse {
                    address,
                    address_type,
                    receiver_identifier,
                    base_address,
                    payment_id,
                })
            }
            None => Ok(ValidateAddressResponse {
                address: None,
                address_type: None,
                receiver_identifier: None,
                base_address: None,
                payment_id: None,
            }),
        }
    }

    async fn send_tx_call(&self, request: SendTxRequest) -> RpcResult<SendTxResponse> {
        let Ok(valid_amount) = NativeCurrencyAmount::coins_from_str(&request.amount) else {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Invalid amount format".to_string(),
                data: None,
            }));
        };

        let Ok(valid_fee) = NativeCurrencyAmount::coins_from_str(&request.fee) else {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Invalid fee format".to_string(),
                data: None,
            }));
        };

        let network = self.state.cli().network;
        let Ok(to_address) = ReceivingAddress::from_bech32m(&request.to_address, network) else {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Invalid address format".to_string(),
                data: None,
            }));
        };

        // Debug logging to see what address type is being used
        tracing::info!(
            "send_tx: parsed address as {:?}, receiver_id: {}",
            match &to_address {
                ReceivingAddress::Generation(_) => "Generation",
                ReceivingAddress::Symmetric(_) => "Symmetric",
                ReceivingAddress::GenerationSubAddr(_) => "GenerationSubAddr",
                ReceivingAddress::dCTIDH(_) => "dCTIDH",
                ReceivingAddress::dCTIDHSubAddr(_) => "dCTIDHSubAddr",
                ReceivingAddress::ViewingAddress(_) => "ViewingAddress",
            },
            to_address.receiver_identifier()
        );

        let outputs: Vec<OutputFormat> = vec![OutputFormat::AddressAndAmountAndMedium(
            to_address,
            valid_amount,
            UtxoNotificationMedium::OnChain,
        )];

        let change_policy = ChangePolicy::RecoverToNextUnusedKey {
            key_type: KeyType::ViewingAddress,
            medium: UtxoNotificationMedium::OnChain,
        };

        let mut tx_sender = TransactionSender::from(self.state.clone());
        let resp = tx_sender
            .send(
                outputs,
                change_policy,
                valid_fee,
                Timestamp::now(),
                request.exclude_recent_blocks,
                request.max_inputs,
            )
            .await
            .map_err(|e| {
                RpcError::Server(JsonError::Custom {
                    code: -32000,
                    message: format!("Failed to send transaction: {}", e),
                    data: None,
                })
            })?;

        let timestamp = resp.details().timestamp;
        let tip_when_sent = self.state.lock_guard().await.chain.light_state().hash();

        let inputs: Vec<SendTxInput> = resp
            .details()
            .tx_inputs
            .iter()
            .map(|input| SendTxInput {
                leaf_index: input.mutator_set_mp().aocl_leaf_index,
                utxo_digest: input.addition_record().canonical_commitment,
                utxo: SendTxUtxo {
                    lock_script_hash: input.utxo.lock_script_hash(),
                    amount: input.utxo.get_native_currency_amount().to_string(),
                },
            })
            .collect();

        let outputs: Vec<SendTxOutput> = resp
            .details()
            .tx_outputs
            .iter()
            .map(|output| SendTxOutput {
                utxo: SendTxUtxo {
                    lock_script_hash: output.utxo().lock_script_hash(),
                    amount: output.utxo().get_native_currency_amount().to_string(),
                },
                utxo_digest: output.addition_record().canonical_commitment,
                sender_randomness: output.sender_randomness(),
                is_owned: output.is_owned(),
                is_change: output.is_change(),
            })
            .collect();

        Ok(SendTxResponse {
            timestamp,
            tip_when_sent,
            inputs,
            outputs,
        })
    }

    async fn unspent_utxos_call(
        &self,
        request: UnspentUtxosRequest,
    ) -> RpcResult<UnspentUtxosResponse> {
        use crate::api::tx_initiation::initiator::TransactionInitiator;

        let tx_initiator = TransactionInitiator::from(self.state.clone());
        let spendable_inputs = tx_initiator
            .spendable_inputs(Timestamp::now(), request.exclude_recent_blocks)
            .await;
        let legacy_dctidh_locks = self
            .state
            .lock_guard()
            .await
            .wallet_state
            .legacy_dctidh_lock_hashes();

        let utxos: Vec<UnspentUtxo> = spendable_inputs
            .iter()
            .map(|input| UnspentUtxo {
                leaf_index: input.mutator_set_mp().aocl_leaf_index,
                lock_script_hash: input.utxo.lock_script_hash(),
                amount: input.native_currency_amount().to_string(),
                is_legacy: legacy_dctidh_locks.contains(&input.utxo.lock_script_hash()),
            })
            .collect();

        Ok(utxos)
    }

    async fn generate_subaddress_call(
        &self,
        request: GenerateSubaddressRequest,
    ) -> RpcResult<GenerateSubaddressResponse> {
        use crate::state::wallet::address::generation_address::GenerationSubAddress;
        use tasm_lib::triton_vm::prelude::BFieldElement;

        let network = self.state.cli().network;
        let payment_id = request.payment_id;

        // payment_id must be non-zero for subaddresses
        if payment_id == 0 {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "payment_id must be non-zero for subaddresses; use base address for payment_id 0".to_string(),
                data: None,
            }));
        }

        let state = self.state.lock_guard().await;

        // Get the latest spending key of Generation type
        let current_counter = state.wallet_state.spending_key_counter(KeyType::Generation);
        let index = current_counter.checked_sub(1).ok_or_else(|| {
            RpcError::Server(JsonError::Custom {
                code: -32000,
                message: "No generation keys available".to_string(),
                data: None,
            })
        })?;
        let spending_key = state
            .wallet_state
            .nth_spending_key(KeyType::Generation, index);

        // Get the receiving address and create the subaddress
        let receiving_address = spending_key.to_address();
        match receiving_address {
            ReceivingAddress::Generation(gen_addr) => {
                let subaddress =
                    GenerationSubAddress::new(*gen_addr, BFieldElement::new(payment_id)).map_err(
                        |e| {
                            RpcError::Server(JsonError::Custom {
                                code: -32000,
                                message: e.to_string(),
                                data: None,
                            })
                        },
                    )?;

                let address = subaddress.to_bech32m(network).map_err(|e| {
                    RpcError::Server(JsonError::Custom {
                        code: -32000,
                        message: format!("Failed to encode subaddress: {}", e),
                        data: None,
                    })
                })?;

                let base_address = gen_addr.to_bech32m(network).map_err(|e| {
                    RpcError::Server(JsonError::Custom {
                        code: -32000,
                        message: format!("Failed to encode base address: {}", e),
                        data: None,
                    })
                })?;

                Ok(GenerateSubaddressResponse {
                    address,
                    payment_id,
                    base_address,
                })
            }
            _ => Err(RpcError::Server(JsonError::Custom {
                code: -32000,
                message: "Subaddresses are only supported for Generation addresses".to_string(),
                data: None,
            })),
        }
    }

    async fn nth_receiving_address_call(
        &self,
        request: NthReceivingAddressRequest,
    ) -> RpcResult<NthReceivingAddressResponse> {
        let network = self.state.cli().network;
        let key_type = KeyType::from(request.key_type);
        let index = request.index;

        // A symmetric key is a secret, not an address.
        if key_type == KeyType::Symmetric {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Symmetric keys have no receiving address".to_string(),
                data: None,
            }));
        }

        let mut wallet = Wallet::from(self.state.clone());

        let receiving_address = wallet
            .nth_receiving_address(key_type, index, request.record)
            .await
            .map_err(|e| {
                RpcError::Server(JsonError::Custom {
                    code: -32602,
                    message: e.to_string(),
                    data: None,
                })
            })?;
        let address = receiving_address.to_bech32m(network).map_err(|e| {
            RpcError::Server(JsonError::Custom {
                code: -32000,
                message: format!("Failed to encode address: {}", e),
                data: None,
            })
        })?;

        Ok(NthReceivingAddressResponse { address })
    }

    async fn address_index_call(
        &self,
        request: AddressIndexRequest,
    ) -> RpcResult<AddressIndexResponse> {
        let network = self.state.cli().network;

        // A symmetric key also parses, but it is a secret, not an address.
        let parsed = ReceivingAddress::from_bech32m(&request.address, network)
            .ok()
            .filter(|address| !matches!(address, ReceivingAddress::Symmetric(_)));
        let Some(address) = parsed else {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Invalid address format".to_string(),
                data: None,
            }));
        };

        let found = self
            .state
            .lock_guard()
            .await
            .wallet_state
            .find_derivation_index_for_address(&address);

        Ok(match found {
            Some((key_type, index)) => AddressIndexResponse {
                key_type: Some(key_type.into()),
                index: Some(index),
                payment_id: address.payment_id(),
            },
            None => AddressIndexResponse {
                key_type: None,
                index: None,
                payment_id: None,
            },
        })
    }

    async fn get_utxos_by_receiver_call(
        &self,
        request: GetUtxosByReceiverRequest,
    ) -> RpcResult<GetUtxosByReceiverResponse> {
        const MAX_BLOCK_RANGE: u64 = 10000;

        let from = u64::from(request.from_block_height);
        let to = u64::from(request.to_block_height);
        if to > from && (to - from) > MAX_BLOCK_RANGE {
            return Err(RpcError::BlockRangeExceedsLimit(MAX_BLOCK_RANGE));
        }

        let state = self.state.lock_guard().await;

        let indexer = state.utxo_indexer().ok_or(RpcError::UtxoIndexerDisabled)?;

        let utxos = indexer
            .get_utxos_in_range(
                &request.receiver_id_hash,
                request.from_block_height,
                request.to_block_height,
            )
            .await;

        Ok(GetUtxosByReceiverResponse {
            utxos: utxos.into_iter().map(RpcIndexedUtxo::from).collect(),
        })
    }

    async fn get_aocl_leaf_indices_call(
        &self,
        request: GetAoclLeafIndicesRequest,
    ) -> RpcResult<GetAoclLeafIndicesResponse> {
        let got = request.commitments.len();
        if got > MAX_AOCL_LEAF_COMMITMENTS {
            return Err(RpcError::TooManyCommitments {
                max: MAX_AOCL_LEAF_COMMITMENTS,
                got,
            });
        }
        let limit = request.limit.map_or(MAX_AOCL_LEAVES_PER_PAGE, |limit| {
            limit.clamp(1, MAX_AOCL_LEAVES_PER_PAGE)
        });
        let unique = request.commitments.iter().copied().unique().collect_vec();
        let indexed_leaves = {
            let state = self.state.lock_guard().await;
            let indexer = state.utxo_indexer().ok_or(RpcError::UtxoIndexerDisabled)?;
            indexer.get_aocl_leaves(&unique).await
        };

        // The index misses some forks' blocks: a leaf counts only if its block is canonical.
        // The lock is taken per block read, so a commitment with many leaves doesn't hold it.
        let mut digest_at_height = HashMap::new();
        let mut pages = HashMap::new();
        for (commitment, mut commitment_leaves) in unique.into_iter().zip(indexed_leaves) {
            commitment_leaves.sort_by_key(|leaf| leaf.aocl_leaf_index);
            let mut page = Vec::new();
            let mut next = None;
            for leaf in commitment_leaves.into_iter().filter(|leaf| {
                request
                    .after
                    .is_none_or(|after| leaf.aocl_leaf_index > after)
            }) {
                let height = u64::from(leaf.block_height);
                let canonical_digest = match digest_at_height.get(&height) {
                    Some(digest) => *digest,
                    None => {
                        let digest = self
                            .state
                            .lock_guard()
                            .await
                            .chain
                            .archival_state()
                            .archival_block_mmr
                            .ammr()
                            .try_get_leaf(height)
                            .await;
                        digest_at_height.insert(height, digest);
                        digest
                    }
                };
                if canonical_digest != Some(leaf.block_digest) {
                    continue;
                }
                if page.len() == limit {
                    next = page.last().map(|last: &AoclLeaf| last.aocl_leaf_index);
                    break;
                }
                page.push(leaf);
            }
            pages.insert(commitment, (page, next));
        }

        let (mut indices, mut leaves, mut next) = (Vec::new(), Vec::new(), Vec::new());
        for commitment in &request.commitments {
            let (page, page_next) = &pages[commitment];
            indices.push(AoclLeaf::latest_index(page));
            leaves.push(page.iter().copied().map(RpcAoclLeaf::from).collect());
            next.push(*page_next);
        }

        Ok(GetAoclLeafIndicesResponse {
            indices,
            leaves,
            next,
        })
    }

    async fn get_spent_status_call(
        &self,
        request: GetSpentStatusRequest,
    ) -> RpcResult<GetSpentStatusResponse> {
        let state = self.state.lock_guard().await;

        let indexer = state.utxo_indexer().ok_or(RpcError::UtxoIndexerDisabled)?;

        let spent_at_heights = indexer
            .get_spent_statuses(&request.absolute_index_set_hashes)
            .await;

        Ok(GetSpentStatusResponse { spent_at_heights })
    }

    async fn get_archival_mutator_set_call(
        &self,
        _: GetArchivalMutatorSetRequest,
    ) -> RpcResult<GetArchivalMutatorSetResponse> {
        let state = self.state.lock_guard().await;
        let archival_mutator_set = state.chain.archival_state().archival_mutator_set.ams();
        let accumulator = archival_mutator_set.accumulator().await;

        Ok(GetArchivalMutatorSetResponse {
            archival_mutator_set: (&accumulator).into(),
        })
    }

    async fn get_mutator_set_update_call(
        &self,
        request: GetMutatorSetUpdateRequest,
    ) -> RpcResult<GetMutatorSetUpdateResponse> {
        let state = self.state.lock_guard().await;
        let tip_height = state.chain.light_state().header().height;
        let next_block_consensus_rule_set = state.next_block_consensus_rule_set();
        let update = state
            .chain
            .archival_state()
            .old_mutator_set_and_mutator_set_update_to_tip(
                request.mutator_set_hash,
                SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE,
            )
            .await
            .map(|(old_mutator_set, update)| RpcMutatorSetUpdateToTip {
                old_mutator_set: (&old_mutator_set).into(),
                removals: update.removals.into_iter().map(Into::into).collect(),
                additions: update.additions.into_iter().map(Into::into).collect(),
                tip_height,
                next_block_consensus_rule_set,
            });

        Ok(GetMutatorSetUpdateResponse { update })
    }

    async fn network_overview_call(
        &self,
        _: NetworkOverviewRequest,
    ) -> RpcResult<NetworkOverviewResponse> {
        let network_overview = request_network_overview(self.state.libp2p_runs(), &self.to_main_tx)
            .await
            .map_err(|e| {
                RpcError::Server(JsonError::Custom {
                    code: -32000,
                    message: format!("Failed to report on the libp2p network stack: {e}"),
                    data: None,
                })
            })?;

        Ok(NetworkOverviewResponse { network_overview })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests {
    use std::collections::HashSet;

    use macro_rules_attr::apply;
    use tasm_lib::prelude::Digest;
    use tasm_lib::prelude::Tip5;

    use crate::api::export::Announcement;
    use crate::api::export::KeyType;
    use crate::api::export::NativeCurrencyAmount;
    use crate::api::export::Network;
    use crate::api::export::OutputFormat;
    use crate::api::export::Timestamp;
    use crate::api::export::TxProvingCapability;
    use crate::application::config::cli_args;
    use crate::application::json_rpc::core::api::rpc::RpcApi;
    use crate::application::json_rpc::core::api::rpc::RpcError;
    use crate::application::json_rpc::core::model::common::RpcBlockSelector;
    use crate::application::json_rpc::core::model::message::GetUtxoDigestRequest;
    use crate::application::json_rpc::core::model::mining::template::RpcBlockTemplate;
    use crate::application::json_rpc::server::rpc::RpcServer;
    use crate::protocol::consensus::block::block_height::BlockHeight;
    use crate::protocol::consensus::consensus_rule_set::ConsensusRuleSet;
    use crate::protocol::consensus::transaction::Transaction;
    use crate::protocol::consensus::transaction::TransactionProof;
    use crate::state::mempool::mempool_event::AddReason;
    use crate::state::mempool::upgrade_priority::UpgradePriority;
    use crate::state::mining::block_proposal::BlockProposal;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::state::wallet::wallet_entropy::WalletEntropy;
    use crate::tests::shared::blocks::fake_valid_deterministic_successor;
    use crate::tests::shared::blocks::invalid_block_with_transaction;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared::mock_tx::testrunning::make_plenty_mock_transaction_supported_by_primitive_witness;
    use crate::tests::shared::strategies::txkernel;
    use crate::tests::shared_tokio_runtime;
    use crate::Block;

    pub async fn test_rpc_server() -> RpcServer {
        test_rpc_server_on(Network::Main).await
    }

    pub async fn test_rpc_server_on(network: Network) -> RpcServer {
        let mut cli = cli_args::Args::default_with_network(network);
        cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::new_random(), cli).await;

        RpcServer::new(global_state_lock, None)
    }

    #[apply(shared_tokio_runtime)]
    async fn validate_address_refuses_symmetric_keys() {
        use crate::application::json_rpc::core::model::message::ValidateAddressRequest;
        use crate::state::wallet::address::generation_address::GenerationReceivingAddress;
        use crate::state::wallet::address::symmetric_key::SymmetricKey;
        use crate::state::wallet::address::ReceivingAddress;

        let rpc_server = test_rpc_server().await;
        let validate = |address_string: String| {
            rpc_server.validate_address(ValidateAddressRequest { address_string })
        };

        let generation =
            ReceivingAddress::from(GenerationReceivingAddress::derive_from_seed(rand::random()));
        let generation = generation.to_bech32m(Network::Main).unwrap();
        let generation_response = validate(generation.clone()).await.unwrap();
        assert_eq!(Some(generation), generation_response.address);

        let symmetric = ReceivingAddress::from(SymmetricKey::from_seed(rand::random()));
        let symmetric_response = validate(symmetric.to_bech32m(Network::Main).unwrap())
            .await
            .unwrap();
        assert_eq!(None, symmetric_response.address);
        assert_eq!(None, symmetric_response.address_type);
    }

    #[apply(shared_tokio_runtime)]
    async fn nth_receiving_address_looks_up_or_records() {
        use std::sync::Arc;

        use serde_json::json;

        use crate::application::json_rpc::core::api::ops::Namespace;
        use crate::application::json_rpc::core::api::ops::RpcMethods;
        use crate::application::json_rpc::core::model::json::JsonError;
        use crate::application::json_rpc::core::model::message::AddressIndexRequest;
        use crate::application::json_rpc::core::model::message::NthReceivingAddressRequest;
        use crate::application::json_rpc::core::model::message::RpcKeyType;

        let rpc_server = test_rpc_server().await;
        let mut global_state_lock = rpc_server.state.clone();
        let key_counter = |key_type: KeyType| {
            let state = rpc_server.state.clone();
            async move {
                state
                    .lock_guard()
                    .await
                    .wallet_state
                    .spending_key_counter(key_type)
            }
        };
        let router = RpcMethods::new_router(
            Arc::new(rpc_server.clone()),
            HashSet::from([Namespace::Wallet]),
        );

        // Called by its method name. The key type defaults to generation, and
        // nothing is recorded by default.
        let generated = rpc_server.generate_address().await.unwrap().address;
        let generation_key_counter = key_counter(KeyType::Generation).await;
        let dispatched = router
            .dispatch(
                "wallet_nthReceivingAddress",
                json!({"index": generation_key_counter - 1}),
            )
            .await
            .unwrap();
        assert_eq!(json!({"address": generated}), dispatched);
        router
            .dispatch(
                "wallet_nthReceivingAddress",
                json!({"index": generation_key_counter + 5}),
            )
            .await
            .unwrap();
        assert_eq!(
            generation_key_counter,
            key_counter(KeyType::Generation).await
        );

        for key_type in [
            RpcKeyType::Generation,
            RpcKeyType::Dctidh,
            RpcKeyType::ViewingAddress,
        ] {
            let wallet_key_type = KeyType::from(key_type);
            let nth_address = |index: u64, record: bool| {
                rpc_server.nth_receiving_address(NthReceivingAddressRequest {
                    key_type,
                    index,
                    record,
                })
            };
            let index_of = |address: String| async {
                let response = rpc_server
                    .address_index(AddressIndexRequest { address })
                    .await
                    .unwrap();
                response.index
            };

            // An address that the wallet has handed out.
            let handed_out_index = key_counter(wallet_key_type).await;
            let handed_out = global_state_lock
                .lock_guard_mut()
                .await
                .wallet_state
                .next_unused_spending_key(wallet_key_type)
                .await
                .to_address()
                .to_bech32m(Network::Main)
                .unwrap();
            let counter = key_counter(wallet_key_type).await;
            assert_eq!(handed_out_index + 1, counter);
            for record in [false, true] {
                let response = nth_address(handed_out_index, record).await.unwrap();
                assert_eq!(handed_out, response.address, "{wallet_key_type}");
            }
            assert_eq!(counter, key_counter(wallet_key_type).await);

            // Looking up an address beyond the counter records nothing.
            let last_index = counter + 3;
            let expected = rpc_server
                .state
                .lock_guard()
                .await
                .wallet_state
                .nth_spending_key(wallet_key_type, last_index)
                .to_address()
                .to_bech32m(Network::Main)
                .unwrap();
            let looked_up = nth_address(last_index, false).await.unwrap().address;
            assert_eq!(expected, looked_up);
            nth_address(u64::MAX, false).await.unwrap();
            assert_eq!(counter, key_counter(wallet_key_type).await);
            assert_eq!(None, index_of(looked_up).await);

            // Recording it raises the counter to just beyond its index, which
            // makes all addresses up to it the wallet's own.
            let recorded = nth_address(last_index, true).await.unwrap().address;
            assert_eq!(expected, recorded);
            assert_eq!(last_index + 1, key_counter(wallet_key_type).await);
            for index in counter..=last_index {
                let address = nth_address(index, false).await.unwrap().address;
                assert_eq!(Some(index), index_of(address).await);
            }

            // Too many keys to record at once.
            let result = nth_address(u64::MAX, true).await;
            let Err(RpcError::Server(JsonError::Custom { code, message, .. })) = result else {
                panic!("{wallet_key_type} key must be refused, got {result:?}");
            };
            assert_eq!(-32602, code);
            assert!(message.contains("Cannot record"), "{message}");
            assert_eq!(last_index + 1, key_counter(wallet_key_type).await);
        }

        // A symmetric key is a secret, not an address.
        global_state_lock
            .lock_guard_mut()
            .await
            .wallet_state
            .next_unused_spending_key(KeyType::Symmetric)
            .await;
        for record in [false, true] {
            let result = rpc_server
                .nth_receiving_address(NthReceivingAddressRequest {
                    key_type: RpcKeyType::Symmetric,
                    index: 0,
                    record,
                })
                .await;
            let Err(RpcError::Server(JsonError::Custom { code, .. })) = result else {
                panic!("symmetric keys must be refused, got {result:?}");
            };
            assert_eq!(-32602, code);
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn address_index_is_the_index_that_nth_receiving_address_takes() {
        use std::sync::Arc;

        use serde_json::json;

        use crate::application::json_rpc::core::api::ops::Namespace;
        use crate::application::json_rpc::core::api::ops::RpcMethods;
        use crate::application::json_rpc::core::model::json::JsonError;
        use crate::application::json_rpc::core::model::message::AddressIndexRequest;
        use crate::application::json_rpc::core::model::message::AddressIndexResponse;
        use crate::application::json_rpc::core::model::message::NthReceivingAddressRequest;
        use crate::application::json_rpc::core::model::message::RpcKeyType;
        use crate::state::wallet::address::generation_address::GenerationReceivingAddress;
        use crate::state::wallet::address::symmetric_key::SymmetricKey;
        use crate::state::wallet::address::ReceivingAddress;

        let rpc_server = test_rpc_server().await;
        let mut global_state_lock = rpc_server.state.clone();
        let router = RpcMethods::new_router(
            Arc::new(rpc_server.clone()),
            HashSet::from([Namespace::Wallet]),
        );
        let not_found = AddressIndexResponse {
            key_type: None,
            index: None,
            payment_id: None,
        };

        for key_type in [
            RpcKeyType::Generation,
            RpcKeyType::Dctidh,
            RpcKeyType::ViewingAddress,
        ] {
            let wallet_key_type = KeyType::from(key_type);
            for _ in 0..2 {
                global_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .next_unused_spending_key(wallet_key_type)
                    .await;
            }
            let counter = rpc_server
                .state
                .lock_guard()
                .await
                .wallet_state
                .spending_key_counter(wallet_key_type);

            for index in 0..counter {
                let address = rpc_server
                    .nth_receiving_address(NthReceivingAddressRequest {
                        key_type,
                        index,
                        record: false,
                    })
                    .await
                    .unwrap()
                    .address;
                let found = rpc_server
                    .address_index(AddressIndexRequest { address })
                    .await
                    .unwrap();
                let expected = AddressIndexResponse {
                    key_type: Some(key_type),
                    index: Some(index),
                    payment_id: None,
                };
                assert_eq!(expected, found, "{wallet_key_type} key {index}");
            }

            // Not generated by this wallet.
            let not_generated = rpc_server
                .state
                .lock_guard()
                .await
                .wallet_state
                .nth_spending_key(wallet_key_type, counter)
                .to_address()
                .to_bech32m(Network::Main)
                .unwrap();
            let response = rpc_server
                .address_index(AddressIndexRequest {
                    address: not_generated,
                })
                .await
                .unwrap();
            assert_eq!(not_found, response, "{wallet_key_type} key {counter}");
        }

        // Called by its method name, with a subaddress: the derivation index
        // is that of the base address.
        let subaddress = rpc_server.generate_subaddress(42).await.unwrap();
        let base_address_index = rpc_server
            .address_index(AddressIndexRequest {
                address: subaddress.base_address,
            })
            .await
            .unwrap()
            .index
            .unwrap();
        let dispatched = router
            .dispatch(
                "wallet_addressIndex",
                json!({"address": subaddress.address}),
            )
            .await
            .unwrap();
        assert_eq!(
            json!({"keyType": "generation", "index": base_address_index, "paymentId": 42}),
            dispatched
        );

        // Another wallet's address.
        let foreign =
            ReceivingAddress::from(GenerationReceivingAddress::derive_from_seed(rand::random()))
                .to_bech32m(Network::Main)
                .unwrap();
        let dispatched_foreign = router
            .dispatch("wallet_addressIndex", json!({"address": foreign}))
            .await
            .unwrap();
        assert_eq!(json!({"keyType": null, "index": null}), dispatched_foreign);

        // Not an address. A symmetric key is a secret, not an address.
        let symmetric = ReceivingAddress::from(SymmetricKey::from_seed(rand::random()))
            .to_bech32m(Network::Main)
            .unwrap();
        for not_an_address in ["not an address".to_string(), symmetric] {
            let result = rpc_server
                .address_index(AddressIndexRequest {
                    address: not_an_address,
                })
                .await;
            let Err(RpcError::Server(JsonError::Custom { code, message, .. })) = result else {
                panic!("must be refused, got {result:?}");
            };
            assert_eq!(-32602, code);
            assert_eq!("Invalid address format", message);
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn send_tx_sends_change_to_the_next_unused_viewing_address_key() {
        use itertools::Itertools;
        use serde_json::json;

        use crate::application::json_rpc::core::model::message::SendTxRequest;
        use crate::state::wallet::address::generation_address::GenerationReceivingAddress;
        use crate::state::wallet::address::ReceivingAddress;
        use crate::tests::shared::blocks::make_mock_block;

        let network = Network::Main;
        let to_address =
            ReceivingAddress::from(GenerationReceivingAddress::derive_from_seed(rand::random()))
                .to_bech32m(network)
                .unwrap();
        let counted_key_types = [
            KeyType::Generation,
            KeyType::Symmetric,
            KeyType::ViewingAddress,
        ];

        // A wallet holding the composer reward of block 1.
        let wallet = WalletEntropy::new_random();
        let mut cli = cli_args::Args::default_with_network(network);
        cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        let mut global_state_lock = mock_genesis_global_state(2, wallet.clone(), cli).await;
        let (block1, composer_expected_utxos) = make_mock_block(
            &Block::genesis(network),
            None,
            wallet.nth_generation_spending_key(0),
            Default::default(),
            network,
        )
        .await;
        global_state_lock
            .set_new_self_composed_tip(block1, composer_expected_utxos)
            .await
            .unwrap();
        let rpc_server = RpcServer::new(global_state_lock, None);

        let request: SendTxRequest = serde_json::from_value(json!({
            "amount": "1",
            "fee": "0.1",
            "toAddress": to_address,
        }))
        .unwrap();

        let counters = || async {
            let state = rpc_server.state.lock_guard().await;
            counted_key_types.map(|key_type| state.wallet_state.spending_key_counter(key_type))
        };
        let counters_before = counters().await;
        let response = rpc_server.send_tx(request).await.unwrap();
        let counters_after = counters().await;

        let viewing_key_counter_before = counters_before[2];
        let change_key = rpc_server
            .state
            .lock_guard()
            .await
            .wallet_state
            .nth_spending_key(KeyType::ViewingAddress, viewing_key_counter_before);

        let change_outputs = response
            .outputs
            .iter()
            .filter(|output| output.is_change)
            .collect_vec();
        assert_eq!(1, change_outputs.len());
        assert_eq!(
            change_key.lock_script_hash(),
            change_outputs[0].utxo.lock_script_hash,
            "change must go to viewing address key {viewing_key_counter_before}"
        );

        // Only a viewing address key is consumed.
        for (key_type, (before, after)) in counted_key_types
            .into_iter()
            .zip(counters_before.into_iter().zip(counters_after))
        {
            let consumed = key_type == KeyType::ViewingAddress;
            assert_eq!(before + u64::from(consumed), after, "{key_type} counter");
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn network_is_consistent() {
        let rpc_server = test_rpc_server().await;
        assert_eq!("main", rpc_server.network().await.unwrap().network);
    }

    #[apply(shared_tokio_runtime)]
    async fn height_is_correct() {
        let rpc_server = test_rpc_server().await;
        assert_eq!(
            BlockHeight::genesis(),
            rpc_server.height().await.unwrap().height
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn network_overview_is_none_without_libp2p() {
        let cli = cli_args::Args {
            disable_libp2p: true,
            ..cli_args::Args::default_with_network(Network::Main)
        };
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::new_random(), cli).await;
        let rpc_server = RpcServer::new(global_state_lock, None);

        assert!(rpc_server
            .network_overview()
            .await
            .unwrap()
            .network_overview
            .is_none());
    }

    #[cfg(feature = "libp2p")]
    #[apply(shared_tokio_runtime)]
    async fn network_overview_is_the_answer_of_the_main_loop() {
        use crate::application::loops::channel::RPCServerToMain;
        use crate::application::rpc::server::network_overview_data::NetworkOverviewData;

        let mut rpc_server = test_rpc_server().await;
        let (to_main_tx, mut to_main_rx) = tokio::sync::mpsc::channel(1);
        rpc_server.to_main_tx = to_main_tx;
        let network_overview = NetworkOverviewData {
            nat_status: "public(/ip4/198.51.100.7/udp/9901/quic-v1)".to_string(),
            reachability_state: "public: /ip4/198.51.100.7/udp/9901/quic-v1".to_string(),
            external_addresses: vec!["/ip4/198.51.100.7/udp/9901/quic-v1".to_string()],
            connection_count: 4,
            connection_limit: 10,
            num_active_relays: 0,
            peer_id: "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN".to_string(),
            address_book_size: 7,
            num_banned_peers: 0,
        };

        let answer = network_overview.clone();
        tokio::spawn(async move {
            if let Some(RPCServerToMain::GetNetworkOverview(reply)) = to_main_rx.recv().await {
                let _ = reply.send(answer);
            }
        });

        assert_eq!(
            Some(network_overview),
            rpc_server
                .network_overview()
                .await
                .unwrap()
                .network_overview
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn network_overview_is_in_networking_namespace_only() {
        use std::sync::Arc;

        use serde_json::json;

        use crate::application::json_rpc::core::api::ops::Namespace;
        use crate::application::json_rpc::core::api::ops::RpcMethods;
        use crate::application::json_rpc::core::model::json::JsonError;

        const METHOD: &str = "networking_networkOverview";

        let default_namespaces = HashSet::from([Namespace::Node, Namespace::Chain]);
        let default_router =
            RpcMethods::new_router(Arc::new(test_rpc_server().await), default_namespaces);
        assert!(matches!(
            default_router.dispatch(METHOD, json!([])).await,
            Err(JsonError::MethodNotFound)
        ));

        let networking_router = RpcMethods::new_router(
            Arc::new(test_rpc_server().await),
            HashSet::from([Namespace::Networking]),
        );
        assert!(networking_router.dispatch(METHOD, json!([])).await.is_ok());
    }

    #[apply(shared_tokio_runtime)]
    async fn restore_membership_proof_rejects_too_many_index_sets() {
        use crate::application::json_rpc::core::api::rpc::MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS;
        use crate::util_types::mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
        use crate::util_types::mutator_set::shared::NUM_TRIALS;

        let absolute_index_set = AbsoluteIndexSet::new([0_u128; NUM_TRIALS as usize]);
        let got = MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS + 1;

        for unrestricted in [false, true] {
            let mut rpc_server = test_rpc_server().await;
            rpc_server.unrestricted = unrestricted;

            let err = rpc_server
                .restore_membership_proof(vec![absolute_index_set; got])
                .await
                .unwrap_err();

            assert_eq!(
                RpcError::TooManyAbsoluteIndexSets {
                    max: MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS,
                    got
                },
                err
            );
        }
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn tip_calls_are_consistent(
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
        tx_block1: crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        let digest = rpc_server.tip_digest().await.unwrap().digest;
        assert_eq!(block1.hash(), digest);

        let block = rpc_server.tip().await.unwrap().block;
        let proof = rpc_server.tip_proof().await.unwrap().proof;
        assert_eq!(block.proof, proof);

        let kernel = rpc_server.tip_kernel().await.unwrap().kernel;
        let header = rpc_server.tip_header().await.unwrap().header;
        assert_eq!(kernel.header, header);

        let body = rpc_server.tip_body().await.unwrap().body;
        let transaction_kernel = rpc_server.tip_transaction_kernel().await.unwrap().kernel;
        assert_eq!(body.transaction_kernel, transaction_kernel);

        let announcements = rpc_server.tip_announcements().await.unwrap().announcements;
        assert_eq!(transaction_kernel.announcements, announcements);
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn get_block_calls_are_consistent(
        #[strategy(0usize..8)] _num_announcements: usize,
        #[strategy(txkernel::with_lengths(0, 2, #_num_announcements, true))]
    tx_block1: crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        for height in [BlockHeight::genesis(), BlockHeight::genesis().next()] {
            let height_selector = RpcBlockSelector::Height(height);
            let digest = rpc_server
                .get_block_digest(height_selector)
                .await
                .unwrap()
                .digest
                .expect("digest should be available");
            let selector = RpcBlockSelector::Digest(digest);

            let block = rpc_server
                .get_block(selector)
                .await
                .unwrap()
                .block
                .expect("block should exist");
            let proof = rpc_server
                .get_block_proof(selector)
                .await
                .unwrap()
                .proof
                .expect("proof should exist");
            assert_eq!(block.proof, proof);

            let kernel = rpc_server
                .get_block_kernel(selector)
                .await
                .unwrap()
                .kernel
                .expect("kernel should exist");
            let header = rpc_server
                .get_block_header(selector)
                .await
                .unwrap()
                .header
                .expect("header should exist");
            assert_eq!(kernel.header, header);
            assert_eq!(header.height, height);

            let body = rpc_server
                .get_block_body(selector)
                .await
                .unwrap()
                .body
                .expect("body should exist");
            let transaction_kernel = rpc_server
                .get_block_transaction_kernel(selector)
                .await
                .unwrap()
                .kernel
                .expect("transaction kernel should exist");
            assert_eq!(body.transaction_kernel, transaction_kernel);

            let announcements = rpc_server
                .get_block_announcements(selector)
                .await
                .unwrap()
                .announcements
                .expect("announcements should exist");
            assert_eq!(transaction_kernel.announcements, announcements);
        }
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn get_block_digests_returns_competing_blocks(
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
    tx_block1: crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel,
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
    tx_block2: crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let tx_block2 = Transaction {
            kernel: tx_block2,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        let block2 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block2);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();
        rpc_server.state.set_new_tip(block2.clone()).await.unwrap();

        let digests = rpc_server
            .get_block_digests(BlockHeight::genesis().next().into())
            .await
            .unwrap()
            .digests;

        let expected: HashSet<_> = [block1.hash(), block2.hash()].into();
        let actual: HashSet<_> = digests.into_iter().collect();

        assert_eq!(expected, actual);
    }

    fn block_with(
        previous: &Block,
        inputs: Vec<crate::util_types::mutator_set::removal_record::RemovalRecord>,
        outputs: Vec<crate::util_types::mutator_set::addition_record::AdditionRecord>,
    ) -> Block {
        use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernelProxy;

        let kernel = TransactionKernelProxy {
            inputs,
            outputs,
            announcements: vec![],
            fee: NativeCurrencyAmount::coins(0),
            coinbase: None,
            timestamp: previous.header().timestamp,
            mutator_set_hash: previous.mutator_set_accumulator_after().unwrap().hash(),
            merge_bit: false,
        }
        .into_kernel();
        let transaction = Transaction {
            kernel,
            proof: TransactionProof::invalid(),
        };
        invalid_block_with_transaction(previous, transaction)
    }

    struct NewUtxo {
        item: Digest,
        sender_randomness: Digest,
        receiver_preimage: Digest,
    }

    impl NewUtxo {
        fn random() -> Self {
            Self {
                item: rand::random(),
                sender_randomness: rand::random(),
                receiver_preimage: rand::random(),
            }
        }

        fn addition_record(
            &self,
        ) -> crate::util_types::mutator_set::addition_record::AdditionRecord {
            crate::util_types::mutator_set::commit(
                self.item,
                self.sender_randomness,
                self.receiver_preimage.hash(),
            )
        }

        async fn removal_at_tip(
            &self,
            rpc_server: &RpcServer,
        ) -> crate::util_types::mutator_set::removal_record::RemovalRecord {
            use tasm_lib::twenty_first::util_types::mmr::mmr_trait::Mmr;

            let state = rpc_server.state.lock_guard().await;
            let archival = state.chain.archival_state();
            let num_leafs = state
                .chain
                .light_state()
                .mutator_set_accumulator_after()
                .unwrap()
                .aocl
                .num_leafs();
            let (leaf, _, _) = archival
                .find_utxo_leaf_index(self.addition_record().canonical_commitment, 0, num_leafs)
                .await
                .unwrap();
            let ams = archival.archival_mutator_set.ams();
            let proof = ams
                .restore_membership_proof(
                    self.item,
                    self.sender_randomness,
                    self.receiver_preimage,
                    leaf,
                )
                .await
                .unwrap();
            ams.drop(self.item, &proof).await
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn mutator_set_update_brings_an_old_mutator_set_to_the_tip() {
        use crate::protocol::consensus::block::mutator_set_update::MutatorSetUpdate;
        use crate::util_types::mutator_set::mutator_set_accumulator::MutatorSetAccumulator;

        let network = Network::Main;
        let mut rpc_server = test_rpc_server_on(network).await;
        let genesis = Block::genesis(network);

        // block 1 creates a UTXO that block 2 spends, so the update has removals
        let utxo = NewUtxo::random();
        let block1 = block_with(&genesis, vec![], vec![utxo.addition_record()]);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();
        let spent = utxo.removal_at_tip(&rpc_server).await;
        let block2 = block_with(&block1, vec![spent], vec![]);
        rpc_server.state.set_new_tip(block2.clone()).await.unwrap();

        let genesis_msa = genesis.mutator_set_accumulator_after().unwrap();
        let update = rpc_server
            .get_mutator_set_update(genesis_msa.hash())
            .await
            .unwrap()
            .update
            .unwrap();
        assert_eq!(block2.header().height, update.tip_height);
        assert_eq!(
            rpc_server
                .state
                .lock_guard()
                .await
                .next_block_consensus_rule_set(),
            update.next_block_consensus_rule_set
        );
        let (mut msa, update): (MutatorSetAccumulator, MutatorSetUpdate) = update.into();
        assert_eq!(genesis_msa.hash(), msa.hash());
        assert_eq!(1, update.removals.len());
        update.check_applies_to(&msa).unwrap();
        update.apply_to_accumulator(&mut msa).unwrap();
        assert_eq!(
            block2.mutator_set_accumulator_after().unwrap().hash(),
            msa.hash()
        );

        let unknown = rpc_server.get_mutator_set_update(Digest::default()).await;
        assert!(unknown.unwrap().update.is_none());
    }

    #[apply(shared_tokio_runtime)]
    async fn mutator_set_update_with_inactive_chunks_applies() {
        use crate::protocol::consensus::block::mutator_set_update::MutatorSetUpdate;
        use crate::util_types::mutator_set::addition_record::AdditionRecord;
        use crate::util_types::mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
        use crate::util_types::mutator_set::shared::BATCH_SIZE;
        use crate::util_types::mutator_set::shared::CHUNK_SIZE;
        use crate::util_types::mutator_set::shared::WINDOW_SIZE;

        let network = Network::Main;
        let mut rpc_server = test_rpc_server_on(network).await;
        let utxo = NewUtxo::random();
        let block1 = block_with(
            &Block::genesis(network),
            vec![],
            vec![utxo.addition_record()],
        );
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        // slides the window past every index of the UTXO, so spending it needs chunk entries
        let filler = (0..BATCH_SIZE * (WINDOW_SIZE / CHUNK_SIZE + 1))
            .map(|_| AdditionRecord::new(rand::random()))
            .collect();
        let block2 = block_with(&block1, vec![], filler);
        rpc_server.state.set_new_tip(block2.clone()).await.unwrap();
        let spent = utxo.removal_at_tip(&rpc_server).await;
        let block3 = block_with(&block2, vec![spent], vec![]);
        rpc_server.state.set_new_tip(block3.clone()).await.unwrap();

        let block2_msa_hash = block2.mutator_set_accumulator_after().unwrap().hash();
        let update = rpc_server
            .get_mutator_set_update(block2_msa_hash)
            .await
            .unwrap()
            .update
            .unwrap();
        let (mut msa, update): (MutatorSetAccumulator, MutatorSetUpdate) = update.into();
        assert!(!update.removals[0]
            .target_chunks
            .all_chunk_indices()
            .is_empty());
        update.check_applies_to(&msa).unwrap();
        update.apply_to_accumulator(&mut msa).unwrap();
        assert_eq!(
            block3.mutator_set_accumulator_after().unwrap().hash(),
            msa.hash()
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn mutator_set_update_reaches_back_100_blocks() {
        use crate::application::loops::main_loop::proof_upgrader::SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE;
        use crate::tests::shared::blocks::invalid_empty_block;

        let network = Network::Main;
        let mut rpc_server = test_rpc_server_on(network).await;
        let genesis = Block::genesis(network);
        let mut blocks = vec![genesis.clone()];
        for _ in 0..=SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE {
            let block = invalid_empty_block(blocks.last().unwrap(), network);
            rpc_server.state.set_new_tip(block.clone()).await.unwrap();
            blocks.push(block);
        }

        let update_from = |block: &Block| {
            let hash = block.mutator_set_accumulator_after().unwrap().hash();
            let rpc_server = &rpc_server;
            async move {
                rpc_server
                    .get_mutator_set_update(hash)
                    .await
                    .unwrap()
                    .update
            }
        };
        assert!(update_from(&genesis).await.is_none());
        assert!(update_from(&blocks[1]).await.is_some());
    }

    #[apply(shared_tokio_runtime)]
    async fn mutator_set_update_round_trips_through_the_json_router() {
        use std::sync::Arc;

        use crate::application::json_rpc::core::api::ops::Namespace;
        use crate::application::json_rpc::core::api::ops::RpcMethods;
        use crate::application::json_rpc::core::model::message::GetMutatorSetUpdateRequest;
        use crate::application::json_rpc::core::model::message::GetMutatorSetUpdateResponse;
        use crate::protocol::consensus::block::mutator_set_update::MutatorSetUpdate;
        use crate::tests::shared::blocks::invalid_empty_block;
        use crate::util_types::mutator_set::mutator_set_accumulator::MutatorSetAccumulator;

        let network = Network::Main;
        let mut rpc_server = test_rpc_server_on(network).await;
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        rpc_server.state.set_new_tip(block1).await.unwrap();
        let genesis_hash = genesis.mutator_set_accumulator_after().unwrap().hash();
        let direct = rpc_server
            .get_mutator_set_update(genesis_hash)
            .await
            .unwrap()
            .update
            .unwrap();
        let router =
            RpcMethods::new_router(Arc::new(rpc_server), HashSet::from([Namespace::Archival]));
        let call = |mutator_set_hash| {
            let params = serde_json::to_value(GetMutatorSetUpdateRequest { mutator_set_hash });
            let router = &router;
            async move {
                router
                    .dispatch("archival_getMutatorSetUpdate", params.unwrap())
                    .await
                    .unwrap()
            }
        };

        let params = serde_json::to_value(GetMutatorSetUpdateRequest {
            mutator_set_hash: genesis_hash,
        })
        .unwrap();
        assert_eq!(1, params.as_array().unwrap().len());
        let json = call(genesis_hash).await;
        assert_eq!(
            serde_json::to_value(direct.tip_height).unwrap(),
            json["update"]["tipHeight"]
        );
        assert_eq!(
            serde_json::to_value(direct.next_block_consensus_rule_set).unwrap(),
            json["update"]["nextBlockConsensusRuleSet"]
        );
        let response: GetMutatorSetUpdateResponse = serde_json::from_value(json).unwrap();
        let update = response.update.unwrap();
        assert_eq!(direct.removals, update.removals);
        assert_eq!(direct.additions, update.additions);
        assert_eq!(direct.tip_height, update.tip_height);
        assert_eq!(
            direct.next_block_consensus_rule_set,
            update.next_block_consensus_rule_set
        );
        let (old_mutator_set, _): (MutatorSetAccumulator, MutatorSetUpdate) = update.into();
        assert_eq!(genesis_hash, old_mutator_set.hash());

        assert_eq!(
            serde_json::json!({ "update": null }),
            call(Digest::default()).await
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn is_block_canonical_consistency() {
        let rpc_server = test_rpc_server().await;

        // Test genesis block is canonical
        let genesis_digest = rpc_server.tip_digest().await.unwrap().digest;
        let is_genesis_canonical = rpc_server
            .is_block_canonical(genesis_digest)
            .await
            .unwrap()
            .canonical;
        assert!(is_genesis_canonical, "Genesis block should be canonical");

        // Test non-existent block is not canonical
        let fake_digest = Digest::default();
        let is_fake_canonical = rpc_server
            .is_block_canonical(fake_digest)
            .await
            .unwrap()
            .canonical;
        assert!(
            !is_fake_canonical,
            "Non-existent block should not be canonical"
        );
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn utxo_calls_are_consistent(
        #[strategy(0usize..8)] _num_outputs: usize,
        #[strategy(txkernel::with_lengths(0usize, #_num_outputs, 0usize, true))]
        transaction_kernel: crate::protocol::consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        // Before new block check size of aocl leaves so we can know exact index of new outputs
        let num_aocl_leaves = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .archival_mutator_set
            .ams()
            .aocl
            .num_leafs()
            .await;

        let transaction = Transaction {
            kernel: transaction_kernel,
            proof: TransactionProof::invalid(),
        };
        let block = invalid_block_with_transaction(&Block::genesis(Network::Main), transaction);
        rpc_server.state.set_new_tip(block.clone()).await.unwrap();

        for (i, output) in block.body().transaction_kernel().outputs.iter().enumerate() {
            let utxo_index = num_aocl_leaves + i as u64;
            let digest_entry = rpc_server
                .get_utxo_digest_call(GetUtxoDigestRequest {
                    leaf_index: utxo_index,
                })
                .await
                .expect("failed to get utxo digest");

            let digest = digest_entry.digest.expect("missing digest for utxo output");

            assert_eq!(
                output.canonical_commitment, digest,
                "canonical commitment mismatch for utxo at index {utxo_index}"
            );

            // Check origin of UTXO
            let origin_response = rpc_server
                .find_utxo_origin((*output).into(), None)
                .await
                .expect("find_utxo_origin RPC failed");

            let origin_block = origin_response.block;
            assert!(
                origin_block.is_some(),
                "expected origin block for utxo {utxo_index}"
            );
            assert_eq!(
                origin_block.unwrap(),
                block.hash(),
                "origin block mismatch for utxo {utxo_index}"
            );
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn aocl_leaves_come_in_pages() {
        use itertools::Itertools;
        use proptest::prelude::Strategy;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;
        use tasm_lib::triton_vm::prelude::BFieldElement;

        use crate::application::json_rpc::core::api::rpc::MAX_AOCL_LEAF_COMMITMENTS;
        use crate::application::json_rpc::core::model::message::GetAoclLeafIndicesRequest;
        use crate::application::json_rpc::core::model::message::GetAoclLeafIndicesResponse;
        use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernelModifier;
        use crate::util_types::mutator_set::addition_record::AdditionRecord;

        let mut cli = cli_args::Args::default_with_network(Network::Main);
        cli.utxo_indexer = true;
        let state = mock_genesis_global_state(2, WalletEntropy::new_random(), cli).await;
        let mut rpc_server = RpcServer::new(state, None);
        let first_leaf = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .archival_mutator_set
            .ams()
            .aocl
            .num_leafs()
            .await;

        let commitment = Digest::new([BFieldElement::new(7); 5]);
        let kernel = txkernel::with_lengths(0usize, 0usize, 0usize, true)
            .new_tree(&mut TestRunner::deterministic())
            .unwrap()
            .current();
        let kernel = TransactionKernelModifier::default()
            .outputs(vec![AdditionRecord::new(commitment); 5])
            .modify(kernel);
        let transaction = Transaction {
            kernel,
            proof: TransactionProof::invalid(),
        };
        let block = invalid_block_with_transaction(&Block::genesis(Network::Main), transaction);
        rpc_server.state.set_new_tip(block).await.unwrap();

        let page = |commitments: Vec<Digest>, after, limit| {
            rpc_server.get_aocl_leaf_indices_call(GetAoclLeafIndicesRequest {
                commitments,
                after,
                limit,
            })
        };
        let indices = |response: &GetAoclLeafIndicesResponse| {
            response
                .leaves
                .iter()
                .map(|leaves| leaves.iter().map(|leaf| leaf.aocl_leaf_index).collect_vec())
                .collect_vec()
        };
        let all = (first_leaf..first_leaf + 5).collect_vec();

        let first = page(vec![commitment], None, Some(2)).await.unwrap();
        assert_eq!(vec![all[..2].to_vec()], indices(&first));
        assert_eq!(vec![Some(all[1])], first.next);
        assert_eq!(vec![Some(all[1])], first.indices);

        let middle = page(vec![commitment], first.next[0], Some(2))
            .await
            .unwrap();
        assert_eq!(vec![all[2..4].to_vec()], indices(&middle));
        assert_eq!(vec![Some(all[3])], middle.next);

        let last = page(vec![commitment], middle.next[0], Some(2))
            .await
            .unwrap();
        assert_eq!(vec![all[4..].to_vec()], indices(&last));
        assert_eq!(vec![None], last.next);

        let exactly_full = page(vec![commitment], None, Some(5)).await.unwrap();
        assert_eq!(vec![all.clone()], indices(&exactly_full));
        assert_eq!(vec![None], exactly_full.next);

        let unknown = Digest::new([BFieldElement::new(8); 5]);
        let repeated = page(vec![commitment, unknown, commitment], None, None)
            .await
            .unwrap();
        assert_eq!(vec![all.clone(), vec![], all], indices(&repeated));
        assert_eq!(vec![None, None, None], repeated.next);

        assert!(matches!(
            page(vec![commitment; MAX_AOCL_LEAF_COMMITMENTS + 1], None, None).await,
            Err(RpcError::TooManyCommitments { max, got })
                if max == MAX_AOCL_LEAF_COMMITMENTS && got == max + 1
        ));

        let positional: GetAoclLeafIndicesRequest =
            serde_json::from_value(serde_json::json!([[commitment]])).unwrap();
        assert_eq!((None, None), (positional.after, positional.limit));
    }

    #[apply(shared_tokio_runtime)]
    async fn remote_wallets_behave_correctly() {
        let mut rpc_server = test_rpc_server().await;
        let network = rpc_server.state.cli().network;

        // Prepare a transaction to our wallet coming from devnet wallet.
        let mut devnet_node = mock_genesis_global_state(
            0,
            WalletEntropy::devnet_wallet(),
            rpc_server.state.cli().clone(),
        )
        .await;

        let rpc_address = rpc_server
            .state
            .api()
            .wallet()
            .next_receiving_address(KeyType::Generation)
            .await
            .unwrap();
        let mock_amount = NativeCurrencyAmount::coins_from_str("1").unwrap();
        let devnet_artifacts = devnet_node
            .api_mut()
            .tx_sender_mut()
            .send(
                vec![OutputFormat::AddressAndAmount(rpc_address, mock_amount)],
                Default::default(),
                mock_amount,
                network.launch_date() + Timestamp::months(3),
                0,
                None,
            )
            .await
            .unwrap();

        // Pass transaction into rpc_server network.
        let block_1 = invalid_block_with_transaction(
            &Block::genesis(network),
            devnet_artifacts.transaction().clone(),
        );
        rpc_server.state.set_new_tip(block_1.clone()).await.unwrap();

        // Fetch genesis and tip and ensure announcement (on tip) matches after de/serialization.
        let blocks = rpc_server
            .get_blocks(BlockHeight::genesis(), BlockHeight::genesis().next())
            .await
            .unwrap()
            .blocks;
        assert_eq!(blocks.len(), 2);

        let announcement: Announcement = blocks[1].kernel.body.transaction_kernel.announcements[0]
            .clone()
            .into();
        let expected_announcement = devnet_artifacts.details().announcements()[0].clone();
        assert_eq!(announcement, expected_announcement);

        // Try restoring MSMP thru RPC and ensure it matches the one maintained by our wallet.
        let msa = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .light_state()
            .mutator_set_accumulator_after()
            .unwrap();
        let wallet_status = rpc_server
            .state
            .lock_guard()
            .await
            .wallet_state
            .get_wallet_status(block_1.hash(), &msa)
            .await;

        let (utxo, msmp) = &wallet_status.synced_unspent[0];
        let item = Tip5::hash(&utxo.utxo);

        let msmp_snapshot = rpc_server
            .restore_membership_proof(vec![msmp.compute_indices(item)])
            .await
            .expect("restore to succeed")
            .snapshot;
        let extracted_msmp = msmp_snapshot.membership_proofs[0]
            .clone()
            .extract_ms_membership_proof(
                utxo.aocl_leaf_index,
                msmp.sender_randomness,
                msmp.receiver_preimage,
            )
            .unwrap();
        assert_eq!(msmp, &extracted_msmp);

        // Try submitting a valid transaction (ProofCollection) by RPC.
        let tx_creation_config = TxCreationConfig::default()
            .with_prover_capability(TxProvingCapability::ProofCollection);
        let artifacts = rpc_server
            .state
            .api()
            .tx_initiator_internal()
            .create_transaction(
                Default::default(),
                mock_amount,
                network.launch_date() + Timestamp::months(3) + Timestamp::minutes(3),
                tx_creation_config,
                ConsensusRuleSet::infer_from(network, block_1.header().height),
            )
            .await
            .unwrap();
        let rpc_transaction = artifacts.transaction().clone().into();
        let submit_tx_response = rpc_server
            .submit_transaction(rpc_transaction)
            .await
            .expect("submission to succeed");

        assert!(submit_tx_response.success);
    }

    #[apply(shared_tokio_runtime)]
    async fn a_coinbase_transaction_is_refused_before_its_proof_is_verified() {
        use proptest::prelude::Strategy;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        use crate::application::json_rpc::core::api::rpc::SubmitTransactionError;
        use crate::protocol::consensus::transaction::transaction_kernel::TransactionKernelModifier;

        let rpc_server = test_rpc_server().await;
        let kernel = txkernel::with_lengths(0usize, 0usize, 0usize, true)
            .new_tree(&mut TestRunner::deterministic())
            .unwrap()
            .current();
        let transaction = Transaction {
            kernel: TransactionKernelModifier::default()
                .coinbase(Some(NativeCurrencyAmount::coins(1)))
                .modify(kernel),
            proof: TransactionProof::invalid(),
        };

        assert_eq!(
            RpcError::SubmitTransaction(SubmitTransactionError::CoinbaseTransaction),
            rpc_server
                .submit_transaction(transaction.into())
                .await
                .unwrap_err()
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn mining_scenarios_validated_properly() {
        use crate::application::json_rpc::core::api::rpc::SubmitBlockError;

        let mut rpc_server = test_rpc_server().await;
        let network = rpc_server.state.cli().network;

        let genesis = Block::genesis(network);
        let block1 = fake_valid_deterministic_successor(&genesis, network).await;
        rpc_server
            .state
            .lock_mut(|x| {
                x.mining_state.block_proposal = BlockProposal::ForeignComposition(block1.clone())
            })
            .await;
        let guesser_address = rpc_server
            .state
            .lock_guard_mut()
            .await
            .wallet_state
            .next_unused_spending_key(KeyType::Generation)
            .await
            .to_address();

        let RpcBlockTemplate { block, metadata } = rpc_server
            .get_block_template(guesser_address.to_bech32m(network).unwrap())
            .await
            .unwrap()
            .template
            .unwrap();

        assert_eq!(
            rpc_server
                .submit_block(block.clone(), block.kernel.header.pow.clone())
                .await
                .unwrap_err(),
            RpcError::SubmitBlock(SubmitBlockError::InsufficientWork)
        );

        let solution = metadata.solve(ConsensusRuleSet::default());
        assert!(
            rpc_server
                .submit_block(block.clone(), solution.clone())
                .await
                .unwrap()
                .success,
            "Node must accept valid new tip."
        );

        // Stripping the proof also invalidates the solution, since the block's
        // proof is committed to by its hash. So the proof-of-work check, which
        // runs first, is the one that rejects this.
        let mut bad_proposal = block;
        bad_proposal.proof = None;
        assert_eq!(
            rpc_server
                .submit_block(bad_proposal.clone(), solution)
                .await
                .unwrap_err(),
            RpcError::SubmitBlock(SubmitBlockError::InsufficientWork)
        );
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn mempool_calls_are_consistent(
        #[strategy(0usize..10)] tx_count: usize,
        #[strategy(0usize..=#tx_count)] sp_count: usize,
    ) {
        let mut rpc_server = test_rpc_server().await;

        // Create some witness txs to be added into mempool.
        let mut txs = make_plenty_mock_transaction_supported_by_primitive_witness(tx_count);
        // Make some of txs SP-backed so we can test proof extraction.
        for index in 0..sp_count {
            txs[index].proof = TransactionProof::invalid();
        }

        // Insert transactions to mempool.
        for tx in &txs {
            rpc_server
                .state
                .lock_guard_mut()
                .await
                .mempool_insert(tx.clone(), UpgradePriority::Irrelevant, AddReason::Submitted)
                .await;
        }

        // Test mempool size matches what we are expecting.
        let mempool_txs = rpc_server.transactions().await.unwrap().transactions;
        assert_eq!(mempool_txs.len(), tx_count);

        for tx in txs {
            let id = tx.txid();

            // Test transaction kernel can be extracted and contents match.
            let kernel = rpc_server.get_transaction_kernel(id).await.unwrap().kernel;
            assert!(kernel.is_some());
            assert_eq!(tx.kernel, kernel.unwrap().into());

            // Test transaction proofs can be extracted and contents match.
            let proof = rpc_server.get_transaction_proof(id).await.unwrap().proof;
            match tx.proof {
                // Witness-backed transactions proofs cannot be exposed as it exposes private data.
                TransactionProof::Witness(_) => assert!(proof.is_none()),
                _ => {
                    assert!(proof.is_some());
                    assert_eq!(proof.unwrap(), tx.proof.into());
                }
            }
        }
    }

    /// Before the fork, a submitted transaction is verified under the rule set
    /// of the next block, `UpgradeVMv7`, and the transactions of that era are
    /// held in the legacy relay pool, listed apart from the mempool's and
    /// looked up like them.
    #[apply(shared_tokio_runtime)]
    async fn legacy_era_transactions_are_verified_and_listed_apart() {
        use crate::api::tx_initiation::migrate_dctidh::tests::main_net_placeholder_block;
        use crate::application::json_rpc::core::api::rpc::SubmitTransactionError;

        let mut rpc_server = test_rpc_server().await;
        let tip = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .light_state()
            .clone();
        let pre_fork = main_net_placeholder_block(&tip, 94_000u64.into());
        rpc_server.state.set_new_tip(pre_fork).await.unwrap();

        let mut txs = make_plenty_mock_transaction_supported_by_primitive_witness(3);
        for tx in &mut txs {
            tx.proof = TransactionProof::invalid();
        }

        // Not valid in any era.
        let refused = rpc_server
            .submit_transaction(txs[0].clone().into())
            .await
            .unwrap_err();
        assert_eq!(
            RpcError::SubmitTransaction(SubmitTransactionError::InvalidTransaction),
            refused
        );

        for tx in &txs {
            rpc_server
                .state
                .lock_guard_mut()
                .await
                .mempool_insert(tx.clone(), UpgradePriority::Irrelevant, AddReason::FromPeer)
                .await;
        }
        let listed = rpc_server.transactions().await.unwrap();
        assert!(listed.transactions.is_empty());
        assert_eq!(3, listed.legacy_transactions.len());
        for tx in &txs {
            assert!(listed.legacy_transactions.contains(&tx.txid()));
            let kernel = rpc_server.get_transaction_kernel(tx.txid()).await.unwrap();
            assert_eq!(Some(tx.kernel.clone()), kernel.kernel.map(Into::into));
        }
    }
}
