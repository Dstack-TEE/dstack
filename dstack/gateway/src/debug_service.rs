// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Debug service for testing - runs on a separate port when debug.enabled=true

use anyhow::Result;
use dstack_gateway_rpc::{
    debug_server::{DebugRpc, DebugServer},
    DebugProxyStateResponse, DebugRegisterCvmRequest, DebugSyncDataResponse, InfoResponse,
    InstanceEntry, NodeInfoEntry, PeerAddrEntry, ProxyStateInstance, RegisterCvmResponse,
};
use ra_rpc::{CallContext, RpcCall};
use tracing::warn;

use crate::main_service::Proxy;

pub struct DebugRpcHandler {
    state: Proxy,
}

impl DebugRpcHandler {
    pub fn new(state: Proxy) -> Self {
        Self { state }
    }
}

impl DebugRpc for DebugRpcHandler {
    async fn register_cvm(self, request: DebugRegisterCvmRequest) -> Result<RegisterCvmResponse> {
        warn!(
            "Debug register CVM: app_id={}, instance_id={}",
            request.app_id, request.instance_id
        );
        self.state
            .register_cvm_async(
                request.app_id,
                request.instance_id,
                request.client_public_key,
                String::new(),
                // Reports nothing about itself: no port policy, and no statement
                // either way about health gating. A brand-new debug-registered
                // instance is therefore never polled and always counts as healthy,
                // which keeps this path usable for testing routing without
                // standing up a guest agent -- and re-registering an id that a real
                // CVM already claimed leaves that CVM's declaration alone rather
                // than silently downgrading it out of polling for good. It sends
                // no WireGuard preshared key either, which clears one the
                // instance had: the response tells the caller to set none.
                Default::default(),
            )
            .await
    }

    async fn info(self) -> Result<InfoResponse> {
        let config = &self.state.config;
        let (base_domain, port) = self
            .state
            .kv_store()
            .get_best_zt_domain()
            .unwrap_or_default();
        Ok(InfoResponse {
            base_domain,
            external_port: port.into(),
            app_address_ns_prefix: config.proxy.app_address_ns_prefix.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            wg_public_key: config.wg.public_key.clone(),
        })
    }

    async fn get_sync_data(self) -> Result<DebugSyncDataResponse> {
        let kv_store = self.state.kv_store();
        let my_node_id = kv_store.my_node_id();

        // Get all peer addresses
        let peer_addrs: Vec<PeerAddrEntry> = kv_store
            .get_all_peer_addrs()
            .into_iter()
            .map(|(node_id, url)| PeerAddrEntry {
                node_id: node_id as u64,
                url,
            })
            .collect();

        // Get all node info
        let nodes: Vec<NodeInfoEntry> = kv_store
            .load_all_nodes()
            .into_iter()
            .map(|(node_id, data)| NodeInfoEntry {
                node_id: node_id as u64,
                url: data.url,
                wg_public_key: data.wg_public_key,
                wg_endpoint: data.wg_endpoint,
                wg_ip: data.wg_ip,
            })
            .collect();

        // Get all instances
        let instances: Vec<InstanceEntry> = kv_store
            .load_all_instances()
            .decoded
            .into_iter()
            .map(|(instance_id, data)| InstanceEntry {
                instance_id,
                app_id: data.app_id,
                ip: data.ip.to_string(),
                public_key: data.public_key,
            })
            .collect();

        // Get key counts
        let persistent_keys = kv_store.persistent().read().status().n_kvs as u64;
        let ephemeral_keys = kv_store.ephemeral().read().status().n_kvs as u64;

        Ok(DebugSyncDataResponse {
            my_node_id: my_node_id as u64,
            peer_addrs,
            nodes,
            instances,
            persistent_keys,
            ephemeral_keys,
        })
    }

    async fn get_proxy_state(self) -> Result<DebugProxyStateResponse> {
        let state = self.state.lock();

        // Get all instances from ProxyState
        let instances: Vec<ProxyStateInstance> = state
            .state
            .instances
            .values()
            .map(|inst| {
                let reg_time = crate::time::encode_ts(inst.reg_time);
                ProxyStateInstance {
                    instance_id: inst.id.clone(),
                    app_id: inst.app_id.clone(),
                    ip: inst.ip.to_string(),
                    public_key: inst.public_key.clone(),
                    reg_time,
                }
            })
            .collect();

        // Get all allocated addresses
        let allocated_addresses: Vec<String> = state
            .state
            .allocated_addresses
            .iter()
            .map(|ip| ip.to_string())
            .collect();

        Ok(DebugProxyStateResponse {
            instances,
            allocated_addresses,
        })
    }
}

impl RpcCall<Proxy> for DebugRpcHandler {
    type PrpcService = DebugServer<Self>;

    fn construct(context: CallContext<'_, Proxy>) -> Result<Self> {
        Ok(DebugRpcHandler::new(context.state.clone()))
    }
}
