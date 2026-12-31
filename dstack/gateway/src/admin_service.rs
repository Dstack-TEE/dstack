// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use certbot::ChallengeKind;
use dstack_gateway_rpc::{
    admin_server::{AdminRpc, AdminServer},
    CertAttestationInfo, CertbotConfigResponse, ClearInstancePortPolicyRequest,
    CreateDnsCredentialRequest, DeleteDnsCredentialRequest, DeleteZtDomainRequest,
    DnsCredentialInfo, ExitRequest, ForceReleaseCertLockRequest, GetDefaultDnsCredentialResponse,
    GetDnsCredentialRequest, GetInfoRequest, GetInfoResponse, GetInstanceHandshakesRequest,
    GetInstanceHandshakesResponse, GetInstancePortPolicyRequest, GetInstancePortPolicyResponse,
    GetMetaResponse, GetNodeStatusesResponse, GetZtDomainRequest, GlobalConnectionsStats,
    HandshakeEntry, HostInfo, ImportCertRequest, LastSeenEntry, ListCertAttestationsRequest,
    ListCertAttestationsResponse, ListDnsCredentialsResponse, ListRejectedInstancesResponse,
    ListZtDomainsResponse, NodeStatusEntry, PeerSyncStatus as ProtoPeerSyncStatus,
    PortAttrs as RpcPortAttrs, PortPolicy as RpcPortPolicy, RejectedInstanceInfo, RemoveCvmRequest,
    RemoveCvmResponse, RemoveNodeRequest, RemoveNodeResponse, RenewCertResponse,
    RenewZtDomainCertRequest, RenewZtDomainCertResponse, RotateAcmeCredentialsResponse,
    SetCertbotConfigRequest, SetDefaultDnsCredentialRequest, SetInstancePortPolicyRequest,
    SetInstanceReadyRequest, SetNodeStatusRequest, SetNodeUrlRequest, SetTombstoneGcConfigRequest,
    StatusResponse, StoreSyncStatus, TombstoneGcConfigResponse, UpdateDnsCredentialRequest,
    WaveKvStatusResponse, WgKeyProofConfig, ZtDomainCertStatus,
    ZtDomainConfig as ProtoZtDomainConfig, ZtDomainInfo,
};
use ra_rpc::{CallContext, RemoteEndpoint, RpcCall};
use tracing::{info, warn};
use wavekv::node::NodeStatus as WaveKvNodeStatus;

use crate::{
    cert_store::get_cert_expiry,
    distributed_certbot::MAX_RENEW_TIMEOUT_SECS,
    kv::{
        import::Rejection, CertData, DnsCredential, DnsProvider, GlobalCertbotConfig,
        GlobalTombstoneGcConfig, GlobalWgKeyProofConfig, NodeStatus, PortFlags, PortPolicy,
        ZtDomainConfig,
    },
    main_service::Proxy,
    models::PortPolicyView,
    proxy::{stats::accel_status, NUM_CONNECTIONS},
    time::now_secs,
};

pub struct AdminRpcHandler {
    state: Proxy,
    remote_endpoint: Option<RemoteEndpoint>,
}

impl AdminRpcHandler {
    /// Log a state-changing admin operation and its outcome to the audit target.
    fn audit<T>(&self, operation: &str, subject: &str, result: Result<T>) -> Result<T> {
        match &result {
            Ok(_) => info!(
                target: "dstack_gateway::audit",
                operation,
                remote = ?self.remote_endpoint,
                "admin: {subject}"
            ),
            Err(err) => warn!(
                target: "dstack_gateway::audit",
                operation,
                remote = ?self.remote_endpoint,
                error = %ra_rpc::log_text(&format_args!("{err:#}")),
                "admin refused: {subject}"
            ),
        }
        result
    }

    pub(crate) async fn status(self) -> Result<StatusResponse> {
        tokio::task::spawn_blocking(move || {
            self.state.refresh_state()?;
            self.status_snapshot()
        })
        .await
        .context("status task failed")?
    }

    fn status_snapshot(self) -> Result<StatusResponse> {
        let (base_domain, _port) = self
            .state
            .kv_store()
            .get_best_zt_domain()
            .unwrap_or_default();
        // KV reads can wait behind a sync merge, so do them after releasing
        // the routing lock.
        let mut hosts = {
            let state = self.state.lock();
            state
                .state
                .instances
                .values()
                .map(|instance| HostInfo {
                    instance_id: instance.id.clone(),
                    ip: instance.ip.to_string(),
                    app_id: instance.app_id.clone(),
                    base_domain: base_domain.clone(),
                    latest_handshake: 0,
                    num_connections: instance.num_connections(),
                    ready: Some(instance.is_ready()),
                    health: instance.health().as_str().to_string(),
                })
                .collect::<Vec<_>>()
        };
        for host in &mut hosts {
            host.latest_handshake = self
                .state
                .kv_store()
                .get_instance_latest_handshake(&host.instance_id)
                .unwrap_or(0);
        }
        let config = &self.state.config;
        Ok(StatusResponse {
            id: config.sync.node_id,
            url: config.sync.my_url.clone(),
            uuid: config.uuid(),
            bootnode_url: config.sync.bootnode.clone(),
            nodes: self.state.get_all_nodes(),
            hosts,
            num_connections: NUM_CONNECTIONS.load(Ordering::Relaxed),
            // Reads the post-probe config, so this is what the data path is
            // running rather than what the file asked for.
            accel: Some(accel_status(&config.proxy)),
            health_gating: config.proxy.health_check.enabled,
        })
    }
}

impl AdminRpc for AdminRpcHandler {
    async fn exit(self, request: ExitRequest) -> Result<()> {
        let subject = format!("force={}", request.force);
        if request.force {
            // A forced exit never returns, so record it before it happens.
            self.audit("exit", &subject, Ok(()))?;
        }
        let result = async { self.state.lock().exit(request.force) }.await;
        self.audit("exit", &subject, result)
    }

    async fn renew_cert(self) -> Result<RenewCertResponse> {
        let subject = "all domains, forced".to_string();
        let result = async {
            // Renew all domains with force=true
            let renewed = self.state.renew_cert(None, true).await?;
            Ok(RenewCertResponse { renewed })
        }
        .await;
        self.audit("renew_cert", &subject, result)
    }

    async fn set_caa(self) -> Result<()> {
        let subject = "all domains".to_string();
        let result = async { self.state.certbot.set_caa_all().await }.await;
        self.audit("set_caa", &subject, result)
    }

    async fn reload_cert(self) -> Result<()> {
        let subject = "all domains".to_string();
        let result = async { self.state.reload_all_certs_from_kvstore() }.await;
        self.audit("reload_cert", &subject, result)
    }

    async fn rotate_acme_credentials(self) -> Result<RotateAcmeCredentialsResponse> {
        let subject = String::new();
        let result = async {
            let outcome = self.state.rotate_acme_credentials().await?;
            Ok(RotateAcmeCredentialsResponse {
                account_uri: outcome.account_uri,
                domains_updated: outcome.domains_updated.try_into().unwrap_or(u32::MAX),
                required_dns_records: outcome.required_dns_records,
                repin_failed_domains: outcome.repin_failed,
            })
        }
        .await;
        self.audit("rotate_acme_credentials", &subject, result)
    }

    async fn status(self) -> Result<StatusResponse> {
        self.status().await
    }

    async fn get_info(self, request: GetInfoRequest) -> Result<GetInfoResponse> {
        let (base_domain, _port) = self
            .state
            .kv_store()
            .get_best_zt_domain()
            .unwrap_or_default();
        let handshakes = self.state.latest_handshakes(None)?;
        let state = self.state.lock();

        if let Some(instance) = state.state.instances.get(&request.id) {
            let host_info = HostInfo {
                instance_id: instance.id.clone(),
                ip: instance.ip.to_string(),
                app_id: instance.app_id.clone(),
                base_domain,
                latest_handshake: {
                    let (ts, _) = handshakes
                        .get(&instance.public_key)
                        .copied()
                        .unwrap_or_default();
                    ts
                },
                num_connections: instance.num_connections(),
                ready: Some(instance.is_ready()),
                health: instance.health().as_str().to_string(),
            };
            Ok(GetInfoResponse {
                found: true,
                info: Some(host_info),
            })
        } else {
            Ok(GetInfoResponse {
                found: false,
                info: None,
            })
        }
    }

    async fn get_meta(self) -> Result<GetMetaResponse> {
        let handshakes = self.state.latest_handshakes(None)?;

        // Total registered instances
        let registered = self.state.lock().state.instances.len();

        // Get current timestamp
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system time before Unix epoch")?
            .as_secs();

        // Count online instances (those with handshakes in last 5 minutes)
        let online = handshakes
            .values()
            .filter(|(ts, _)| {
                // Skip instances that never connected (ts == 0)
                *ts != 0 && now.saturating_sub(*ts) < 300
            })
            .count();

        Ok(GetMetaResponse {
            registered: registered as u32,
            online: online as u32,
        })
    }

    async fn set_node_url(self, request: SetNodeUrlRequest) -> Result<()> {
        let subject = format!("node {} url {}", request.id, request.url);
        let result = async {
            let kv_store = self.state.kv_store();
            // Writing a node's address back is the explicit re-admission
            // decision, so it clears the removal marker the sync lockout reads.
            if kv_store.clear_peer_removed(request.id)? {
                info!("cleared the removal marker for node {}", request.id);
            }
            kv_store.register_peer_url(request.id, &request.url)?;
            Ok(())
        }
        .await;
        self.audit("set_node_url", &subject, result)
    }

    async fn set_node_status(self, request: SetNodeStatusRequest) -> Result<()> {
        let subject = format!("node {} status {}", request.id, request.status);
        let result = async {
            let kv_store = self.state.kv_store();
            let status = match request.status.as_str() {
                "up" => NodeStatus::Up,
                "down" => NodeStatus::Down,
                _ => anyhow::bail!("invalid status: expected 'up' or 'down'"),
            };
            kv_store.set_node_status(request.id, status)?;
            Ok(())
        }
        .await;
        self.audit("set_node_status", &subject, result)
    }

    async fn wave_kv_status(self) -> Result<WaveKvStatusResponse> {
        let kv_store = self.state.kv_store();

        let persistent_status = kv_store.persistent().read().status();
        let ephemeral_status = kv_store.ephemeral().read().status();

        let get_peer_last_seen = |peer_id: u32| -> Vec<(u32, u64)> {
            kv_store
                .get_node_last_seen_by_all(peer_id)
                .into_iter()
                .collect()
        };

        // Per-peer digest and failure telemetry lives on the sync manager, not the store.
        let links = self
            .state
            .wavekv_sync
            .as_ref()
            .map(|s| s.link_status())
            .unwrap_or_default();
        let links_for = |name: &str| -> Vec<wavekv::sync::PeerLinkStatus> {
            links
                .iter()
                .find(|(store, _)| *store == name)
                .map(|(_, l)| l.clone())
                .unwrap_or_default()
        };

        Ok(WaveKvStatusResponse {
            enabled: self.state.config.sync.enabled,
            persistent: Some(build_store_status(
                "persistent",
                persistent_status,
                &links_for("persistent"),
                &get_peer_last_seen,
            )),
            ephemeral: Some(build_store_status(
                "ephemeral",
                ephemeral_status,
                &links_for("ephemeral"),
                &get_peer_last_seen,
            )),
        })
    }

    async fn get_instance_handshakes(
        self,
        request: GetInstanceHandshakesRequest,
    ) -> Result<GetInstanceHandshakesResponse> {
        let kv_store = self.state.kv_store();
        let handshakes = kv_store.get_instance_handshakes(&request.instance_id);

        let entries = handshakes
            .into_iter()
            .map(|(observer_node_id, timestamp)| HandshakeEntry {
                observer_node_id,
                timestamp,
            })
            .collect();

        Ok(GetInstanceHandshakesResponse {
            handshakes: entries,
        })
    }

    async fn get_global_connections(self) -> Result<GlobalConnectionsStats> {
        // KV reads can wait behind a sync merge, so do them after releasing
        // the routing lock.
        let instance_ids: Vec<String> = self.state.lock().state.instances.keys().cloned().collect();
        let ephemeral = self.state.kv_store().ephemeral().read();

        let mut node_connections = std::collections::HashMap::new();
        let mut total_connections = 0u64;

        // Iterate through all instances and sum up connections per node
        for instance_id in &instance_ids {
            // Get connection counts from ephemeral KV for this instance
            let conn_prefix = format!("conn/{}/", instance_id);
            for (key, count) in ephemeral
                .iter_by_prefix(&conn_prefix)
                .filter_map(|(k, entry)| {
                    let value = entry.value.as_ref()?;
                    let count: u64 = rmp_serde::decode::from_slice(value).ok()?;
                    Some((k.to_string(), count))
                })
            {
                // Parse node_id from key: "conn/{instance_id}/{node_id}"
                if let Some(node_id_str) = key.strip_prefix(&conn_prefix) {
                    if let Ok(node_id) = node_id_str.parse::<u32>() {
                        *node_connections.entry(node_id).or_insert(0) += count;
                        total_connections += count;
                    }
                }
            }
        }

        Ok(GlobalConnectionsStats {
            total_connections,
            node_connections,
        })
    }

    async fn get_node_statuses(self) -> Result<GetNodeStatusesResponse> {
        let kv_store = self.state.kv_store();
        let statuses = kv_store.load_all_node_statuses();

        let entries = statuses
            .into_iter()
            .map(|(node_id, status)| {
                let status_str = match status {
                    NodeStatus::Up => "up",
                    NodeStatus::Down => "down",
                };
                NodeStatusEntry {
                    node_id,
                    status: status_str.to_string(),
                }
            })
            .collect();

        Ok(GetNodeStatusesResponse { statuses: entries })
    }

    async fn remove_cvm(self, request: RemoveCvmRequest) -> Result<RemoveCvmResponse> {
        let subject = format!("instance {}", request.instance_id);
        let result = async {
            let instance_id = request.instance_id.as_str();
            // Same bound the KV import boundary puts on identifiers. Legitimate
            // gateways never write an instance_id outside it, so this rejects only
            // typos — and keeps the ID safe to embed in logs and KV keys.
            crate::kv::import::validate_id("instance_id", instance_id)?;

            let removal = self.state.remove_cvm(instance_id)?;
            warn!(
                "admin removed CVM {instance_id} from WaveKV and the local data plane \
                 (record existed: {}, present locally: {})",
                removal.record_existed, removal.removed_locally
            );
            Ok(RemoveCvmResponse {
                record_existed: removal.record_existed,
                removed_locally: removal.removed_locally,
            })
        }
        .await;
        self.audit("remove_cvm", &subject, result)
    }

    async fn list_rejected_instances(self) -> Result<ListRejectedInstancesResponse> {
        let rejected = self
            .state
            .rejected_instances()
            .into_iter()
            .map(|report| RejectedInstanceInfo {
                instance_id: report.rejected.instance_id,
                reason: format!("{:#}", report.rejected.reason),
                rejection: match report.rejected.rejection {
                    Rejection::Unusable => "unusable".to_string(),
                    Rejection::LostConflict => "lost_conflict".to_string(),
                },
                active_locally: report.active_locally,
            })
            .collect();
        Ok(ListRejectedInstancesResponse { rejected })
    }

    async fn remove_node(self, request: RemoveNodeRequest) -> Result<RemoveNodeResponse> {
        let subject = format!("node {}", request.node_id);
        let result = async {
            let removal = self.state.remove_node(request.node_id)?;
            warn!(
                "admin removed node {} from WaveKV and the sync peer set \
                 (record existed: {}, was a sync peer: {})",
                request.node_id, removal.record_existed, removal.removed_from_peer_set
            );
            Ok(RemoveNodeResponse {
                record_existed: removal.record_existed,
                removed_from_peer_set: removal.removed_from_peer_set,
            })
        }
        .await;
        self.audit("remove_node", &subject, result)
    }

    // ==================== DNS Credential Management ====================

    async fn list_dns_credentials(self) -> Result<ListDnsCredentialsResponse> {
        let kv_store = self.state.kv_store();
        let credentials = kv_store
            .list_dns_credentials()
            .into_iter()
            .map(dns_cred_to_proto)
            .collect();
        let default_id = kv_store.get_default_dns_credential_id()?;
        Ok(ListDnsCredentialsResponse {
            credentials,
            default_id,
        })
    }

    async fn get_dns_credential(
        self,
        request: GetDnsCredentialRequest,
    ) -> Result<DnsCredentialInfo> {
        let kv_store = self.state.kv_store();
        let cred = kv_store
            .get_dns_credential(&request.id)?
            .context("dns credential not found")?;
        Ok(dns_cred_to_proto(cred))
    }

    async fn create_dns_credential(
        self,
        request: CreateDnsCredentialRequest,
    ) -> Result<DnsCredentialInfo> {
        let id = generate_cred_id();
        let subject = format!(
            "id {id} name {} provider {}",
            request.name, request.provider_type
        );
        let result = async {
            let kv_store = self.state.kv_store();

            // Validate provider type
            let provider = match request.provider_type.as_str() {
                "cloudflare" => DnsProvider::Cloudflare {
                    api_token: request.cf_api_token,
                    api_url: request.cf_api_url.filter(|url| !url.trim().is_empty()),
                },
                _ => bail!("unsupported provider type: {}", request.provider_type),
            };

            let now = now_secs();
            let dns_txt_ttl = request.dns_txt_ttl.unwrap_or(60);
            let max_dns_wait_secs = request.max_dns_wait.unwrap_or(60 * 5);
            if dns_txt_ttl == 0 {
                bail!("dns_txt_ttl must be greater than zero");
            }
            if max_dns_wait_secs == 0 {
                bail!("max_dns_wait must be greater than zero");
            }
            let max_dns_wait = Duration::from_secs(max_dns_wait_secs.into());
            let cred = DnsCredential {
                id: id.clone(),
                name: request.name,
                provider,
                created_at: now,
                updated_at: now,
                dns_txt_ttl,
                max_dns_wait,
            };

            kv_store.save_dns_credential(&cred)?;

            // Set as default if requested
            if request.set_as_default {
                kv_store
                    .set_default_dns_credential_id(&id)
                    .context("created the credential but failed to set it as default")?;
                info!("Set DNS credential {} as default", id);
            }

            Ok(dns_cred_to_proto(cred))
        }
        .await;
        self.audit("create_dns_credential", &subject, result)
    }

    async fn update_dns_credential(
        self,
        request: UpdateDnsCredentialRequest,
    ) -> Result<DnsCredentialInfo> {
        let subject = format!("id {}", request.id);
        let result = async {
            let kv_store = self.state.kv_store();

            let mut cred = kv_store
                .get_dns_credential(&request.id)?
                .context("dns credential not found")?;

            // Update name if provided
            if let Some(name) = request.name {
                cred.name = name;
            }

            // Update provider fields if provided
            match &mut cred.provider {
                DnsProvider::Cloudflare { api_token, api_url } => {
                    if let Some(new_token) = request.cf_api_token {
                        *api_token = new_token;
                    }
                    if let Some(new_url) = request.cf_api_url {
                        *api_url = Some(new_url).filter(|url| !url.trim().is_empty());
                    }
                }
            }

            cred.updated_at = now_secs();
            kv_store.save_dns_credential(&cred)?;
            info!("Updated DNS credential: {} ({})", cred.name, cred.id);

            Ok(dns_cred_to_proto(cred))
        }
        .await;
        self.audit("update_dns_credential", &subject, result)
    }

    async fn delete_dns_credential(self, request: DeleteDnsCredentialRequest) -> Result<()> {
        let subject = format!("id {}", request.id);
        let result = async {
            let kv_store = self.state.kv_store();

            // Check if this is the default credential
            if let Some(default_id) = kv_store.get_default_dns_credential_id()? {
                if default_id == request.id {
                    bail!(
                        "cannot delete the default DNS credential; set a different default first"
                    );
                }
            }

            // Check if any ZT-Domain configs reference this credential
            let configs = kv_store.list_zt_domain_configs();
            for config in configs {
                if config.dns_cred_id.as_deref() == Some(&request.id) {
                    bail!(
                        "cannot delete DNS credential: domain {} uses it",
                        config.domain
                    );
                }
            }

            kv_store.delete_dns_credential(&request.id)?;
            Ok(())
        }
        .await;
        self.audit("delete_dns_credential", &subject, result)
    }

    async fn get_default_dns_credential(self) -> Result<GetDefaultDnsCredentialResponse> {
        let kv_store = self.state.kv_store();
        let default_id = kv_store
            .get_default_dns_credential_id()?
            .unwrap_or_default();
        let credential = kv_store
            .get_default_dns_credential()?
            .map(dns_cred_to_proto);
        Ok(GetDefaultDnsCredentialResponse {
            default_id,
            credential,
        })
    }

    async fn set_default_dns_credential(
        self,
        request: SetDefaultDnsCredentialRequest,
    ) -> Result<()> {
        let subject = format!("id {}", request.id);
        let result = async {
            let kv_store = self.state.kv_store();

            // Verify the credential exists
            kv_store
                .get_dns_credential(&request.id)?
                .context("dns credential not found")?;

            kv_store.set_default_dns_credential_id(&request.id)?;
            Ok(())
        }
        .await;
        self.audit("set_default_dns_credential", &subject, result)
    }

    // ==================== ZT-Domain Management ====================

    async fn list_zt_domains(self) -> Result<ListZtDomainsResponse> {
        let kv_store = self.state.kv_store();
        let cert_resolver = &self.state.cert_resolver;
        let certbot = &self.state.certbot;

        let domains = kv_store
            .list_zt_domain_configs()
            .into_iter()
            .map(|config| {
                let records = certbot.required_dns_records(&config);
                zt_domain_to_proto(config, kv_store, cert_resolver, records)
            })
            .collect();

        Ok(ListZtDomainsResponse { domains })
    }

    async fn get_zt_domain(self, request: GetZtDomainRequest) -> Result<ZtDomainInfo> {
        let kv_store = self.state.kv_store();
        let cert_resolver = &self.state.cert_resolver;

        let domain = normalize_zt_domain(&request.domain)?;
        let config = kv_store
            .get_zt_domain_config(&domain)
            .context("ZT-Domain config not found")?;

        let records = self.state.certbot.required_dns_records(&config);
        Ok(zt_domain_to_proto(config, kv_store, cert_resolver, records))
    }

    async fn add_zt_domain(self, request: ProtoZtDomainConfig) -> Result<ZtDomainInfo> {
        let subject = domain_subject(&request.domain);
        let result = async {
            let kv_store = self.state.kv_store();
            let cert_resolver = &self.state.cert_resolver;

            // Nothing stored to preserve: an omitted challenge is the default.
            let config = proto_to_zt_domain_config(&request, kv_store, None)?;

            // Uniqueness is checked after normalization so wildcard, case, and a
            // trailing root dot cannot silently overwrite the same DNS name.
            if kv_store.get_zt_domain_config(&config.domain).is_some() {
                bail!("ZT-Domain config already exists: {}", config.domain);
            }

            kv_store.save_zt_domain_config(&config)?;

            let records = self.state.certbot.required_dns_records(&config);
            Ok(zt_domain_to_proto(config, kv_store, cert_resolver, records))
        }
        .await;
        self.audit("add_zt_domain", &subject, result)
    }

    async fn update_zt_domain(self, request: ProtoZtDomainConfig) -> Result<ZtDomainInfo> {
        let subject = domain_subject(&request.domain);
        let result = async {
            let kv_store = self.state.kv_store();
            let cert_resolver = &self.state.cert_resolver;

            // Read the stored record first: an omitted `challenge` means "leave it
            // alone", and this is the only place its current value is known. Looked
            // up on the normalized key rather than the caller's presentation.
            let domain = normalize_zt_domain(&request.domain)?;
            let stored = kv_store
                .get_zt_domain_config(&domain)
                .context("ZT-Domain config not found")?;

            let config = proto_to_zt_domain_config(&request, kv_store, Some(stored.challenge))?;

            kv_store.save_zt_domain_config(&config)?;

            let records = self.state.certbot.required_dns_records(&config);
            Ok(zt_domain_to_proto(config, kv_store, cert_resolver, records))
        }
        .await;
        self.audit("update_zt_domain", &subject, result)
    }

    async fn delete_zt_domain(self, request: DeleteZtDomainRequest) -> Result<()> {
        let subject = domain_subject(&request.domain);
        let result = async {
            let kv_store = self.state.kv_store();

            let domain = normalize_zt_domain(&request.domain)?;
            // A corrupt config must still be deletable, so check for the record
            // itself: get_zt_domain_config cannot tell missing from unreadable,
            // and refusing would leave a corrupt record permanently stuck.
            ensure!(
                kv_store.zt_domain_config_exists(&domain),
                "ZT-Domain config not found"
            );

            // Delete config (cert data, acme, attestations are kept for historical purposes)
            kv_store.delete_zt_domain_config(&domain)?;
            Ok(())
        }
        .await;
        self.audit("delete_zt_domain", &subject, result)
    }

    async fn renew_zt_domain_cert(
        self,
        request: RenewZtDomainCertRequest,
    ) -> Result<RenewZtDomainCertResponse> {
        let subject = format!(
            "{} force {}",
            domain_subject(&request.domain),
            request.force
        );
        let result = async {
            let domain = normalize_zt_domain(&request.domain)?;
            let certbot = &self.state.certbot;
            let renewed = certbot
                .try_renew(&domain, request.force)
                .await
                .context("certificate renewal failed")?;

            if renewed {
                // Get the new certificate data for response
                let kv_store = self.state.kv_store();
                let cert_data = kv_store.get_cert_data(&domain);
                let not_after = cert_data.map(|d| d.not_after).unwrap_or(0);
                Ok(RenewZtDomainCertResponse { renewed, not_after })
            } else {
                Ok(RenewZtDomainCertResponse {
                    renewed: false,
                    not_after: 0,
                })
            }
        }
        .await;
        self.audit("renew_zt_domain_cert", &subject, result)
    }

    async fn force_release_cert_lock(self, request: ForceReleaseCertLockRequest) -> Result<()> {
        let subject = domain_subject(&request.domain);
        let result = async {
            force_release_zt_domain_cert_lock(self.state.kv_store(), &request.domain)?;
            Ok(())
        }
        .await;
        self.audit("force_release_cert_lock", &subject, result)
    }

    async fn list_cert_attestations(
        self,
        request: ListCertAttestationsRequest,
    ) -> Result<ListCertAttestationsResponse> {
        let kv_store = self.state.kv_store();
        let domain = normalize_zt_domain(&request.domain)?;

        let latest = kv_store
            .get_cert_attestation_latest(&domain)
            .map(|att| CertAttestationInfo {
                public_key: att.public_key,
                quote: att.quote,
                attestation: att.attestation,
                generated_by: att.generated_by,
                generated_at: att.generated_at,
            });

        let mut history: Vec<CertAttestationInfo> = kv_store
            .list_cert_attestations(&domain)
            .into_iter()
            .map(|att| CertAttestationInfo {
                public_key: att.public_key,
                quote: att.quote,
                attestation: att.attestation,
                generated_by: att.generated_by,
                generated_at: att.generated_at,
            })
            .collect();

        // Apply limit if specified
        if request.limit > 0 {
            history.truncate(request.limit as usize);
        }

        Ok(ListCertAttestationsResponse { latest, history })
    }

    async fn import_cert(self, request: ImportCertRequest) -> Result<()> {
        let subject = domain_subject(&request.domain);
        let result = async {
            let domain = normalize_zt_domain(&request.domain)?;
            let not_after = get_cert_expiry(&request.cert_pem)
                .context("failed to read the certificate expiry")?;
            let data = CertData {
                cert_pem: request.cert_pem,
                key_pem: request.key_pem,
                not_after,
                issued_by: self.state.kv_store().my_node_id(),
                issued_at: now_secs(),
            };
            self.state.cert_resolver.update_cert(&domain, &data)?;
            self.state
                .kv_store()
                .save_cert_data(&domain, &data)
                .context("serving the certificate but failed to persist it")?;
            Ok(())
        }
        .await;
        self.audit("import_cert", &subject, result)
    }

    // ==================== Global Certbot Configuration ====================

    async fn get_certbot_config(self) -> Result<CertbotConfigResponse> {
        let config = self.state.kv_store().get_certbot_config()?;
        Ok(CertbotConfigResponse {
            renew_interval_secs: config.renew_interval.as_secs(),
            renew_before_expiration_secs: config.renew_before_expiration.as_secs(),
            renew_timeout_secs: config.renew_timeout.as_secs(),
            acme_url: config.acme_url,
            issuer_domain_name: config.issuer_domain_name,
        })
    }

    async fn set_certbot_config(self, request: SetCertbotConfigRequest) -> Result<()> {
        let subject = String::new();
        let result = async {
            let kv_store = self.state.kv_store();
            let config = merge_certbot_config(kv_store.get_certbot_config(), request)?;
            kv_store.set_certbot_config(&config)?;
            info!(
                "Updated certbot config: renew_interval={:?}, renew_before_expiration={:?}, renew_timeout={:?}, acme_url={:?}, issuer_domain_name={:?}",
                config.renew_interval,
                config.renew_before_expiration,
                config.renew_timeout,
                config.acme_url,
                config.issuer_domain_name
            );
            Ok(())
        }
        .await;
        self.audit("set_certbot_config", &subject, result)
    }

    // ==================== Tombstone GC Configuration ====================

    async fn get_tombstone_gc_config(self) -> Result<TombstoneGcConfigResponse> {
        Ok(match self.state.kv_store().get_tombstone_gc_config()? {
            Some(stored) => TombstoneGcConfigResponse {
                writes_per_collection: stored.writes_per_collection,
                stored_in_kv: true,
            },
            None => TombstoneGcConfigResponse {
                writes_per_collection: self.state.config.sync.tombstone_gc_writes,
                stored_in_kv: false,
            },
        })
    }

    async fn set_tombstone_gc_config(self, request: SetTombstoneGcConfigRequest) -> Result<()> {
        let subject = format!("writes_per_collection {:?}", request.writes_per_collection);
        let result = async {
            let config = GlobalTombstoneGcConfig {
                writes_per_collection: request.writes_per_collection,
            };
            self.state.kv_store().set_tombstone_gc_config(&config)?;
            Ok(())
        }
        .await;
        self.audit("set_tombstone_gc_config", &subject, result)
    }

    // ==================== WireGuard Key Proof Policy ====================

    async fn get_wg_key_proof_config(self) -> Result<WgKeyProofConfig> {
        let stored = self.state.kv_store().get_wg_key_proof_config()?;
        Ok(WgKeyProofConfig {
            require_key_proof: stored.is_some_and(|c| c.require_key_proof),
        })
    }

    async fn set_wg_key_proof_config(self, request: WgKeyProofConfig) -> Result<()> {
        let subject = format!("require_key_proof {}", request.require_key_proof);
        let result = async {
            let config = GlobalWgKeyProofConfig {
                require_key_proof: request.require_key_proof,
            };
            self.state.kv_store().set_wg_key_proof_config(&config)?;
            Ok(())
        }
        .await;
        self.audit("set_wg_key_proof_config", &subject, result)
    }

    async fn set_instance_port_policy(self, request: SetInstancePortPolicyRequest) -> Result<()> {
        let subject = format!("instance {}", request.instance_id);
        let result = async {
            let proto = request.policy.context("port policy is required")?;
            let policy = port_policy_from_proto(proto)?;
            self.state
                .lock()
                .set_admin_port_policy(&request.instance_id, policy)
        }
        .await;
        self.audit("set_instance_port_policy", &subject, result)
    }

    async fn clear_instance_port_policy(
        self,
        request: ClearInstancePortPolicyRequest,
    ) -> Result<()> {
        let subject = format!("instance {}", request.instance_id);
        let result = async {
            self.state
                .lock()
                .clear_admin_port_policy(&request.instance_id)
        }
        .await;
        self.audit("clear_instance_port_policy", &subject, result)
    }

    async fn get_instance_port_policy(
        self,
        request: GetInstancePortPolicyRequest,
    ) -> Result<GetInstancePortPolicyResponse> {
        let view = self
            .state
            .lock()
            .instance_port_policy_view(&request.instance_id)
            .with_context(|| format!("instance {} not found", request.instance_id))?;
        Ok(port_policy_view_to_proto(view))
    }

    async fn set_instance_ready(self, request: SetInstanceReadyRequest) -> Result<()> {
        let subject = format!("instance {} ready {:?}", request.instance_id, request.ready);
        let result = async {
            // Absent is not false. Over the JSON transport an omitted -- or
            // misspelled, since unknown keys are ignored -- `ready` would decode to
            // the field's default and quietly pull the instance out of rotation,
            // answering 200 while doing the opposite of nothing.
            let ready = request
                .ready
                .context("`ready` is required: say true to put the instance back into rotation, false to take it out")?;
            self.state.lock().set_ready(&request.instance_id, ready)
        }
        .await;
        self.audit("set_instance_ready", &subject, result)
    }
}

fn port_policy_from_proto(proto: RpcPortPolicy) -> Result<PortPolicy> {
    let mut ports = std::collections::BTreeMap::new();
    for attr in proto.ports {
        let port = u16::try_from(attr.port)
            .with_context(|| format!("port {} out of u16 range", attr.port))?;
        ports.insert(port, PortFlags { pp: attr.pp });
    }
    Ok(PortPolicy {
        ports,
        restrict_mode: proto.restrict_mode,
    })
}

fn port_policy_to_proto(policy: &PortPolicy) -> RpcPortPolicy {
    RpcPortPolicy {
        ports: policy
            .ports
            .iter()
            .map(|(port, flags)| RpcPortAttrs {
                port: u32::from(*port),
                pp: flags.pp,
            })
            .collect(),
        restrict_mode: policy.restrict_mode,
    }
}

fn port_policy_view_to_proto(view: PortPolicyView) -> GetInstancePortPolicyResponse {
    let source = view.source().to_string();
    let effective = view.effective().map(port_policy_to_proto);
    GetInstancePortPolicyResponse {
        effective,
        source,
        instance_reported: view.instance_reported.as_ref().map(port_policy_to_proto),
        admin_override: view.admin_override.as_ref().map(port_policy_to_proto),
    }
}

fn build_store_status(
    name: &str,
    status: WaveKvNodeStatus,
    links: &[wavekv::sync::PeerLinkStatus],
    get_peer_last_seen: &impl Fn(u32) -> Vec<(u32, u64)>,
) -> StoreSyncStatus {
    StoreSyncStatus {
        name: name.to_string(),
        node_id: status.id,
        n_keys: status.n_kvs as u64,
        next_seq: status.next_seq,
        dirty: status.dirty,
        wal_enabled: status.wal,
        digest: status.digest,
        entries_merged: status.entries_merged,
        entries_rejected: status.entries_rejected,
        peers: status
            .peers
            .into_iter()
            .map(|p| {
                let last_seen = get_peer_last_seen(p.id)
                    .into_iter()
                    .map(|(node_id, timestamp)| LastSeenEntry { node_id, timestamp })
                    .collect();
                let link = links.iter().find(|l| l.id == p.id);
                ProtoPeerSyncStatus {
                    id: p.id,
                    local_ack: p.ack,
                    peer_ack: p.peer_ack,
                    last_seen,
                    heard_from: p.heard_from,
                    digest_mismatches: link.map(|l| l.digest_mismatches).unwrap_or(0),
                    consecutive_failures: link.map(|l| l.consecutive_failures).unwrap_or(0),
                }
            })
            .collect(),
    }
}

impl RpcCall<Proxy> for AdminRpcHandler {
    type PrpcService = AdminServer<Self>;

    fn construct(context: CallContext<'_, Proxy>) -> Result<Self> {
        Ok(AdminRpcHandler {
            state: context.state.clone(),
            remote_endpoint: context.remote_endpoint,
        })
    }
}

// ==================== Helper Functions ====================

fn generate_cred_id() -> String {
    use std::time::SystemTime;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    // Simple ID: timestamp + random suffix
    let random: u32 = rand::random();
    format!("{:x}{:08x}", ts, random)
}

fn dns_cred_to_proto(cred: DnsCredential) -> DnsCredentialInfo {
    let (provider_type, cf_api_token, cf_api_url) = match &cred.provider {
        DnsProvider::Cloudflare { api_token, api_url } => (
            "cloudflare".to_string(),
            redact_token(api_token),
            api_url.clone().unwrap_or_default(),
        ),
    };
    DnsCredentialInfo {
        id: cred.id,
        name: cred.name,
        provider_type,
        cf_api_token,
        cf_api_url,
        created_at: cred.created_at,
        updated_at: cred.updated_at,
        dns_txt_ttl: Some(cred.dns_txt_ttl),
        max_dns_wait: Some(cred.max_dns_wait.as_secs() as u32),
    }
}

/// Counted in characters: a byte index inside a multi-byte character would
/// panic on every read of a stored credential.
fn redact_token(token: &str) -> String {
    let count = token.chars().count();
    if count <= 8 {
        return "*".repeat(count);
    }
    let head: String = token.chars().take(4).collect();
    let tail: String = token.chars().skip(count - 4).collect();
    format!("{head}...{tail}")
}

/// Force-release the renew lock of a ZT domain under its normalized key,
/// returning that key.
fn force_release_zt_domain_cert_lock(
    kv_store: &crate::kv::KvStore,
    domain: &str,
) -> Result<String> {
    let domain = normalize_zt_domain(domain)?;
    kv_store.force_release_cert_lock(&domain)?;
    Ok(domain)
}

fn domain_subject(domain: &str) -> String {
    let normalized = normalize_zt_domain(domain);
    format!("domain {}", normalized.as_deref().unwrap_or(domain))
}

fn normalize_zt_domain(domain: &str) -> Result<String> {
    let domain = domain.trim().trim_end_matches('.');
    let domain = domain
        .strip_prefix("*.")
        .unwrap_or(domain)
        .to_ascii_lowercase();
    validate_zt_domain(&domain)?;
    Ok(domain)
}

fn validate_zt_domain(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        bail!("domain must be a non-empty ASCII DNS name of at most 253 bytes");
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            bail!("domain contains an invalid DNS label");
        }
    }
    Ok(())
}

/// Convert proto ZtDomainConfig to internal ZtDomainConfig
///
/// `current` is the challenge already stored for this domain, on an update.
/// An omitted `challenge` resolves to it rather than to the default, so a caller
/// that predates the field leaves it alone instead of downgrading the domain.
fn proto_to_zt_domain_config(
    proto: &ProtoZtDomainConfig,
    kv_store: &crate::kv::KvStore,
    current: Option<ChallengeKind>,
) -> Result<ZtDomainConfig> {
    // Normalize dns_cred_id: treat empty string as None (use default)
    let dns_cred_id = proto
        .dns_cred_id
        .as_ref()
        .filter(|s| !s.is_empty())
        .cloned();

    // Validate DNS credential if specified
    if let Some(ref cred_id) = dns_cred_id {
        kv_store
            .get_dns_credential(cred_id)?
            .context("specified dns credential not found")?;
    }

    let domain = normalize_zt_domain(&proto.domain)?;
    if proto.port == 0 {
        bail!("port must be between 1 and 65535");
    }

    let challenge = match proto.challenge.as_deref() {
        // Absent means "leave it as it is". UpdateZtDomain replaces the whole
        // record, so reading absence as the default would let any edit from a
        // caller that does not know the field -- a cached dashboard bundle, a
        // script, an older SDK -- downgrade a dns-persist-01 domain to dns-01
        // cluster-wide, after which its hand-published CAA naming
        // dns-persist-01 refuses every order. On an add there is nothing to
        // preserve, so it falls back to the historical default.
        None => current.unwrap_or_default(),
        // Present but empty is still the default: that is what an explicit
        // proto3 zero value carries, and every ZT domain predates the choice.
        Some("" | "dns-01") => ChallengeKind::Dns01,
        Some("dns-persist-01") => ChallengeKind::DnsPersist01,
        Some(other) => bail!("unsupported challenge {other:?}, expected dns-01 or dns-persist-01"),
    };

    Ok(ZtDomainConfig {
        domain,
        dns_cred_id,
        port: proto.port.try_into().context("port out of range")?,
        node: proto.node,
        priority: proto.priority,
        challenge,
    })
}

/// Convert internal ZtDomainConfig to proto ZtDomainInfo (with cert status)
///
/// `required_dns_records` is best effort: rendering it needs the ACME account
/// URI, and a domain whose ACME client cannot be built yet still has to be
/// listable. It comes back empty in that case rather than failing the call.
fn zt_domain_to_proto(
    config: ZtDomainConfig,
    kv_store: &crate::kv::KvStore,
    cert_resolver: &crate::cert_store::CertResolver,
    required_dns_records: Vec<String>,
) -> ZtDomainInfo {
    // Get certificate data for status
    let cert_data = kv_store.get_cert_data(&config.domain);
    let loaded_in_memory = cert_resolver.has_cert(&config.domain);

    let cert_status = Some(ZtDomainCertStatus {
        has_cert: cert_data.is_some(),
        not_after: cert_data.as_ref().map(|d| d.not_after).unwrap_or(0),
        issued_by: cert_data.as_ref().map(|d| d.issued_by).unwrap_or(0),
        issued_at: cert_data.as_ref().map(|d| d.issued_at).unwrap_or(0),
        loaded_in_memory,
    });

    let challenge = match config.challenge {
        ChallengeKind::Dns01 => "dns-01",
        ChallengeKind::DnsPersist01 => "dns-persist-01",
    };

    ZtDomainInfo {
        config: Some(ProtoZtDomainConfig {
            domain: config.domain,
            dns_cred_id: config.dns_cred_id,
            port: config.port.into(),
            node: config.node,
            priority: config.priority,
            challenge: Some(challenge.to_string()),
        }),
        cert_status,
        required_dns_records,
    }
}

/// Apply a partial certbot-config update to the stored record.
///
/// SetCertbotConfig is a merge: a field the operator leaves unset keeps its
/// stored value. That needs a readable base, and `global/certbot_config` is a
/// singleton with no delete RPC — so if an unreadable record simply failed the
/// call, the corruption would be permanent, and since `do_rotate_acme_credentials`
/// reads the same key it would keep RotateAcmeCredentials blocked along with it.
///
/// Merging into the defaults instead is not the answer either: `acme_url`
/// defaults to empty, which means Let's Encrypt production. An operator who hit
/// a corrupt record and then tuned `renew_interval` would silently move issuance
/// off their staging or private ACME server and start burning real rate limits —
/// exactly the switch the fail-closed reader exists to prevent.
///
/// So an unreadable record is repairable, but only by a request that states
/// every field. Nothing is ever inherited from a record we cannot read.
fn merge_certbot_config(
    stored: Result<GlobalCertbotConfig>,
    request: SetCertbotConfigRequest,
) -> Result<GlobalCertbotConfig> {
    let mut config = match stored {
        Ok(config) => config,
        Err(err) => {
            ensure!(
                request.renew_interval_secs.is_some()
                    && request.renew_before_expiration_secs.is_some()
                    && request.renew_timeout_secs.is_some()
                    && request.acme_url.is_some()
                    && request.issuer_domain_name.is_some(),
                "the stored certbot config is unreadable ({err:#}), so it can only be \
                 replaced as a whole: resend with renew_interval_secs, \
                 renew_before_expiration_secs, renew_timeout_secs, acme_url and \
                 issuer_domain_name all set"
            );
            warn!("certbot config is unreadable ({err:#}); replacing it wholesale");
            GlobalCertbotConfig::default()
        }
    };

    // Update only the fields that are specified
    if let Some(secs) = request.renew_interval_secs {
        config.renew_interval = Duration::from_secs(secs);
    }
    if let Some(secs) = request.renew_before_expiration_secs {
        config.renew_before_expiration = Duration::from_secs(secs);
    }
    if let Some(secs) = request.renew_timeout_secs {
        // Zero would abort every order before it starts, and the DNS wait is
        // derived from this value.
        ensure!(secs > 0, "renew_timeout_secs must be greater than zero");
        ensure!(
            secs <= MAX_RENEW_TIMEOUT_SECS,
            "renew_timeout_secs must be at most {MAX_RENEW_TIMEOUT_SECS}: half the renew \
             lock lease, so an order and the work around it finish before the lease expires \
             and another node may take over"
        );
        config.renew_timeout = Duration::from_secs(secs);
    }
    if let Some(url) = request.acme_url {
        config.acme_url = url;
    }
    if let Some(name) = request.issuer_domain_name {
        // Checked here rather than where it is used: it is written verbatim into
        // CAA records, and those are rewritten by deleting the old ones first,
        // so a value that cannot be a DNS name takes the zone's issuance
        // permission down with it. Stored as configured -- empty keeps meaning
        // the default -- but only once it is known to be usable.
        certbot::resolve_issuer_domain_name(&name).context("invalid issuer_domain_name")?;
        config.issuer_domain_name = name;
    }
    Ok(config)
}

#[cfg(test)]
mod dns_credential_url_tests {
    use super::*;
    use crate::config::{load_config_figment, Config, MutualConfig, TlsConfig};
    use crate::main_service::ProxyOptions;

    async fn gateway() -> (Proxy, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config: Config = load_config_figment(None).focus("core").extract().unwrap();
        config.sync.data_dir = dir.path().to_string_lossy().into_owned();
        config.wg.config_path = dir.path().join("wg.conf").to_string_lossy().into_owned();
        config.wg.interface = "wg-test-absent".into();
        let state = Proxy::new(ProxyOptions {
            config,
            my_app_id: b"test-app-id".to_vec(),
            tls_config: TlsConfig {
                certs: String::new(),
                key: String::new(),
                mutual: MutualConfig {
                    ca_certs: String::new(),
                },
            },
        })
        .await
        .unwrap();
        (state, dir)
    }

    fn api_url(state: &Proxy, id: &str) -> Option<String> {
        let cred = state.kv_store().get_dns_credential(id).unwrap().unwrap();
        let DnsProvider::Cloudflare { api_url, .. } = cred.provider;
        api_url
    }

    async fn create(state: &Proxy, url: Option<&str>) -> DnsCredentialInfo {
        AdminRpcHandler {
            state: state.clone(),
            remote_endpoint: None,
        }
        .create_dns_credential(CreateDnsCredentialRequest {
            name: "test".into(),
            provider_type: "cloudflare".into(),
            cf_api_token: "token".into(),
            cf_api_url: url.map(str::to_owned),
            ..Default::default()
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn create_blank_cloudflare_url_stores_none() {
        let (state, _dir) = gateway().await;
        for url in ["", " \t\n"] {
            let cred = create(&state, Some(url)).await;
            assert_eq!(api_url(&state, &cred.id), None, "URL: {url:?}");
        }
    }

    #[tokio::test]
    async fn update_blank_cloudflare_url_clears_the_override() {
        let (state, _dir) = gateway().await;
        for url in ["", " \t\n"] {
            let cred = create(&state, Some("http://localhost:8080/client/v4")).await;
            AdminRpcHandler {
                state: state.clone(),
                remote_endpoint: None,
            }
            .update_dns_credential(UpdateDnsCredentialRequest {
                id: cred.id.clone(),
                cf_api_url: Some(url.into()),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(api_url(&state, &cred.id), None, "URL: {url:?}");
        }
    }

    #[tokio::test]
    async fn omitted_cloudflare_url_preserves_partial_update_semantics() {
        let (state, _dir) = gateway().await;
        let cred = create(&state, None).await;
        assert_eq!(api_url(&state, &cred.id), None);

        let custom = "http://localhost:8080/client/v4";
        let cred = create(&state, Some(custom)).await;
        assert_eq!(api_url(&state, &cred.id).as_deref(), Some(custom));
        AdminRpcHandler {
            state: state.clone(),
            remote_endpoint: None,
        }
        .update_dns_credential(UpdateDnsCredentialRequest {
            id: cred.id.clone(),
            name: Some("renamed".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(api_url(&state, &cred.id).as_deref(), Some(custom));

        let replacement = "https://proxy.example/client/v4";
        AdminRpcHandler {
            state: state.clone(),
            remote_endpoint: None,
        }
        .update_dns_credential(UpdateDnsCredentialRequest {
            id: cred.id.clone(),
            cf_api_url: Some(replacement.into()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(api_url(&state, &cred.id).as_deref(), Some(replacement));
    }
}

#[cfg(test)]
mod certbot_config_tests {
    use super::*;

    fn stored() -> GlobalCertbotConfig {
        GlobalCertbotConfig {
            renew_interval: Duration::from_secs(3600),
            acme_url: "https://acme-staging.example/directory".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn a_partial_update_keeps_the_fields_it_does_not_mention() {
        let merged = merge_certbot_config(
            Ok(stored()),
            SetCertbotConfigRequest {
                renew_timeout_secs: Some(60),
                ..Default::default()
            },
        )
        .expect("a readable record merges");
        assert_eq!(merged.renew_timeout, Duration::from_secs(60));
        assert_eq!(merged.acme_url, stored().acme_url);
    }

    #[test]
    fn an_explicit_empty_acme_url_clears_the_override() {
        let merged = merge_certbot_config(
            Ok(stored()),
            SetCertbotConfigRequest {
                acme_url: Some(String::new()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(merged.acme_url.is_empty());
        assert_eq!(merged.renew_interval, stored().renew_interval);
    }

    #[test]
    fn a_partial_update_cannot_repair_an_unreadable_record() {
        // Falling back to the defaults here would reset `acme_url` to empty,
        // silently moving issuance to Let's Encrypt production.
        let err = merge_certbot_config(
            Err(anyhow::anyhow!("corrupt record")),
            SetCertbotConfigRequest {
                renew_interval_secs: Some(60),
                ..Default::default()
            },
        )
        .expect_err("a partial update must not inherit from an unreadable record");
        assert!(err.to_string().contains("acme_url"), "{err:#}");
    }

    #[test]
    fn a_complete_request_replaces_an_unreadable_record() {
        // The only repair path: no field is inherited, so nothing is guessed.
        let merged = merge_certbot_config(
            Err(anyhow::anyhow!("corrupt record")),
            SetCertbotConfigRequest {
                renew_interval_secs: Some(60),
                renew_before_expiration_secs: Some(86400),
                renew_timeout_secs: Some(30),
                acme_url: Some("https://acme-staging.example/directory".to_string()),
                issuer_domain_name: Some("pebble.letsencrypt.org".to_string()),
            },
        )
        .expect("a complete request replaces the record");
        assert_eq!(merged.renew_interval, Duration::from_secs(60));
        assert_eq!(merged.acme_url, "https://acme-staging.example/directory");
        assert_eq!(merged.issuer_domain_name, "pebble.letsencrypt.org");
    }

    /// Repairing from the defaults would reset the issuer name to empty --
    /// Let's Encrypt -- for a deployment pointed at another CA, which then
    /// publishes CAA and validation records naming a CA its orders never reach.
    /// That is the same hazard `acme_url` is in the required set for.
    #[test]
    fn repairing_an_unreadable_record_cannot_forget_the_issuer_name() {
        let err = merge_certbot_config(
            Err(anyhow::anyhow!("corrupt record")),
            SetCertbotConfigRequest {
                renew_interval_secs: Some(60),
                renew_before_expiration_secs: Some(86400),
                renew_timeout_secs: Some(30),
                acme_url: Some("https://pebble.example/dir".to_string()),
                issuer_domain_name: None,
            },
        )
        .expect_err("a repair that omits the issuer name must be refused");
        assert!(err.to_string().contains("issuer_domain_name"), "{err:#}");
    }

    /// The name is written verbatim into CAA records, and writing them deletes
    /// the records they replace, so a value that cannot be a DNS name is
    /// refused where it is set rather than where it would corrupt a zone.
    #[test]
    fn a_malformed_issuer_name_is_refused() {
        let err = merge_certbot_config(
            Ok(stored()),
            SetCertbotConfigRequest {
                issuer_domain_name: Some("lets encrypt.org".to_string()),
                ..Default::default()
            },
        )
        .expect_err("a name with a space must be refused");
        assert!(err.to_string().contains("issuer_domain_name"), "{err:#}");
    }

    /// Zero would abort every order before it began, and the DNS wait is
    /// derived from this value.
    #[test]
    fn a_zero_renew_timeout_is_refused() {
        let err = merge_certbot_config(
            Ok(stored()),
            SetCertbotConfigRequest {
                renew_timeout_secs: Some(0),
                ..Default::default()
            },
        )
        .expect_err("a zero renew timeout must be refused");
        assert!(err.to_string().contains("renew_timeout_secs"), "{err:#}");
    }

    #[test]
    fn a_renew_timeout_beyond_half_the_lease_is_refused() {
        let set = |secs| {
            merge_certbot_config(
                Ok(stored()),
                SetCertbotConfigRequest {
                    renew_timeout_secs: Some(secs),
                    ..Default::default()
                },
            )
        };
        set(MAX_RENEW_TIMEOUT_SECS).expect("the bound itself is accepted");
        let err = set(MAX_RENEW_TIMEOUT_SECS + 1).expect_err("past the bound must be refused");
        assert!(err.to_string().contains("renew_timeout_secs"), "{err:#}");
    }

    /// The name the CA is known by has to be settable, or a deployment pointed
    /// at a non-Let's-Encrypt ACME server publishes records naming the wrong CA
    /// with no way to correct them.
    #[test]
    fn the_issuer_domain_name_round_trips() {
        let merged = merge_certbot_config(
            Ok(stored()),
            SetCertbotConfigRequest {
                issuer_domain_name: Some("pebble.letsencrypt.org".to_string()),
                ..Default::default()
            },
        )
        .expect("a partial update keeps the rest");
        assert_eq!(merged.issuer_domain_name, "pebble.letsencrypt.org");
        assert_eq!(merged.acme_url, stored().acme_url);
    }
}

/// An omitted `challenge` has to mean "leave it as it is", or every caller that
/// predates the field silently downgrades a dns-persist-01 domain.
#[cfg(test)]
mod zt_domain_challenge_tests {
    use super::*;

    fn kv_store(dir: &std::path::Path) -> crate::kv::KvStore {
        crate::kv::KvStore::new(1, vec![], dir, None).expect("failed to create kv store")
    }

    fn request(challenge: Option<&str>) -> ProtoZtDomainConfig {
        ProtoZtDomainConfig {
            domain: "example.com".to_string(),
            dns_cred_id: None,
            port: 443,
            node: None,
            priority: 7,
            challenge: challenge.map(ToString::to_string),
        }
    }

    /// The case the field is `optional` for: a cached dashboard bundle, a curl
    /// script, or an older SDK edits an unrelated field and must not take the
    /// domain's challenge down with it.
    #[test]
    fn an_omitted_challenge_keeps_the_stored_one() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let config = proto_to_zt_domain_config(
            &request(None),
            &kv_store(dir.path()),
            Some(ChallengeKind::DnsPersist01),
        )
        .expect("an update without a challenge is valid");
        assert_eq!(config.challenge, ChallengeKind::DnsPersist01);
        assert_eq!(config.priority, 7);
    }

    /// On an add there is no stored value to preserve, so absence is the
    /// historical default rather than an error.
    #[test]
    fn an_omitted_challenge_on_an_add_is_dns01() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let config = proto_to_zt_domain_config(&request(None), &kv_store(dir.path()), None)
            .expect("an add without a challenge is valid");
        assert_eq!(config.challenge, ChallengeKind::Dns01);
    }

    /// Preserving an omitted value must not make the field unsettable: a caller
    /// that names dns-01 is asking to switch back, and gets it.
    #[test]
    fn an_explicit_challenge_overrides_the_stored_one() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let store = kv_store(dir.path());
        let config = proto_to_zt_domain_config(
            &request(Some("dns-01")),
            &store,
            Some(ChallengeKind::DnsPersist01),
        )
        .expect("an explicit challenge is valid");
        assert_eq!(config.challenge, ChallengeKind::Dns01);

        let config = proto_to_zt_domain_config(
            &request(Some("dns-persist-01")),
            &store,
            Some(ChallengeKind::Dns01),
        )
        .expect("an explicit challenge is valid");
        assert_eq!(config.challenge, ChallengeKind::DnsPersist01);
    }

    /// An explicit empty string is what a proto3 zero value carries, and every
    /// ZT domain predates the choice, so it still reads as the default.
    #[test]
    fn an_explicitly_empty_challenge_is_the_default() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let config = proto_to_zt_domain_config(
            &request(Some("")),
            &kv_store(dir.path()),
            Some(ChallengeKind::DnsPersist01),
        )
        .expect("an empty challenge is valid");
        assert_eq!(config.challenge, ChallengeKind::Dns01);
    }

    /// An unrecognized value is refused rather than silently defaulted: a typo
    /// that read as dns-01 would be the downgrade this field exists to prevent.
    #[test]
    fn an_unknown_challenge_is_refused() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let err = proto_to_zt_domain_config(
            &request(Some("dns-persist-02")),
            &kv_store(dir.path()),
            None,
        )
        .expect_err("an unknown challenge must be refused");
        assert!(err.to_string().contains("dns-persist-02"), "{err:#}");
    }
}

#[cfg(test)]
mod zt_domain_tests {
    use super::validate_zt_domain;

    #[test]
    fn accepts_a_dns_domain() {
        validate_zt_domain("service.example.com").unwrap();
    }

    #[test]
    fn rejects_empty_and_invalid_dns_domains() {
        for domain in [
            "",
            ".example.com",
            "example..com",
            "-bad.example",
            "bad-.example",
        ] {
            assert!(
                validate_zt_domain(domain).is_err(),
                "{domain} should be rejected"
            );
        }
    }
}

#[cfg(test)]
mod wavekv_status_tests {
    use super::{build_store_status, WaveKvNodeStatus};
    use wavekv::{node::PeerStatus, sync::PeerLinkStatus};

    #[test]
    fn wavekv_status_preserves_store_and_peer_telemetry() {
        let status = WaveKvNodeStatus {
            id: 1,
            n_kvs: 3,
            next_seq: 11,
            dirty: true,
            wal: true,
            digest: "deadbeef".to_string(),
            entries_merged: 17,
            entries_rejected: 2,
            peers: vec![PeerStatus {
                id: 7,
                ack: 5,
                peer_ack: 4,
                heard_from: true,
            }],
        };
        let links = vec![PeerLinkStatus {
            id: 7,
            protocol: "v2",
            digest_mismatches: 3,
            consecutive_failures: 6,
        }];

        let proto = build_store_status("persistent", status, &links, &|peer| {
            assert_eq!(peer, 7);
            vec![(2, 1234)]
        });

        assert_eq!(proto.name, "persistent");
        assert_eq!(proto.node_id, 1);
        assert_eq!(proto.n_keys, 3);
        assert_eq!(proto.next_seq, 11);
        assert!(proto.dirty);
        assert!(proto.wal_enabled);
        assert_eq!(proto.digest, "deadbeef");
        assert_eq!(proto.entries_merged, 17);
        assert_eq!(proto.entries_rejected, 2);
        assert_eq!(proto.peers.len(), 1);

        let peer = &proto.peers[0];
        assert_eq!(peer.id, 7);
        assert_eq!(peer.local_ack, 5);
        assert_eq!(peer.peer_ack, 4);
        assert!(peer.heard_from);
        assert_eq!(peer.digest_mismatches, 3);
        assert_eq!(peer.consecutive_failures, 6);
        assert_eq!(peer.last_seen.len(), 1);
        assert_eq!(peer.last_seen[0].node_id, 2);
        assert_eq!(peer.last_seen[0].timestamp, 1234);
    }
}

#[cfg(test)]
mod set_instance_ready_tests {
    use dstack_gateway_rpc::SetInstanceReadyRequest;

    /// prpc gives every generated field `#[serde(default)]`, and serde ignores
    /// keys it does not know. A plain proto3 `bool ready` therefore turns both
    /// "I forgot the field" and "I misspelled the field" into a 200 that pulls
    /// the instance out of rotation. `optional` keeps absent distinguishable so
    /// the handler can refuse it.
    #[test]
    fn an_omitted_ready_stays_distinguishable_from_a_gate_off() {
        let omitted: SetInstanceReadyRequest =
            serde_json::from_str(r#"{"instance_id": "abc"}"#).expect("decodes");
        assert_eq!(omitted.ready, None, "absent must not decode as false");

        let misspelled: SetInstanceReadyRequest =
            serde_json::from_str(r#"{"instance_id": "abc", "redy": true}"#).expect("decodes");
        assert_eq!(
            misspelled.ready, None,
            "an unknown key is dropped, so this is the omitted case too"
        );

        let explicit: SetInstanceReadyRequest =
            serde_json::from_str(r#"{"instance_id": "abc", "ready": false}"#).expect("decodes");
        assert_eq!(
            explicit.ready,
            Some(false),
            "a stated false still gates off"
        );
    }
}

#[cfg(test)]
mod redact_token_tests {
    use super::redact_token;

    #[test]
    fn redacts_by_character() {
        assert_eq!(redact_token("0123456789abcdef"), "0123...cdef");
        assert_eq!(redact_token("12345678"), "********");
        assert_eq!(redact_token("abcé12345"), "abcé...2345");
    }
}

#[cfg(test)]
mod cert_lock_admin_tests {
    use super::force_release_zt_domain_cert_lock;
    use crate::kv::KvStore;

    #[test]
    fn force_release_uses_the_key_the_lock_was_taken_under() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let kv = KvStore::new(1, vec![], dir.path(), None).expect("failed to create kv store");
        assert!(kv.try_acquire_cert_lock("app.example.com", 600).is_some());

        force_release_zt_domain_cert_lock(&kv, "APP.example.com.")
            .expect("force release should succeed");

        assert!(
            kv.try_acquire_cert_lock("app.example.com", 600).is_some(),
            "the lock must actually be released, not merely reported released"
        );
    }
}
