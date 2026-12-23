// SPDX-FileCopyrightText: © 2024 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use dstack_types::KEY_PROVIDER_MAX_FRAME_SIZE;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::sealing::XWING_PUBLIC_KEY_SIZE;

#[derive(Debug, Serialize, Deserialize)]
pub struct QuoteRequest {
    pub quote: Vec<u8>,
    /// The guest's X-Wing public key, bound to the quote by
    /// `report_data[32..64]`. Old providers ignore it and answer with a legacy
    /// sealed box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xwing_public_key: Option<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QuoteResponse {
    pub encrypted_key: Vec<u8>,
    pub provider_quote: Vec<u8>,
    /// How `encrypted_key` is sealed: empty for the legacy libsodium sealed
    /// box, or [`crate::sealing::KEM_XWING`].
    #[serde(default)]
    pub kem: String,
    /// The HPKE encapsulated key; empty for the legacy format.
    #[serde(default)]
    pub enc: Vec<u8>,
}

pub async fn get_key(request: &QuoteRequest, address: IpAddr, port: u16) -> Result<QuoteResponse> {
    if request.quote.len() > 1024 * 1024 {
        bail!("Quote is too long");
    }
    if let Some(key) = &request.xwing_public_key {
        if key.len() != XWING_PUBLIC_KEY_SIZE {
            bail!(
                "X-Wing public key is {} bytes; expected {XWING_PUBLIC_KEY_SIZE}",
                key.len()
            );
        }
    }
    let mut tcp_stream = TcpStream::connect((address, port))
        .await
        .context("Failed to connect to key provider")?;
    let serialized = serde_json::to_vec(request)?;
    let length = serialized.len() as u32;
    tcp_stream
        .write_all(&length.to_be_bytes())
        .await
        .context("Failed to write length")?;
    tcp_stream
        .write_all(&serialized)
        .await
        .context("Failed to write payload")?;

    let mut response_length = [0; 4];
    tcp_stream
        .read_exact(&mut response_length)
        .await
        .context("Failed to read response length")?;
    let response_length = u32::from_be_bytes(response_length) as usize;
    if response_length > KEY_PROVIDER_MAX_FRAME_SIZE {
        bail!("key provider response is {response_length} bytes; maximum is {KEY_PROVIDER_MAX_FRAME_SIZE}");
    }
    let mut response = vec![0; response_length];
    tcp_stream
        .read_exact(&mut response)
        .await
        .context("Failed to read response")?;
    let response: QuoteResponse =
        serde_json::from_slice(&response).context("Failed to deserialize response")?;
    Ok(response)
}
