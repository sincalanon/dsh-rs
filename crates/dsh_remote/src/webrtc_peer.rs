//! `RemotePeerConnection` over the `webrtc` crate: one ordered DataChannel
//! named `dsh`, offer/answer/ICE trickle, `getStats()` for path selection.

use crate::peer_connection::{
    RemoteIceServer, RemoteIceTransportPolicy, RemotePeerConnection, REMOTE_DATA_CHANNEL_LABEL,
};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

pub struct WebRtcPeerConnection {
    pc: Arc<RTCPeerConnection>,
    channel: Mutex<Option<Arc<webrtc::data_channel::RTCDataChannel>>>,
    closed: std::sync::atomic::AtomicBool,
}

impl WebRtcPeerConnection {
    /// Creates a peer connection and registers the handlers. Local ICE
    /// candidates trickle through `on_ice_candidate`; `on_open` fires when
    /// the DataChannel opens; `on_message` receives binary messages;
    /// `on_closed` fires on ICE/DTLS failure or close.
    pub async fn new(
        ice_servers: &[RemoteIceServer],
        ice_transport_policy: RemoteIceTransportPolicy,
        on_ice_candidate: Arc<dyn Fn(Map<String, Value>) + Send + Sync>,
        on_open: Arc<dyn Fn() + Send + Sync>,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_closed: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<Arc<Self>, String> {
        let api = APIBuilder::new().build();
        let configuration = RTCConfiguration {
            ice_servers: ice_servers
                .iter()
                .map(|server| RTCIceServer {
                    urls: server.urls.clone(),
                    username: server.username.clone().unwrap_or_default(),
                    credential: server.credential.clone().unwrap_or_default(),
                })
                .collect(),
            ice_transport_policy: match ice_transport_policy {
                RemoteIceTransportPolicy::All => webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy::All,
                RemoteIceTransportPolicy::Relay => webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy::Relay,
            },
            ..Default::default()
        };
        let pc = Arc::new(api.new_peer_connection(configuration).await.map_err(|e| e.to_string())?);
        let this = Arc::new(WebRtcPeerConnection {
            pc: pc.clone(),
            channel: Mutex::new(None),
            closed: std::sync::atomic::AtomicBool::new(false),
        });
        {
            let this = this.clone();
            pc.on_ice_candidate(Box::new(move |candidate| {
                let on_ice_candidate = on_ice_candidate.clone();
                Box::pin(async move {
                    if let Some(candidate) = candidate {
                        if let Ok(init) = candidate.to_json() {
                            let mut map = Map::new();
                            map.insert("candidate".into(), Value::String(init.candidate));
                            if let Some(mid) = init.sdp_mid {
                                map.insert("sdpMid".into(), Value::String(mid));
                            }
                            if let Some(index) = init.sdp_mline_index {
                                map.insert("sdpMLineIndex".into(), Value::Number(index.into()));
                            }
                            if let Some(fragment) = init.username_fragment {
                                map.insert("usernameFragment".into(), Value::String(fragment));
                            }
                            on_ice_candidate(map);
                        }
                    }
                    let _ = this;
                })
            }));
        }
        {
            let this = this.clone();
            let on_closed = on_closed.clone();
            pc.on_peer_connection_state_change(Box::new(move |state| {
                let this = this.clone();
                let on_closed = on_closed.clone();
                Box::pin(async move {
                    if matches!(
                        state,
                        webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState::Failed
                            | webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState::Closed
                    ) {
                        on_closed(format!("{state:?}"));
                        let _ = this;
                    }
                })
            }));
        }
        {
            let pc = pc.clone();
            let on_open = on_open.clone();
            let on_message = on_message.clone();
            pc.on_data_channel(Box::new(move |channel| {
                let on_open = on_open.clone();
                let on_message = on_message.clone();
                Box::pin(async move {
                    channel.on_open(Box::new(move || {
                        on_open();
                        Box::pin(async {})
                    }));
                    channel.on_message(Box::new(move |message| {
                        let on_message = on_message.clone();
                        Box::pin(async move {
                            if !message.is_string {
                                on_message(message.data.to_vec());
                            }
                        })
                    }));
                })
            }));
        }
        Ok(this)
    }

    async fn create_data_channel(&self) -> Result<Arc<webrtc::data_channel::RTCDataChannel>, String> {
        let init = RTCDataChannelInit {
            ordered: Some(true),
            ..Default::default()
        };
        let channel = self
            .pc
            .create_data_channel(REMOTE_DATA_CHANNEL_LABEL, Some(init))
            .await
            .map_err(|e| e.to_string())?;
        *self.channel.lock().unwrap() = Some(channel.clone());
        Ok(channel)
    }
}

#[async_trait::async_trait]
impl RemotePeerConnection for WebRtcPeerConnection {
    async fn create_offer(&self, channel_label: &str) -> Result<String, String> {
        if channel_label != REMOTE_DATA_CHANNEL_LABEL {
            return Err(format!(
                "unexpected channel label {channel_label:?}; expected {REMOTE_DATA_CHANNEL_LABEL:?}"
            ));
        }
        let _ = self.create_data_channel().await?;
        let offer = self.pc.create_offer(None).await.map_err(|e| e.to_string())?;
        self.pc
            .set_local_description(offer.clone())
            .await
            .map_err(|e| e.to_string())?;
        Ok(offer.sdp)
    }

    async fn set_answer(&self, sdp: &str) -> Result<(), String> {
        let answer = RTCSessionDescription::answer(sdp.to_string()).map_err(|e| e.to_string())?;
        self.pc
            .set_remote_description(answer)
            .await
            .map_err(|e| e.to_string())
    }

    async fn add_ice_candidate(&self, candidate: Map<String, Value>) -> Result<(), String> {
        let init = RTCIceCandidateInit {
            candidate: candidate
                .get("candidate")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_default(),
            sdp_mid: candidate.get("sdpMid").and_then(Value::as_str).map(str::to_string),
            sdp_mline_index: candidate
                .get("sdpMLineIndex")
                .and_then(Value::as_i64)
                .map(|n| n as u16),
            username_fragment: candidate
                .get("usernameFragment")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        self.pc
            .add_ice_candidate(init)
            .await
            .map_err(|e| e.to_string())
    }

    async fn send(&self, data: &[u8]) -> Result<(), String> {
        let Some(channel) = self.channel.lock().unwrap().clone() else {
            return Err("DataChannel not created".into());
        };
        channel
            .send(&data.to_vec().into())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn stats(&self) -> Result<Vec<Map<String, Value>>, String> {
        let reports = self.pc.get_stats().await;
        let value = serde_json::to_value(&reports).map_err(|e| e.to_string())?;
        let Some(root) = value.as_object() else {
            return Err("stats report is not an object".into());
        };
        let mut out = Vec::new();
        for (id, report) in root {
            let Some(map) = report.as_object() else {
                continue;
            };
            let mut entry = Map::new();
            entry.insert("id".into(), Value::String(id.clone()));
            for (key, value) in map {
                entry.insert(key.clone(), value.clone());
            }
            out.push(entry);
        }
        Ok(out)
    }

    async fn close(&self) {
        if self.closed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let channel = self.channel.lock().unwrap().clone();
        if let Some(channel) = channel {
            let _ = channel.close().await;
        }
        let _ = self.pc.close().await;
    }
}
