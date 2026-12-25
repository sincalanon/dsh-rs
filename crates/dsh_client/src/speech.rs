//! Speech recognition over `speech/*`, ported from `packages/dsh_client`'s
//! `speech_api.dart`.

use crate::DshClient;
use base64::Engine as _;
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string};
use serde_json::{json, Map, Value};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeechProviderView {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub languages: Vec<String>,
    pub default_language: Option<String>,
    pub needs_prepare: bool,
    pub prepared: bool,
    pub preparing: bool,
    pub can_cancel_preparation: bool,
    pub download_sources: Vec<String>,
    pub default_download_source: Option<String>,
    pub error: Option<String>,
}

impl SpeechProviderView {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(SpeechProviderView {
            id: as_string(map.get("id"))?.to_string(),
            name: as_string(map.get("name")).unwrap_or("").to_string(),
            description: as_string(map.get("description")).map(str::to_string),
            kind: as_string(map.get("kind")).unwrap_or("").to_string(),
            languages: as_list_or_empty(map.get("languages"))
                .iter()
                .filter_map(|v| as_string(Some(v)).map(str::to_string))
                .collect(),
            default_language: as_string(map.get("defaultLanguage")).map(str::to_string),
            needs_prepare: map.get("needsPrepare") == Some(&Value::Bool(true)),
            prepared: map.get("prepared") == Some(&Value::Bool(true)),
            preparing: map.get("preparing") == Some(&Value::Bool(true)),
            can_cancel_preparation: map.get("canCancelPreparation") == Some(&Value::Bool(true)),
            download_sources: as_list_or_empty(map.get("downloadSources"))
                .iter()
                .filter_map(|v| as_string(Some(v)).map(str::to_string))
                .collect(),
            default_download_source: as_string(map.get("defaultDownloadSource")).map(str::to_string),
            error: as_string(map.get("error")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeechPreparation {
    pub provider_id: String,
    pub state: String,
    pub download_source: Option<String>,
    pub error: Option<String>,
}

impl SpeechPreparation {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(SpeechPreparation {
            provider_id: as_string(map.get("providerId"))?.to_string(),
            state: as_string(map.get("state")).unwrap_or("").to_string(),
            download_source: as_string(map.get("downloadSource")).map(str::to_string),
            error: as_string(map.get("error")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeechCatalog {
    pub providers: Vec<SpeechProviderView>,
    pub selected_provider_id: Option<String>,
    pub language: Option<String>,
    pub preparations: Vec<SpeechPreparation>,
}

impl SpeechCatalog {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(SpeechCatalog {
            providers: as_list_or_empty(map.get("providers"))
                .iter()
                .filter_map(SpeechProviderView::from_json)
                .collect(),
            selected_provider_id: as_string(map.get("selectedProviderId")).map(str::to_string),
            language: as_string(map.get("language")).map(str::to_string),
            preparations: as_list_or_empty(map.get("preparations"))
                .iter()
                .filter_map(SpeechPreparation::from_json)
                .collect(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpeechTranscript {
    pub text: String,
    pub audio_seconds: f64,
}

impl DshClient {
    /// Local routing only; `speech_catalog` checks the connected Host.
    pub fn can_transcribe(&self) -> bool {
        self.supports_endpoint("speech/catalog") && self.supports_endpoint("speech/transcribe")
    }

    /// `speech/catalog`; `None` when this endpoint is absent or the carrier
    /// cannot reach speech. Service lifecycle, permission and protocol
    /// failures stay visible.
    pub async fn speech_catalog(&self) -> DshResult<Option<SpeechCatalog>> {
        const ENDPOINT: &str = "speech/catalog";
        if !self.can_transcribe() {
            return Ok(None);
        }
        match self.rpc().call(ENDPOINT, Default::default(), None).await {
            Ok(value) => Ok(value.as_ref().and_then(SpeechCatalog::from_json)),
            Err(DshError::Remote(error))
                if error.code == "gateway/lookup-not-found"
                    && (error.details.get("endpoint").is_none()
                        || error.details.get("endpoint").and_then(Value::as_str) == Some(ENDPOINT)) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// `speech/prepare`: starts (or joins) the Host-owned preparation of
    /// `provider_id` and returns at once; progress shows in `speech_catalog`.
    /// `download_source` must be one of the provider's `downloadSources`.
    pub async fn prepare_speech(&self, provider_id: &str, download_source: Option<&str>) -> DshResult<()> {
        let mut args = Map::new();
        args.insert("providerId".into(), Value::String(provider_id.into()));
        if let Some(source) = download_source {
            args.insert(
                "options".into(),
                Value::Object(json!({"downloadSource": source}).as_object().unwrap().clone()),
            );
        }
        self.rpc().call("speech/prepare", args, None).await?;
        Ok(())
    }

    /// `speech/cancelPreparation`: returns after the preparation settled.
    /// Completed readiness stays.
    pub async fn cancel_speech_preparation(
        &self,
        provider_id: &str,
        timeout: Option<Duration>,
    ) -> DshResult<()> {
        self.rpc()
            .call(
                "speech/cancelPreparation",
                json!({"providerId": provider_id}).as_object().unwrap().clone(),
                timeout,
            )
            .await?;
        Ok(())
    }

    /// `speech/configure`: saves the default recognizer and language hint.
    pub async fn configure_speech(
        &self,
        provider_id: Option<&str>,
        language: Option<&str>,
    ) -> DshResult<()> {
        let mut patch = Map::new();
        if let Some(id) = provider_id {
            patch.insert("providerId".into(), Value::String(id.into()));
        }
        if let Some(language) = language {
            patch.insert("language".into(), Value::String(language.into()));
        }
        self.rpc()
            .call(
                "speech/configure",
                json!({"patch": Value::Object(patch)})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(())
    }

    /// `speech/transcribe` for one canonical 16 kHz mono PCM16 WAV recording.
    pub async fn transcribe(
        &self,
        wav: &[u8],
        provider_id: Option<&str>,
        language: Option<&str>,
        timeout: Option<Duration>,
    ) -> DshResult<SpeechTranscript> {
        let mut request = Map::new();
        request.insert(
            "audioBase64".into(),
            Value::String(base64::engine::general_purpose::STANDARD.encode(wav)),
        );
        if let Some(id) = provider_id {
            request.insert("providerId".into(), Value::String(id.into()));
        }
        if let Some(language) = language {
            request.insert("language".into(), Value::String(language.into()));
        }
        let value = self
            .rpc()
            .call(
                "speech/transcribe",
                json!({"request": Value::Object(request)})
                    .as_object()
                    .unwrap()
                    .clone(),
                timeout,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(SpeechTranscript {
            text: as_string(map.get("text")).unwrap_or("").trim().to_string(),
            audio_seconds: as_int(map.get("audioSeconds"))
                .map(|n| n as f64)
                .unwrap_or(0.0),
        })
    }
}
