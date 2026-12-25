//! Provider settings and message actions over a recording mock carrier.

use async_trait::async_trait;
use dsh_client::messages::*;
use dsh_client::providers::*;
use dsh_client::DshClient;
use dsh_core::carrier::{Carrier, MuxLink, MuxOptions};
use dsh_core::error::{DshError, DshResult};
use dsh_core::rpc::RpcResult;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct RecordingCarrier {
    calls: Mutex<Vec<(String, Map<String, Value>)>>,
    responses: Mutex<std::collections::HashMap<String, Value>>,
}

impl RecordingCarrier {
    fn new() -> Arc<Self> {
        Arc::new(RecordingCarrier {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn respond(&self, endpoint: &str, value: Value) {
        self.responses
            .lock()
            .unwrap()
            .insert(endpoint.to_string(), value);
    }
}

#[async_trait]
impl Carrier for RecordingCarrier {
    fn kind(&self) -> &str {
        "mock"
    }

    async fn call(
        &self,
        endpoint: &str,
        args: Map<String, Value>,
        _timeout: Option<Duration>,
    ) -> DshResult<RpcResult> {
        self.calls.lock().unwrap().push((endpoint.to_string(), args));
        Ok(RpcResult::Ok(
            self.responses
                .lock()
                .unwrap()
                .get(endpoint)
                .cloned(),
        ))
    }

    async fn open_link(&self, _options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>> {
        Err(DshError::Transport {
            message: "no links in tests".into(),
            cause: None,
        })
    }

    async fn close(&self) {}
}

fn client(carrier: &Arc<RecordingCarrier>) -> Arc<DshClient> {
    Arc::new(DshClient::with_carrier(carrier.clone(), MuxOptions::default()))
}

#[tokio::test]
async fn save_provider_sends_settings_op() {
    let carrier = RecordingCarrier::new();
    carrier.respond(
        "settings/mutate",
        json!({
            "ns": "llm-pi-ai",
            "value": {"providers": {"deepseek": {"displayName": "DeepSeek", "models": [{"id": "deepseek-chat"}]}}},
            "revision": 7
        }),
    );
    let client = client(&carrier);
    let profile = ProviderProfile {
        route: "deepseek".into(),
        display_name: Some("DeepSeek".into()),
        api: Some("openai-completions".into()),
        base_url: Some("https://api.deepseek.com".into()),
        api_key_env: Some("DEEPSEEK_API_KEY".into()),
        models: vec![ProviderModelSpec {
            id: "deepseek-chat".into(),
            name: None,
            reasoning_efforts: vec![],
            context_window: None,
            max_tokens: None,
            input: vec![],
            extra: Map::new(),
        }],
        model_overrides: Map::new(),
        headers: std::collections::HashMap::new(),
        extra: Map::new(),
    };
    let settings = client.save_provider(&profile, Some(3)).await.unwrap();
    assert_eq!(settings.section.revision, 7);
    assert!(settings.providers.contains_key("deepseek"));
    let calls = carrier.calls.lock().unwrap();
    assert_eq!(calls[0].0, "settings/mutate");
    assert_eq!(calls[0].1["ns"], "llm-pi-ai");
    assert_eq!(calls[0].1["expectedRevision"], 3);
    let ops = calls[0].1["ops"].as_array().unwrap();
    assert_eq!(ops[0]["op"], "set");
    assert_eq!(ops[0]["path"], json!(["providers", "deepseek"]));
}

#[tokio::test]
async fn discover_models_uses_headers_variant() {
    let carrier = RecordingCarrier::new();
    carrier.respond(
        "llm/discoverModelsWithHeaders",
        json!([{"id": "m1", "name": "Model One"}]),
    );
    let client = client(&carrier);
    let mut headers = std::collections::HashMap::new();
    headers.insert("X-Key".into(), "v".into());
    let models = client
        .discover_models(
            PI_AI_SETTINGS_NS,
            None,
            Some("https://example.com"),
            Some(ProviderApi::OpenaiCompletions),
            Some("key"),
            Some(&headers),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].id, "m1");
    let calls = carrier.calls.lock().unwrap();
    assert_eq!(calls[0].0, "llm/discoverModelsWithHeaders");
    assert_eq!(calls[0].1["request"]["headers"][0]["name"], "X-Key");
}

#[tokio::test]
async fn fork_at_drops_inherited_queue_and_bumps_title() {
    let carrier = RecordingCarrier::new();
    carrier.respond("session/fork", json!({"sessionId": "child-1"}));
    carrier.respond(
        "session/projections",
        json!({
            "asOfSeq": 5,
            "values": {
                "title": "Research",
                "inbox": {
                    "next-step": [{"id": "q1"}],
                    "next-turn": [{"id": "q2"}]
                }
            }
        }),
    );
    carrier.respond("session/rename", json!({"title": "Research (1)"}));
    let client = client(&carrier);
    let outcome = client.fork_at("parent", 42, Some("Research"), true).await.unwrap();
    assert_eq!(outcome.session_id, "child-1");
    assert_eq!(outcome.title.as_deref(), Some("Research (1)"));
    assert_eq!(outcome.left_queued, 0);
    let calls = carrier.calls.lock().unwrap();
    let updates: Vec<_> = calls
        .iter()
        .filter(|(endpoint, _)| endpoint == "session/updateQueue")
        .collect();
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].1["request"]["action"], json!({"kind": "remove"}));
}

#[test]
fn bumped_fork_title_cases() {
    assert_eq!(bumped_fork_title("Research"), "Research (1)");
    assert_eq!(bumped_fork_title("Research (1)"), "Research (2)");
    assert_eq!(bumped_fork_title("研究（3）"), "研究（4）");
    assert_eq!(bumped_fork_title("no digits"), "no digits (1)");
}

#[tokio::test]
async fn put_message_feedback_wraps_business_union() {
    let carrier = RecordingCarrier::new();
    carrier.respond(
        "messageFeedback/put",
        json!({"ok": true, "value": {"messageId": "m1", "rating": "thumbs-up", "version": "v1"}}),
    );
    let client = client(&carrier);
    let feedback = client
        .put_message_feedback("s1", "m1", FeedbackRating::ThumbsUp, None, Some("nice"), None)
        .await
        .unwrap();
    assert_eq!(feedback.rating, FeedbackRating::ThumbsUp);
    assert_eq!(feedback.version, "v1");
}
