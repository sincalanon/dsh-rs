//! The Host's device directory, issuer logout outcomes and live presence.
//! Ported from `packages/dsh_client`'s `device_hub_api.dart`.
//!
//! Parsing is strict here: a malformed device row is a protocol error, not a
//! silently dropped row.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_int, as_list, as_string};
use dsh_core::mux::MuxStream;
use serde_json::{json, Map, Value};

fn device_object(value: Option<&Value>) -> DshResult<&Map<String, Value>> {
    value
        .and_then(|v| v.as_object())
        .ok_or_else(|| DshError::Protocol("deviceHub: invalid object".into()))
}

fn device_string(map: &Map<String, Value>, key: &str) -> DshResult<String> {
    as_string(map.get(key))
        .map(str::to_string)
        .ok_or_else(|| DshError::Protocol(format!("deviceHub: invalid {key}")))
}

fn device_optional_string(map: &Map<String, Value>, key: &str) -> DshResult<Option<String>> {
    if map.get(key).is_some() {
        Ok(Some(device_string(map, key)?))
    } else {
        Ok(None)
    }
}

fn device_list<'a>(map: &'a Map<String, Value>, key: &str) -> DshResult<&'a Vec<Value>> {
    map.get(key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| DshError::Protocol(format!("deviceHub: invalid {key}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBrowserInfo {
    pub name: String,
    pub version: Option<String>,
}

impl DeviceBrowserInfo {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        Ok(DeviceBrowserInfo {
            name: device_string(map, "name")?,
            version: device_optional_string(map, "version")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePresenceState {
    pub source: String,
    pub status: String,
    pub stream_id: Option<String>,
}

impl DevicePresenceState {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        Ok(DevicePresenceState {
            source: device_string(map, "source")?,
            status: device_string(map, "status")?,
            stream_id: device_optional_string(map, "streamId")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    /// Includes kinds supplied by separately compiled Host plugins.
    pub kind: String,
    pub secure: bool,
    pub states: Vec<DevicePresenceState>,
    pub model: Option<String>,
    pub platform: Option<String>,
    pub platform_version: Option<String>,
    pub browser: Option<DeviceBrowserInfo>,
    /// Latest reported login time in Unix milliseconds.
    pub last_login_at: Option<i64>,
    pub attributes: Option<Map<String, Value>>,
}

impl DeviceInfo {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        let Some(secure) = map.get("secure").and_then(Value::as_bool) else {
            return Err(DshError::Protocol("deviceHub: invalid secure".into()));
        };
        let last_login_at = match map.get("lastLoginAt") {
            Some(v) => Some(as_int(Some(v)).ok_or_else(|| {
                DshError::Protocol("deviceHub: invalid lastLoginAt".into())
            })?),
            None => None,
        };
        let mut states = Vec::new();
        for state in device_list(map, "states")? {
            states.push(DevicePresenceState::from_json(Some(state))?);
        }
        Ok(DeviceInfo {
            id: device_string(map, "id")?,
            kind: device_string(map, "kind")?,
            secure,
            states,
            model: device_optional_string(map, "model")?,
            platform: device_optional_string(map, "platform")?,
            platform_version: device_optional_string(map, "platformVersion")?,
            browser: match map.get("browser") {
                Some(v) => Some(DeviceBrowserInfo::from_json(Some(v))?),
                None => None,
            },
            last_login_at,
            attributes: map.get("attributes").and_then(|v| v.as_object()).cloned(),
        })
    }

    pub fn live(&self) -> bool {
        self.states
            .iter()
            .any(|s| s.source == "dsh/gateway" && s.status == "live")
    }

    pub fn admission(&self) -> Option<&str> {
        self.states
            .iter()
            .find(|s| s.source == "dsh/admission")
            .map(|s| s.status.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHubList {
    pub devices: Vec<DeviceInfo>,
    pub as_of_ms: Option<i64>,
}

impl DeviceHubList {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        let mut devices = Vec::new();
        for device in device_list(map, "devices")? {
            devices.push(DeviceInfo::from_json(Some(device))?);
        }
        Ok(DeviceHubList {
            devices,
            as_of_ms: map.get("asOf").and_then(|v| as_int(Some(v))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLogoutIssuer {
    pub issuer: String,
    pub state: String,
    pub details: Option<Map<String, Value>>,
}

impl DeviceLogoutIssuer {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        Ok(DeviceLogoutIssuer {
            issuer: device_string(map, "issuer")?,
            state: device_string(map, "state")?,
            details: map.get("details").and_then(|v| v.as_object()).cloned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceLogoutResult {
    Completed {
        device_id: String,
        issuers: Vec<DeviceLogoutIssuer>,
    },
    Failed {
        device_id: String,
        issuers: Vec<DeviceLogoutIssuer>,
    },
    Rejected {
        reason: String,
    },
}

impl DeviceLogoutResult {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        let status = device_string(map, "status")?;
        let issuers = |map: &Map<String, Value>| -> DshResult<Vec<DeviceLogoutIssuer>> {
            let mut out = Vec::new();
            for issuer in device_list(map, "issuers")? {
                out.push(DeviceLogoutIssuer::from_json(Some(issuer))?);
            }
            Ok(out)
        };
        Ok(match status.as_str() {
            "completed" => DeviceLogoutResult::Completed {
                device_id: device_string(map, "deviceId")?,
                issuers: issuers(map)?,
            },
            "failed" => DeviceLogoutResult::Failed {
                device_id: device_string(map, "deviceId")?,
                issuers: issuers(map)?,
            },
            _ => DeviceLogoutResult::Rejected {
                reason: device_string(map, "reason")?,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHubPresence {
    pub host_id: String,
    pub recognition: String,
}

impl DeviceHubPresence {
    pub fn from_json(value: Option<&Value>) -> DshResult<Self> {
        let map = device_object(value)?;
        Ok(DeviceHubPresence {
            host_id: device_string(map, "hostId")?,
            recognition: device_string(map, "recognition")?,
        })
    }
}

impl DshClient {
    pub async fn list_devices(&self) -> DshResult<Option<DeviceHubList>> {
        const ENDPOINT: &str = "deviceHub/list";
        match self.rpc().call(ENDPOINT, Default::default(), None).await {
            Ok(value) => DeviceHubList::from_json(value.as_ref()).map(Some),
            Err(error) => {
                if is_optional_endpoint_absent(&error, ENDPOINT) {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// A failed issuer may already have revoked some credentials. Never
    /// replay this operation or remove a row optimistically from the
    /// directory.
    pub async fn request_device_logout(&self, device_id: &str) -> DshResult<DeviceLogoutResult> {
        let value = self
            .rpc()
            .call(
                "deviceHub/requestLogout",
                json!({"deviceId": device_id}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        DeviceLogoutResult::from_json(value.as_ref())
    }

    /// One presence stream. Transport loss remains visible to its owner,
    /// which can reopen using the Host's poll interval.
    pub async fn watch_device_presence(&self) -> DshResult<std::sync::Arc<MuxStream>> {
        self.mux().open("deviceHub/presence", Default::default()).await
    }
}

fn is_optional_endpoint_absent(error: &DshError, endpoint: &str) -> bool {
    matches!(error, DshError::Remote(e)
        if e.code == "gateway/invocation-unavailable" || e.code == "METHOD_NOT_ALLOWED")
        && error.to_string().contains(endpoint)
}
