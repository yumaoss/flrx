use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub code: i32,
    pub msg: String,
    pub ts: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            code: 0,
            msg: "操作成功".to_string(),
            ts: Utc::now().timestamp_millis(),
            data: Some(data),
        }
    }

    pub fn err(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            ts: Utc::now().timestamp_millis(),
            data: None,
        }
    }

    pub fn err_default(msg: impl Into<String>) -> Self {
        Self::err(-1, msg)
    }
}

impl ApiResponse<serde_json::Value> {
    pub fn ok_empty() -> Self {
        Self {
            code: 0,
            msg: "操作成功".to_string(),
            ts: Utc::now().timestamp_millis(),
            data: None,
        }
    }
}
