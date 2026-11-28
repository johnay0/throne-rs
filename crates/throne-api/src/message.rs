//! The JSON inside the frames (`src/api/remote/Message.cpp`).

use std::collections::HashMap;

use serde_json::{Map, Value};

/// One request.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// Null when the request has no body.
    pub body: Value,
    /// The client's address, for the log.
    pub peer: String,
    /// May use the management endpoints: a loopback peer, or management from the LAN allowed.
    pub admin: bool,
}

/// One response: a body below 400, an error object otherwise.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub status: u16,
    pub body: Value,
    pub error_code: String,
    pub error_message: String,
}

impl Response {
    pub fn ok(body: Value) -> Self {
        Self::ok_with(200, body)
    }

    pub fn ok_with(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            error_code: String::new(),
            error_message: String::new(),
        }
    }

    pub fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: Value::Null,
            error_code: code.to_owned(),
            error_message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::error(400, "bad_request", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::error(404, "not_found", message)
    }

    /// throne-rs only: an endpoint 1.4.5 has that throne-rs cannot serve yet.
    pub fn not_ported(what: &str) -> Self {
        Self::error(
            501,
            "not_ported",
            format!("{what} is not supported by throne-rs yet"),
        )
    }
}

/// `ParseRequest`.
pub fn parse_request(json: &[u8]) -> Result<Request, String> {
    let doc: Value =
        serde_json::from_slice(json).map_err(|e| format!("The request is not valid JSON: {e}"))?;
    let Value::Object(o) = doc else {
        return Err("The request is not a JSON object".into());
    };
    let method = o.get("method").and_then(Value::as_str).unwrap_or_default();
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE") {
        return Err("The method must be GET, POST, PUT or DELETE".into());
    }
    let path = match o.get("path") {
        Some(Value::String(p)) if p.starts_with('/') && !p.contains('?') && !p.contains('#') => {
            p.clone()
        }
        _ => return Err("The path must start with / and carry no query string or fragment".into()),
    };
    let mut query = HashMap::new();
    if let Some(q) = o.get("query") {
        let Value::Object(q) = q else {
            return Err("The query must be an object".into());
        };
        for (k, v) in q {
            let Value::String(v) = v else {
                return Err(format!("Query value {k} is not a string"));
            };
            query.insert(k.clone(), v.clone());
        }
    }
    Ok(Request {
        method: method.to_owned(),
        path,
        query,
        body: o.get("body").cloned().unwrap_or(Value::Null),
        peer: String::new(),
        admin: false,
    })
}

/// `SerializeResponse`: `status` first.
pub fn serialize_response(r: &Response) -> Vec<u8> {
    let mut out = format!("{{\"status\":{}", r.status);
    if r.status < 400 {
        out += ",\"body\":";
        out += &serde_json::to_string(&r.body).unwrap_or_else(|_| "null".into());
    } else {
        let mut error = Map::new();
        error.insert("code".into(), r.error_code.clone().into());
        error.insert("message".into(), r.error_message.clone().into());
        out += ",\"error\":";
        out += &serde_json::to_string(&Value::Object(error)).unwrap_or_default();
    }
    out.push('}');
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_and_responses() {
        let r =
            parse_request(br#"{"method":"GET","path":"/v1/status","query":{"a":"b"}}"#).unwrap();
        assert_eq!(
            (r.method.as_str(), r.path.as_str(), r.query["a"].as_str()),
            ("GET", "/v1/status", "b")
        );
        assert!(parse_request(br#"{"method":"PATCH","path":"/"}"#).is_err());
        assert!(parse_request(br#"{"method":"GET","path":"/x?y"}"#).is_err());
        assert_eq!(
            String::from_utf8(serialize_response(&Response::ok(json!({"x": 1})))).unwrap(),
            r#"{"status":200,"body":{"x":1}}"#
        );
        assert_eq!(
            String::from_utf8(serialize_response(&Response::not_found("no"))).unwrap(),
            r#"{"status":404,"error":{"code":"not_found","message":"no"}}"#
        );
    }
}
