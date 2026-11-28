//! Message types for the ThroneCore IPC, generated from `proto/libcore.proto`.
//!
//! The core does not speak gRPC on the wire: messages travel in the custom frame
//! format implemented by `throne-ipc`, and the method name selects the handler.

#[allow(clippy::all, missing_docs)]
pub mod libcore {
    include!(concat!(env!("OUT_DIR"), "/libcore.rs"));
}

pub use libcore::*;

/// Puts every field declared with `[default = …]` on the wire, matching Throne's C++ client.
/// The Go core relies on that: it dereferences some of those fields without a nil check.
pub trait WireDefaults {
    fn fill_wire_defaults(&mut self);
}

include!(concat!(env!("OUT_DIR"), "/wire_defaults.rs"));

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn fills_declared_defaults_only_where_unset() {
        let mut req = LoadConfigReq {
            core_config: Some("{}".into()),
            ..Default::default()
        };
        req.fill_wire_defaults();
        assert_eq!(req.need_extra_process, Some(false));
        assert_eq!(req.extra_process_path.as_deref(), Some(""));
        assert_eq!(req.xray_idle_seconds, Some(0));
        assert_eq!(
            req.core_config.as_deref(),
            Some("{}"),
            "set fields are kept"
        );
        assert!(
            req.xray_full_configs.is_empty(),
            "repeated fields stay empty"
        );
        // The encoded form now carries the defaulted bool, as the C++ client's does.
        let mut plain = LoadConfigReq::default();
        plain.fill_wire_defaults();
        assert!(!plain.encode_to_vec().is_empty());
    }

    #[test]
    fn non_trivial_defaults() {
        let mut s = SpeedTestRequest::default();
        s.fill_wire_defaults();
        assert_eq!(s.timeout_ms, Some(0));
        assert_eq!(s.only_country, Some(false));
    }
}
