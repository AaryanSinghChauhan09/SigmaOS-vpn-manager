//! SigmaOS vpn-manager — VPN profile and connection management.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in VPN operations.
#[derive(Debug, Error)]
pub enum VpnError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Profile not found: {0}")]
    ProfileNotFound(String),
    #[error("Invalid profile: {0}")]
    InvalidProfile(String),
    #[error("Already connected")]
    AlreadyConnected,
    #[error("Not connected")]
    NotConnected,
}

/// VPN protocol implementation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum VpnProtocol {
    /// WireGuard tunnel.
    WireGuard,
    /// OpenVPN tunnel.
    OpenVpn,
    /// IPsec/IKEv2 tunnel.
    Ipsec,
    /// Custom tunnel implementation.
    Custom(String),
}

impl VpnProtocol {
    /// Returns the protocol name.
    pub fn as_str(&self) -> &str {
        match self {
            VpnProtocol::WireGuard => "wireguard",
            VpnProtocol::OpenVpn => "openvpn",
            VpnProtocol::Ipsec => "ipsec",
            VpnProtocol::Custom(s) => s.as_str(),
        }
    }
}

/// Connection state of the VPN.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ConnectionState {
    /// No active connection.
    Disconnected,
    /// Connection attempt in progress.
    Connecting,
    /// Tunnel is up.
    Connected,
    /// Connection is being torn down.
    Disconnecting,
    /// Connection failed.
    Failed(String),
}

/// A VPN profile (configuration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnProfile {
    /// Unique profile name.
    pub name: String,
    /// Tunnel protocol.
    pub protocol: VpnProtocol,
    /// Gateway/endpoint hostname or IP.
    pub endpoint: String,
    /// Local identity/username (never a secret — secrets live elsewhere).
    pub identity: Option<String>,
    /// Path to the private key or certificate material.
    pub key_ref: Option<String>,
    /// DNS servers to use while connected.
    pub dns_servers: Vec<String>,
    /// Whether to route all traffic through the tunnel.
    pub full_tunnel: bool,
    /// Subnets to route through the tunnel (split tunneling).
    pub split_routes: Vec<String>,
    /// Whether the kill switch is enabled for this profile.
    pub kill_switch: bool,
    /// Whether the profile autoconnects on demand.
    pub autoconnect: bool,
    /// When the profile was created.
    pub created_at: DateTime<Utc>,
}

impl VpnProfile {
    /// Creates a new VPN profile.
    pub fn new(name: String, protocol: VpnProtocol, endpoint: String) -> Result<Self, VpnError> {
        if name.is_empty() {
            return Err(VpnError::InvalidProfile("name required".into()));
        }
        if endpoint.is_empty() {
            return Err(VpnError::InvalidProfile("endpoint required".into()));
        }
        Ok(Self {
            name,
            protocol,
            endpoint,
            identity: None,
            key_ref: None,
            dns_servers: Vec::new(),
            full_tunnel: true,
            split_routes: Vec::new(),
            kill_switch: false,
            autoconnect: false,
            created_at: Utc::now(),
        })
    }
}

/// A recorded connection session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSession {
    /// Profile used.
    pub profile: String,
    /// When the connection started.
    pub started_at: DateTime<Utc>,
    /// When the connection ended (None if still active).
    pub ended_at: Option<DateTime<Utc>>,
    /// Bytes transmitted.
    pub bytes_tx: u64,
    /// Bytes received.
    pub bytes_rx: u64,
    /// Whether the session ended cleanly.
    pub clean_disconnect: bool,
}

/// VPN manager state.
pub struct VpnManager {
    /// Profiles keyed by name.
    pub profiles: HashMap<String, VpnProfile>,
    /// Current connection state.
    pub state: ConnectionState,
    /// Name of the active profile.
    pub active_profile: Option<String>,
    /// Session history.
    pub sessions: Vec<ConnectionSession>,
    /// Whether the global kill switch is enabled.
    pub global_kill_switch: bool,
    /// State file path.
    pub state_path: PathBuf,
}

const MAX_SESSIONS: usize = 128;

impl VpnManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, VpnError> {
        let mut profiles = HashMap::new();
        let mut sessions = Vec::new();
        let mut global_kill_switch = false;
        let state = ConnectionState::Disconnected;
        let mut active_profile = None;

        if state_path.exists() {
            #[derive(Deserialize)]
            struct Persist {
                profiles: Vec<VpnProfile>,
                sessions: Vec<ConnectionSession>,
                global_kill_switch: bool,
                active_profile: Option<String>,
            }
            let content = fs::read_to_string(&state_path)?;
            if let Ok(p) = serde_json::from_str::<Persist>(&content) {
                for prof in p.profiles {
                    profiles.insert(prof.name.clone(), prof);
                }
                sessions = p.sessions;
                global_kill_switch = p.global_kill_switch;
                active_profile = p.active_profile;
            }
        }

        // If we loaded an active profile but it is gone, reset state.
        if active_profile.is_some() && !profiles.contains_key(active_profile.as_ref().unwrap()) {
            active_profile = None;
        }

        Ok(Self {
            profiles,
            state,
            active_profile,
            sessions,
            global_kill_switch,
            state_path,
        })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), VpnError> {
        #[derive(Serialize)]
        struct Persist<'a> {
            profiles: Vec<&'a VpnProfile>,
            sessions: &'a [ConnectionSession],
            global_kill_switch: bool,
            active_profile: Option<&'a str>,
        }
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let p = Persist {
            profiles: self.profiles.values().collect(),
            sessions: &self.sessions,
            global_kill_switch: self.global_kill_switch,
            active_profile: self.active_profile.as_deref(),
        };
        fs::write(&self.state_path, serde_json::to_string_pretty(&p)?)?;
        Ok(())
    }

    /// Adds a profile.
    pub fn add_profile(&mut self, profile: VpnProfile) -> Result<(), VpnError> {
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Removes a profile. Fails if it is currently connected.
    pub fn remove_profile(&mut self, name: &str) -> Result<bool, VpnError> {
        if self.active_profile.as_deref() == Some(name) {
            return Err(VpnError::AlreadyConnected);
        }
        Ok(self.profiles.remove(name).is_some())
    }

    /// Gets a profile by name.
    pub fn get_profile(&self, name: &str) -> Option<&VpnProfile> {
        self.profiles.get(name)
    }

    /// Lists all profiles.
    pub fn list_profiles(&self) -> Vec<&VpnProfile> {
        self.profiles.values().collect()
    }

    /// Connects using a profile.
    pub fn connect(&mut self, name: &str) -> Result<(), VpnError> {
        if !self.profiles.contains_key(name) {
            return Err(VpnError::ProfileNotFound(name.to_string()));
        }
        match self.state {
            ConnectionState::Connected | ConnectionState::Connecting => {
                return Err(VpnError::AlreadyConnected);
            }
            _ => {}
        }
        self.state = ConnectionState::Connecting;
        self.active_profile = Some(name.to_string());
        self.sessions.push(ConnectionSession {
            profile: name.to_string(),
            started_at: Utc::now(),
            ended_at: None,
            bytes_tx: 0,
            bytes_rx: 0,
            clean_disconnect: false,
        });
        if self.sessions.len() > MAX_SESSIONS {
            self.sessions.remove(0);
        }
        self.state = ConnectionState::Connected;
        Ok(())
    }

    /// Disconnects the active tunnel.
    pub fn disconnect(&mut self) -> Result<(), VpnError> {
        match self.state {
            ConnectionState::Connected | ConnectionState::Connecting => {}
            _ => return Err(VpnError::NotConnected),
        }
        self.state = ConnectionState::Disconnecting;
        if let Some(session) = self.sessions.last_mut() {
            session.ended_at = Some(Utc::now());
            session.clean_disconnect = true;
        }
        self.state = ConnectionState::Disconnected;
        self.active_profile = None;
        Ok(())
    }

    /// Records traffic for the active session.
    pub fn record_traffic(&mut self, tx: u64, rx: u64) {
        if let Some(session) = self.sessions.last_mut() {
            if session.ended_at.is_none() {
                session.bytes_tx += tx;
                session.bytes_rx += rx;
            }
        }
    }

    /// Marks the connection as failed.
    pub fn mark_failed(&mut self, reason: String) {
        self.state = ConnectionState::Failed(reason);
        self.active_profile = None;
        if let Some(session) = self.sessions.last_mut() {
            session.ended_at = Some(Utc::now());
            session.clean_disconnect = false;
        }
    }

    /// Enables or disables the global kill switch.
    pub fn set_kill_switch(&mut self, enabled: bool) {
        self.global_kill_switch = enabled;
    }

    /// Returns the current status summary.
    pub fn status(&self) -> String {
        match &self.state {
            ConnectionState::Disconnected => "disconnected".to_string(),
            ConnectionState::Connecting => format!(
                "connecting ({})",
                self.active_profile.as_deref().unwrap_or("?")
            ),
            ConnectionState::Connected => format!(
                "connected ({})",
                self.active_profile.as_deref().unwrap_or("?")
            ),
            ConnectionState::Disconnecting => "disconnecting".to_string(),
            ConnectionState::Failed(r) => format!("failed: {}", r),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn profile(name: &str) -> VpnProfile {
        VpnProfile::new(
            name.to_string(),
            VpnProtocol::WireGuard,
            "vpn.example.com".to_string(),
        )
        .unwrap()
    }

    #[test]
    fn test_profile_creation() {
        let p = profile("work");
        assert_eq!(p.name, "work");
        assert_eq!(p.protocol, VpnProtocol::WireGuard);
        assert!(p.full_tunnel);
        assert!(!p.kill_switch);
    }

    #[test]
    fn test_profile_validation() {
        assert!(VpnProfile::new("".to_string(), VpnProtocol::WireGuard, "ep".to_string()).is_err());
        assert!(VpnProfile::new("n".to_string(), VpnProtocol::WireGuard, "".to_string()).is_err());
    }

    #[test]
    fn test_add_list_profiles() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.add_profile(profile("a")).unwrap();
        mgr.add_profile(profile("b")).unwrap();
        assert_eq!(mgr.list_profiles().len(), 2);
        assert!(mgr.get_profile("a").is_some());
    }

    #[test]
    fn test_connect_disconnect() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.add_profile(profile("work")).unwrap();

        mgr.connect("work").unwrap();
        assert_eq!(mgr.state, ConnectionState::Connected);
        assert_eq!(mgr.active_profile.as_deref(), Some("work"));

        // Double connect fails
        assert!(matches!(
            mgr.connect("work"),
            Err(VpnError::AlreadyConnected)
        ));

        mgr.disconnect().unwrap();
        assert_eq!(mgr.state, ConnectionState::Disconnected);
        assert!(mgr.active_profile.is_none());
    }

    #[test]
    fn test_connect_missing_profile() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        assert!(matches!(
            mgr.connect("ghost"),
            Err(VpnError::ProfileNotFound(_))
        ));
    }

    #[test]
    fn test_disconnect_when_disconnected() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        assert!(matches!(mgr.disconnect(), Err(VpnError::NotConnected)));
    }

    #[test]
    fn test_remove_active_profile_fails() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.add_profile(profile("work")).unwrap();
        mgr.connect("work").unwrap();
        assert!(matches!(
            mgr.remove_profile("work"),
            Err(VpnError::AlreadyConnected)
        ));
    }

    #[test]
    fn test_traffic_recording() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.add_profile(profile("work")).unwrap();
        mgr.connect("work").unwrap();
        mgr.record_traffic(1000, 2000);
        mgr.record_traffic(500, 500);

        let session = mgr.sessions.last().unwrap();
        assert_eq!(session.bytes_tx, 1500);
        assert_eq!(session.bytes_rx, 2500);
    }

    #[test]
    fn test_mark_failed() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.add_profile(profile("work")).unwrap();
        mgr.connect("work").unwrap();
        mgr.mark_failed("handshake timeout".to_string());

        assert!(matches!(mgr.state, ConnectionState::Failed(_)));
        assert!(mgr.active_profile.is_none());
        assert!(mgr.sessions.last().unwrap().ended_at.is_some());
    }

    #[test]
    fn test_kill_switch() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path).unwrap();
        mgr.set_kill_switch(true);
        assert!(mgr.global_kill_switch);
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("vpn.json");
        let mut mgr = VpnManager::new(path.clone()).unwrap();
        mgr.add_profile(profile("work")).unwrap();
        mgr.connect("work").unwrap();
        mgr.save().unwrap();

        let loaded = VpnManager::new(path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.sessions.len(), 1);
    }

    #[test]
    fn test_split_tunnel_profile() {
        let mut p = profile("split");
        p.full_tunnel = false;
        p.split_routes = vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()];
        assert!(!p.full_tunnel);
        assert_eq!(p.split_routes.len(), 2);
    }
}
