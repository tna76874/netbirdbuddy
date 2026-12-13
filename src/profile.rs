//! What kind of service the peer is, and therefore who may reach it (NetBird policies)
//! and what it needs from the hub. The hub admin turns this into NetBird groups,
//! policies and a setup key (see the peer request, `netbirdbuddy export`).

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::config::ClientMode;

/// NetBird group of the hub's AI gateway peer ("ai", role netbird_peer: svc-<name>)
pub const AGENTGATEWAY_PEER_GROUP: &str = "svc-agentgateway";
/// NetBird peer group whose members may reach the AI gateway (hub role agentgateway)
pub const AGENTGATEWAY_CLIENT_GROUP: &str = "agentgateway-clients";
/// host name of the AI gateway in the NetBird DNS domain
pub const AGENTGATEWAY_HOSTNAME: &str = "ai";
/// NetBird peer group of all backup servers (hub: scripts/peer-import, profile backup)
pub const BACKUP_SERVER_GROUP: &str = "backup-servers";
/// NetBird peer group whose members may back up to every backup server
pub const BACKUP_CLIENT_GROUP: &str = "backup-clients";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// a web application for the users of the hub (teachers, staff)
    Web,
    /// a model server (Ollama, vLLM, ...): only the hub's AI gateway may reach it
    AiBackend,
    /// a chat UI (Open WebUI, ...): users reach it, it reaches the AI gateway with an
    /// API key that the hub creates (handover file)
    AiFrontend,
    /// reached only by the peer groups listed by the hub admin
    Internal,
    /// a backup server (restic REST): only backup clients reach it
    Backup,
}

pub const ALL: [Profile; 5] = [
    Profile::Web,
    Profile::AiBackend,
    Profile::AiFrontend,
    Profile::Internal,
    Profile::Backup,
];

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Profile::Web => "web",
            Profile::AiBackend => "ai-backend",
            Profile::AiFrontend => "ai-frontend",
            Profile::Internal => "internal",
            Profile::Backup => "backup",
        })
    }
}

impl std::str::FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ALL.iter()
            .copied()
            .find(|p| p.to_string() == s)
            .ok_or_else(|| {
                format!("unknown profile {s:?} (web, ai-backend, ai-frontend, internal, backup)")
            })
    }
}

/// Who is a source of a NetBird policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    /// the hub's user groups (JWT group sync from authentik, `netbird_access_groups`)
    HubUsers,
    /// a NetBird peer group
    PeerGroup { group: String },
    /// to be decided by the hub admin
    AdminDecides,
}

/// One NetBird policy the hub admin creates: sources -> destination group, TCP ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub description: String,
    pub sources: Vec<Source>,
    /// destination peer group
    pub destination: String,
    pub ports: Vec<u16>,
}

impl Profile {
    pub fn describe(&self) -> &'static str {
        match self {
            Profile::Web => "web application for the users of the hub",
            Profile::AiBackend => "AI model server, only the hub's AI gateway reaches it",
            Profile::AiFrontend => {
                "AI chat UI: users reach it, it reaches the AI gateway with an API key from the hub"
            }
            Profile::Internal => "only peer groups chosen by the hub admin reach it",
            Profile::Backup => "backup server (restic REST): only backup clients reach it, no user",
        }
    }

    /// the client mode this profile needs
    pub fn mode(&self) -> ClientMode {
        match self {
            Profile::AiFrontend => ClientMode::Kernel,
            _ => ClientMode::Netstack,
        }
    }

    /// groups of the setup key (the peer's own group first)
    pub fn peer_groups(&self, own: &str) -> Vec<String> {
        let mut g = vec![own.to_string()];
        if *self == Profile::AiFrontend {
            g.push(AGENTGATEWAY_CLIENT_GROUP.into());
        }
        if *self == Profile::Backup {
            g.push(BACKUP_SERVER_GROUP.into());
        }
        g
    }

    /// NetBird policies towards this peer
    pub fn access(&self, own: &str) -> Vec<Rule> {
        let to_self = |description: &str, sources: Vec<Source>| Rule {
            description: description.into(),
            sources,
            destination: own.to_string(),
            ports: vec![443],
        };
        match self {
            Profile::Web | Profile::AiFrontend => {
                vec![to_self(
                    "users of the hub use the service",
                    vec![Source::HubUsers],
                )]
            }
            Profile::AiBackend => vec![to_self(
                "the hub's AI gateway calls the model server",
                vec![Source::PeerGroup {
                    group: AGENTGATEWAY_PEER_GROUP.into(),
                }],
            )],
            Profile::Internal => vec![to_self(
                "peer groups chosen by the hub admin",
                vec![Source::AdminDecides],
            )],
            Profile::Backup => vec![to_self(
                "backup clients store their backups (all in backup-clients, more by name)",
                vec![Source::PeerGroup {
                    group: BACKUP_CLIENT_GROUP.into(),
                }],
            )],
        }
    }

    /// what the hub has to do besides groups, policies and the setup key
    pub fn hub_tasks(&self, fqdn: &str, dns_domain: &str) -> Vec<String> {
        match self {
            Profile::Web | Profile::Internal => vec![],
            Profile::Backup => vec![format!(
                "backup clients: peers in {BACKUP_CLIENT_GROUP} reach https://{fqdn} (TCP 443); single \
                 services by name with scripts/peer-import … --backup-client <peer>"
            )],
            // without backend: in peer.yml (then the hub enters the models itself)
            Profile::AiBackend => vec![format!(
                "agentgateway: a moderator adds a provider with the base URL https://{fqdn}/v1 \
                 (OpenAI-compatible endpoint of the model server) and the models"
            )],
            Profile::AiFrontend => vec![format!(
                "the peer is in {AGENTGATEWAY_CLIENT_GROUP}: the hub's policy towards the AI gateway \
                 (https://{AGENTGATEWAY_HOSTNAME}.{dns_domain}) covers it (the key for the gateway comes in the handover file)"
            )],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_print() {
        for p in ALL {
            assert_eq!(p.to_string().parse::<Profile>().unwrap(), p);
        }
        assert!("nope".parse::<Profile>().is_err());
    }

    #[test]
    fn backend_only_from_gateway() {
        let r = Profile::AiBackend.access("svc-ollama");
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[0].sources,
            vec![Source::PeerGroup {
                group: AGENTGATEWAY_PEER_GROUP.into()
            }]
        );
        assert_eq!(r[0].destination, "svc-ollama");
    }

    #[test]
    fn backup_only_from_clients() {
        let r = Profile::Backup.access("svc-backup");
        assert_eq!(
            r[0].sources,
            vec![Source::PeerGroup {
                group: BACKUP_CLIENT_GROUP.into()
            }]
        );
        let g = Profile::Backup.peer_groups("svc-backup");
        assert_eq!(g, ["svc-backup", BACKUP_SERVER_GROUP]);
        assert_eq!(Profile::Backup.mode(), ClientMode::Netstack);
    }

    #[test]
    fn frontend_is_gateway_client_but_not_gateway_group() {
        let g = Profile::AiFrontend.peer_groups("svc-webui");
        assert!(g.contains(&AGENTGATEWAY_CLIENT_GROUP.to_string()));
        // a frontend must never be in the group that backends allow
        assert!(!g.contains(&AGENTGATEWAY_PEER_GROUP.to_string()));
        assert_eq!(Profile::AiFrontend.mode(), ClientMode::Kernel);
    }
}
