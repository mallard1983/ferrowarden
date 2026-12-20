//! Which containers and volumes are a secrets store's, by the names a runtime
//! gives for them: the image, the labels, and the volume's own name.
//!
//! `ferrowarden-exec` ([`super::runtime`]) and `ferrowarden-read`
//! (`src/read/vaults.rs`) both include this file, so there is one list.
//! Depends on `std` only.

use std::collections::HashMap;

/// The labels of a container or a volume.
pub(crate) type Labels = Option<HashMap<String, String>>;

/// Image repositories of the secrets stores whose containers must never sit
/// on a host the run user can reach a runtime on, as registry-less,
/// tag-less paths (see [`normalise_image`]). A `*/` entry matches that last
/// path component in any namespace (so a fork or a private registry's copy of
/// Ferrowarden counts).
pub(crate) const PROTECTED_IMAGES: &[&str] = &[
    "vaultwarden/server",
    "dani-garcia/vaultwarden",
    "openbao/openbao",
    "hashicorp/vault",
    "library/vault",
    "*/ferrowarden",
];

/// Label that marks a container or volume as protected by its owner.
const LABEL_PROTECTED: &str = "ferrowarden.protected";
/// The label Compose puts on every container and volume of a project, with
/// the project's name. A project named like a secrets store (`vault`,
/// `vaultwarden`) is protected as a whole: its volumes keep the label after
/// its containers are gone, and an explicit `name:` or a project called
/// `vault` (whose volumes are `vault_data`, which no name pattern matches)
/// would otherwise leave them unprotected.
pub(crate) const LABEL_COMPOSE_PROJECT: &str = "com.docker.compose.project";

/// An image reference reduced to its repository path: no `@digest`, no
/// `:tag`, no registry, and `library/` in front of a single component.
/// Lower-cased (Docker's own names are, so a differently-cased reference is
/// no reason to look away).
pub(crate) fn normalise_image(reference: &str) -> String {
    let lower = reference.to_ascii_lowercase();
    let mut s = lower.split('@').next().unwrap_or("");
    // A ':' after the last '/' is a tag; one before it is a registry port.
    let last_slash = s.rfind('/').map_or(0, |i| i + 1);
    if let Some(colon) = s[last_slash..].find(':') {
        s = &s[..last_slash + colon];
    }
    let mut parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 1 {
        let first = parts[0];
        if first.contains('.') || first.contains(':') || first == "localhost" {
            parts.remove(0);
        }
    }
    if parts.len() == 1 {
        parts.insert(0, "library");
    }
    parts.join("/")
}

/// Whether an image reference names a protected image.
pub(crate) fn is_protected_image(reference: &str) -> bool {
    let repo = normalise_image(reference);
    let last = repo.rsplit('/').next().unwrap_or("");
    PROTECTED_IMAGES.iter().any(|p| match p.strip_prefix("*/") {
        Some(component) => last == component,
        None => repo == *p,
    })
}

/// Whether a name is an image id (`sha256:<hex>` or bare 12 to 64 hex
/// digits) rather than a name.
pub(crate) fn is_image_id(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    (12..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn label_protected(labels: &Labels) -> bool {
    let Some(labels) = labels.as_ref() else {
        return false;
    };
    labels.get(LABEL_PROTECTED).is_some_and(|v| v == "true")
        || labels
            .get(LABEL_COMPOSE_PROJECT)
            .is_some_and(|p| volume_name_protected(p))
}

/// The fixed volume-name patterns of secrets stores.
pub(crate) fn volume_name_protected(name: &str) -> bool {
    name.starts_with("ferrowarden")
        || name.starts_with("vaultwarden")
        || name.starts_with("openbao")
        || name == "vault"
        || name.starts_with("vault-")
        || name.ends_with("-vault")
        || name.ends_with("_vault")
}
