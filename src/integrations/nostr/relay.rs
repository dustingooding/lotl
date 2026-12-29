//! Names of relays

use crate::error::{LotlError, Result};
use nostr::Url;

/// Returns the same text for every spelling of a relay's URL
///
/// Ignores the case of scheme and host, the default port, slashes at the end, and the fragment.
///
/// # Errors
/// Returns an error if this is not a `ws` or `wss` URL
pub(crate) fn normalize_url(relay: &str) -> Result<String> {
    let invalid =
        |reason: &str| LotlError::InvalidConfig(format!("Invalid relay URL {relay:?}: {reason}"));

    let mut url = Url::parse(relay).map_err(|e| invalid(&e.to_string()))?;
    if !matches!(url.scheme(), "ws" | "wss") {
        return Err(invalid("expected ws or wss"));
    }
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/').to_string();
    url.set_path(&path);
    Ok(url.to_string())
}
