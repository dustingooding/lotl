//! Regression tests for key confidentiality and database encryption

use lotl::{Config, Lotl};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn config_in(temp_dir: &TempDir) -> Config {
    Config {
        db_path: temp_dir.path().join("test.db").to_str().unwrap().to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn database_file_is_encrypted_on_disk() -> TestResult {
    let temp_dir = TempDir::new()?;
    let config = config_in(&temp_dir);
    let _lotl = Lotl::new(config.clone()).await?;

    let contents = std::fs::read(&config.db_path)?;

    assert!(!contents.starts_with(b"SQLite format 3"));
    Ok(())
}

#[tokio::test]
async fn unreadable_key_file_is_never_overwritten() -> TestResult {
    let temp_dir = TempDir::new()?;
    let config = config_in(&temp_dir);
    drop(Lotl::new(config.clone()).await?);
    let key_path = format!("{}.key", config.db_path);
    std::fs::write(&key_path, b"truncated")?;

    assert!(Lotl::new(config).await.is_err());

    assert_eq!(std::fs::read(&key_path)?, b"truncated");
    Ok(())
}

#[tokio::test]
async fn adding_a_known_contact_without_alias_keeps_its_alias() -> TestResult {
    let temp_dir = TempDir::new()?;
    let lotl = Lotl::new(config_in(&temp_dir)).await?;
    let identity_key = [5u8; 33];
    let fingerprint = lotl.add_contact(&identity_key, Some("alice".to_string()))?;

    lotl.add_contact(&identity_key, None)?;

    let contact = lotl.lookup_contact(&fingerprint)?.expect("contact exists");
    assert_eq!(contact.user_alias.as_deref(), Some("alice"));
    Ok(())
}

#[cfg(feature = "nostr")]
#[tokio::test]
async fn nostr_secret_key_cannot_be_derived_from_the_public_identity() -> TestResult {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let temp_dir = TempDir::new()?;
    let mut lotl = Lotl::new(config_in(&temp_dir)).await?;
    let nostr_config = lotl::NostrConfig::default();
    let published_identity = Lotl::identity_key_from_bundle(&lotl.generate_prekey_bundle().await?)?;

    let mut attacker_key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &published_identity)
        .expand(nostr_config.derivation_context.as_bytes(), &mut attacker_key)
        .expect("32 bytes is a valid HKDF output length");

    let actual_key = lotl.derive_nostr_keypair(&nostr_config)?.secret_key.to_secret_bytes();
    assert_ne!(actual_key, attacker_key);
    Ok(())
}

#[tokio::test]
async fn database_opens_only_with_the_supplied_key() -> TestResult {
    let temp_dir = TempDir::new()?;
    let config = Config { db_key: Some([1; 32]), ..config_in(&temp_dir) };
    let fingerprint = Lotl::new(config.clone()).await?.get_fingerprint()?;

    assert!(Lotl::new(Config { db_key: Some([2; 32]), ..config.clone() }).await.is_err());
    assert_eq!(Lotl::new(config.clone()).await?.get_fingerprint()?, fingerprint);
    assert!(!std::fs::exists(format!("{}.key", config.db_path))?);
    Ok(())
}

#[test]
fn debug_output_hides_the_database_key() {
    let config = Config { db_key: Some([171; 32]), ..Default::default() };

    assert!(!format!("{:?}", config).contains("171"));
}
