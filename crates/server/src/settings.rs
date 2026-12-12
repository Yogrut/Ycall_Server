use crate::{
    files::validate_limits,
    protocol::{FileLimits, ServerConfig},
    store::{admin, audit, AdminActor, Rejected, Store},
};
use anyhow::{bail, Result};
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use rusqlite::{Connection, OptionalExtension};

pub fn validate_config(config: &ServerConfig) -> Result<()> {
    crate::pictures::validate(config.icon.as_deref()).map_err(|_| Rejected("服务器图片不正确"))?;
    if config.name.trim().is_empty()
        || config.name.chars().count() > 64
        || config.name.chars().any(char::is_control)
    {
        bail!(Rejected("服务器名称需 1–64 个可显示字符"));
    }
    if config.welcome.len() > 4000
        || config
            .welcome
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        bail!(Rejected("欢迎信息最多 4000 字节，不能包含控制字符"));
    }
    if !(1..=20).contains(&config.max_members) {
        bail!(Rejected("当前服务器人数上限需为 1–20"));
    }
    if !(1..=100).contains(&config.flood.commands_per_second)
        || !(1..=120).contains(&config.flood.connections_per_minute)
    {
        bail!(Rejected(
            "控制请求上限需为每秒 1–100，单 IP 连接尝试需为每分钟 1–120"
        ));
    }
    Ok(())
}
pub(crate) fn validate_server_password(value: &str) -> Result<()> {
    if !(5..=12).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!(Rejected("服务器密码需 5–12 位数字或字母"));
    }
    Ok(())
}
pub(crate) fn read_config(db: &Connection) -> Result<ServerConfig> {
    let value: Option<String> = db
        .query_row(
            "SELECT value FROM config WHERE key='server_config'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let config = if let Some(value) = value {
        let mut value: serde_json::Value = serde_json::from_str(&value)?;
        // Retired new-member grants may remain in old config JSON. Ignore only
        // that field; only Server-owned groups determine current permissions.
        if let Some(object) = value.as_object_mut() {
            object.remove("defaults");
        }
        serde_json::from_value(value)?
    } else {
        ServerConfig::default()
    };
    validate_config(&config)?;
    Ok(config)
}
impl Store {
    pub async fn server_config(&self) -> Result<ServerConfig> {
        self.call(|db| read_config(db)).await
    }
    pub(crate) async fn require_admin(&self, actor: AdminActor) -> Result<()> {
        self.call(move |db| admin(db, &actor)).await
    }
    // Authorization precedes expensive hashing and is checked again in the commit transaction.
    pub(crate) async fn prepare_server_password(
        &self,
        actor: AdminActor,
        password: Option<String>,
    ) -> Result<Option<Option<String>>> {
        self.require_admin(actor).await?;
        match password {
            None => Ok(None),
            Some(value) if value.is_empty() => Ok(Some(None)),
            Some(value) => {
                validate_server_password(&value)?;
                let hash = tokio::task::spawn_blocking(move || -> Result<String> {
                    Ok(Argon2::default()
                        .hash_password(
                            value.as_bytes(),
                            &SaltString::generate(&mut rand::rngs::OsRng),
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                        .to_string())
                })
                .await??;
                Ok(Some(Some(hash)))
            }
        }
    }
    pub(crate) async fn save_server_settings(
        &self,
        actor: AdminActor,
        config: ServerConfig,
        limits: FileLimits,
        password: Option<Option<String>>,
    ) -> Result<()> {
        validate_config(&config)?;
        validate_limits(&limits)?;
        self.call(move|db| {
            let tx = db.transaction()?;
            admin(&tx,&actor)?;
            tx.execute("INSERT INTO config VALUES('server_config',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [serde_json::to_string(&config)?])?;
            tx.execute("INSERT INTO config VALUES('file_limits',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [serde_json::to_string(&limits)?])?;
            if let Some(password)=password {
                if let Some(hash)=password {tx.execute("INSERT INTO config VALUES('password',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [hash])?;}
                else {tx.execute("DELETE FROM config WHERE key='password'", [])?;}
            }
            audit(&tx,actor.audit_name(),"server_settings","server")?;
            tx.commit()?; Ok(())
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    #[tokio::test]
    async fn server_password_setters_share_ascii_bounds_keep_legacy_and_clear_explicitly() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("password.db")).unwrap();
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
        let config = ServerConfig::default();
        let limits = FileLimits::default();
        for password in ["12345", "abcde", "Ab12Cd34Ef56"] {
            store.set_password(Some(password.into())).await.unwrap();
            assert!(store
                .authenticate(public.clone(), password.into())
                .await
                .is_ok());
            let hash = store
                .prepare_server_password(AdminActor::Local, Some(password.into()))
                .await
                .unwrap();
            store
                .save_server_settings(AdminActor::Local, config.clone(), limits.clone(), hash)
                .await
                .unwrap();
            assert!(store
                .authenticate(public.clone(), password.into())
                .await
                .is_ok());
        }
        let retained = store.password_hash().await.unwrap();
        for password in [
            "1234",
            "1234567890123",
            "ab_cd",
            "123 5",
            "中文abc",
            "abcde\n",
        ] {
            assert!(store.set_password(Some(password.into())).await.is_err());
            assert!(store
                .prepare_server_password(AdminActor::Local, Some(password.into()))
                .await
                .is_err());
            assert_eq!(store.password_hash().await.unwrap(), retained);
        }
        let legacy = "legacy-password-with-symbols";
        let hash = Argon2::default()
            .hash_password(
                legacy.as_bytes(),
                &SaltString::generate(&mut rand::rngs::OsRng),
            )
            .unwrap()
            .to_string();
        store
            .call(move |db| {
                db.execute("UPDATE config SET value=?1 WHERE key='password'", [hash])?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(store
            .authenticate(public.clone(), legacy.into())
            .await
            .is_ok());
        let retained = store.password_hash().await.unwrap();
        let unchanged = store
            .prepare_server_password(AdminActor::Local, None)
            .await
            .unwrap();
        store
            .save_server_settings(AdminActor::Local, config.clone(), limits.clone(), unchanged)
            .await
            .unwrap();
        assert_eq!(store.password_hash().await.unwrap(), retained);
        assert!(store
            .authenticate(public.clone(), legacy.into())
            .await
            .is_ok());
        let clear = store
            .prepare_server_password(AdminActor::Local, Some(String::new()))
            .await
            .unwrap();
        store
            .save_server_settings(AdminActor::Local, config, limits, clear)
            .await
            .unwrap();
        assert!(store.password_hash().await.unwrap().is_none());
        assert!(store.authenticate(public, String::new()).await.is_ok());
    }
}
