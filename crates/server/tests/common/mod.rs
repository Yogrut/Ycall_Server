use ycall_server::{
    permissions::{Capability, GroupInput, GroupKind},
    protocol::Permissions,
    store::{AdminActor, Store},
};

// Test fixtures grant through ordinary server groups, never through the retired direct-grant API.
pub trait TestPermissions {
    fn set_group_rights(
        &self,
        actor: AdminActor,
        uid: String,
        permissions: Permissions,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
}
impl TestPermissions for Store {
    async fn set_group_rights(
        &self,
        actor: AdminActor,
        uid: String,
        p: Permissions,
    ) -> anyhow::Result<()> {
        use Capability::*;
        let config = self.permission_config(actor.clone()).await?;
        let id = config
            .groups
            .iter()
            .find(|g| g.kind == GroupKind::Server && g.name == uid)
            .map(|g| g.id.clone());
        let access = self.access(uid.clone()).await?;
        let mut capabilities = if access.sources.iter().any(|g| g.id == "server-guests") {
            vec![ViewChannel, Subscribe, JoinVoice, ReadMessages, ListFiles]
        } else {
            Vec::new()
        };
        for (cap, enabled) in [
            (Speak, p.speak),
            (Text, p.text),
            (AttachFiles, p.attach_files),
            (Upload, p.upload),
            (Download, p.download),
            (DeleteFiles, p.delete_files),
        ] {
            if enabled {
                capabilities.push(cap);
            }
        }
        self.save_group(
            actor.clone(),
            GroupInput {
                id,
                kind: GroupKind::Server,
                name: uid.clone(),
                capabilities,
                assignable: vec![],
            },
        )
        .await?;
        let group = self
            .permission_config(actor.clone())
            .await?
            .groups
            .into_iter()
            .find(|g| g.kind == GroupKind::Server && g.name == uid)
            .unwrap();
        self.assign_server_groups(actor, uid, vec![group.id]).await
    }
}
