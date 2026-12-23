use anyhow::{bail, Context, Result};
use std::future::IntoFuture;
use std::io::{self, Write};
use ycall_server::{
    config::Config,
    protocol,
    server::{router, App},
    store::Store,
};
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ycall_server=info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "export-types") {
        if args.len() != 2 {
            bail!("用法：ycall-server export-types <输出目录>");
        }
        protocol::export(std::path::Path::new(
            args.get(1)
                .context("用法：ycall-server export-types <输出目录>")?,
        ))?;
        return Ok(());
    }
    if matches!(
        args.first().map(String::as_str),
        Some(
            "create-admin"
                | "create-user"
                | "unlock"
                | "reset-password"
                | "reset-totp"
                | "backup-accounts"
        )
    ) {
        let command = match args[0].as_str() {
            "backup-accounts" => "backup <不存在的新文件>",
            "create-user" => "create-user <账户名>",
            "create-admin" => "create-admin <账户名>",
            "unlock" => "unlock <账户名>",
            "reset-password" => "reset-password <账户名>",
            _ => "reset-totp <账户名>",
        };
        bail!("账号命令已迁至独立 Ycall ID：请运行 ycall-web {command}，并使用原账号库及原主密钥；通信服务不会打开账号数据");
    }
    if matches!(
        args.first().map(String::as_str),
        Some("recover-admin" | "set-admin-password")
    ) {
        bail!("通信网页后台及其密码已退役；恢复通信管理员请停服后运行 recover-identity <客户端身份公钥>；未有管理员时可用 recover-privilege-code。不会打开或重置旧数据");
    }
    // Reject typos before opening or migrating a communication database.
    match args.first().map(String::as_str) {
        None => {},
        Some("serve" | "recover-privilege-code" | "revoke-privilege-code" | "set-password" | "open-admission") if args.len() == 1 => {},
        Some("backup" | "init-admin" | "recover-identity") if args.len() == 2 => {},
        _ => bail!("命令：serve / recover-identity <公钥> / recover-privilege-code / revoke-privilege-code / init-admin <公钥> / set-password / open-admission / backup <新文件>"),
    }
    let config = Config::load()?;
    if args.first().is_some_and(|s| s == "backup") {
        let source = config.database.clone();
        let destination = std::path::PathBuf::from(
            args.get(1)
                .context("用法：ycall-server backup <不存在的新文件>")?,
        );
        tokio::task::spawn_blocking(move || Store::backup(&source, &destination)).await??;
        println!("Ycall 通信库与已完成频道文件备份已完成；恢复时保持数据库和同名 .files 目录配套。网站账号库/主密钥及旧浏览器身份另行保留。");
        return Ok(());
    }
    let store = Store::open(&config.database)?;
    match args.first().map(String::as_str) {
        Some("recover-privilege-code") => {
            deliver_privilege_code(store.recover_privilege_code().await?)?;
            return Ok(());
        }
        Some("init-admin") => {
            let public = args
                .get(1)
                .context("用法：ycall-server init-admin <客户端显示的身份公钥>")?;
            let uid = store.init_admin(public.clone()).await?;
            println!("管理员身份已绑定：{uid}");
            return Ok(());
        }
        Some("recover-identity") => {
            let public = args
                .get(1)
                .context("用法：停服后 ycall-server recover-identity <客户端身份公钥>")?;
            let uid = store.recover_identity(public.clone()).await?;
            println!("通信管理员身份已恢复：{uid}；旧领取码已作废，其他身份与数据保留。请重新启动服务并连接。");
            return Ok(());
        }
        Some("revoke-privilege-code") => {
            store.revoke_privilege_code().await?;
            println!("旧领取码已永久作废；正常重启不会重新发码。");
            return Ok(());
        }
        Some("set-password") => {
            let password = rpassword::prompt_password("服务器密码（5–12 位数字或字母）: ")?;
            let confirm = rpassword::prompt_password("再次输入: ")?;
            if password != confirm {
                bail!("两次密码不一致");
            }
            store.set_password(Some(password)).await?;
            println!("准入已改为服务器密码；现有连接保留，新连接须输入密码");
            return Ok(());
        }
        Some("open-admission") => {
            store.set_password(None).await?;
            println!("准入已改为开放加入，仍须身份签名认证");
            return Ok(());
        }
        Some("serve") | None => {}
        _ => {
            bail!("命令：serve / recover-identity <公钥> / recover-privilege-code / revoke-privilege-code / init-admin <公钥> / set-password / open-admission / backup <新文件> / export-types")
        }
    }
    if std::env::var_os("YCALL_WEB_ENABLED").is_some() {
        tracing::warn!("YCALL_WEB_ENABLED 已移除并忽略；通信进程不加载账号服务，请独立运行 Ycall ID（ycall-web）");
    }
    let stats_interval = ycall_server::config::stats_interval_from_env()?;
    let control = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("通信 TCP 监听失败（端口 {}）", config.bind.port()))?;
    let app = App::new(config, store).await?;
    // Do not consume the first-start issuance before media/files initialization succeeds.
    if let Some(code) = app.store.bootstrap_privilege_code().await? {
        deliver_privilege_code(code)?;
    }
    let routes = router(app.clone());
    let mut services = tokio::task::JoinSet::new();
    let stats_task = stats_interval
        .map(|interval| ycall_server::server::spawn_stats_task(app.clone(), interval));
    tracing::info!(
        port = control.local_addr()?.port(),
        "Ycall communication listener ready"
    );
    let token = app.shutdown.clone();
    services.spawn(
        axum::serve(
            control,
            routes.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(token.cancelled_owned())
        .into_future(),
    );
    let first = tokio::select! { result=services.join_next()=>result, _=shutdown()=>None, _=app.shutdown.cancelled()=>None };
    let drained = app.drain().await;
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while let Some(result) = services.join_next().await {
            result??;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("停止监听超时");
    // Still give listeners their existing shutdown window if session cleanup failed.
    drained?;
    stopped??;
    if let Some(task) = stats_task {
        let _ = task.await;
    }
    if let Some(result) = first {
        result??;
    }
    Ok(())
}
fn deliver_privilege_code(code: String) -> Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "\n========== 服务器管理员权限码 ==========\n权限码：{code}\n在“使用权限码”中输入，领取后失效。\n========================================\n")?;
    output.flush()?;
    Ok(())
}
async fn shutdown() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                tokio::select! {_=signal.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
            }
            Err(e) => {
                tracing::error!(%e,"signal listener failed");
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(%e,"signal listener failed");
        }
    }
}
