use std::env;
use std::process::ExitCode;

use ironwall_server::auth::create_admin_user;
use ironwall_server::db::Repository;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    if args.len() >= 2 && args[1] == "create-admin" {
        if args.len() < 4 {
            eprintln!("Usage: ironwall-server create-admin <email> <password> [database_url]");
            return ExitCode::from(2);
        }
        let email = &args[2];
        let password = &args[3];
        let db_url = args
            .get(4)
            .cloned()
            .or_else(|| env::var("IRONWALL_DATABASE_URL").ok())
            .unwrap_or_else(|| "sqlite://ironwall.db".to_string());

        match run_create_admin(&db_url, email, password).await {
            Ok(id) => {
                println!("Created admin user '{}' (id={})", email, id);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Failed to create admin user: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    println!(
        "ironwall-server {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        ironwall_shared::PROTOCOL_VERSION
    );
    ExitCode::SUCCESS
}

async fn run_create_admin(db_url: &str, email: &str, password: &str) -> Result<i64, String> {
    let repo = Repository::connect(db_url)
        .await
        .map_err(|e| e.to_string())?;
    repo.run_migrations().await.map_err(|e| e.to_string())?;
    let user = create_admin_user(&repo, email, password)
        .await
        .map_err(|e| e.to_string())?;
    Ok(user.id)
}
