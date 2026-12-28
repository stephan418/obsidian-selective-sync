mod auth;
mod config;
mod error;
mod files;
mod logging;
mod manifest;
mod session;
mod state;
mod store;
mod throttle;

use rocket::serde::json::{Json, Value, json};
use rocket::{State, catchers, routes};

use crate::state::AppState;

/// Placeholder route identifying the deployment; to be superseded by the
/// contract endpoints as they land.
#[rocket::get("/")]
fn index(state: &State<AppState>) -> Json<Value> {
    Json(json!({
        "service": "selective-sync-server",
        "version": env!("CARGO_PKG_VERSION"),
        "storage": state.storage_kind,
    }))
}

/// Build the full application for a config. Used by `main` and by the
/// integration tests; state initialization failure aborts startup.
async fn build_rocket(cfg: config::Config) -> rocket::Rocket<rocket::Build> {
    let app = AppState::init(&cfg)
        .await
        .unwrap_or_else(|e| panic!("startup failed: {e:?}"));

    rocket::custom(config::launch_figment(&cfg))
        .manage(app)
        // Every requested path + client IP is logged here (and again with
        // the response status); failed auth attempts are logged at their
        // rejection points in session.rs / auth.rs.
        .attach(logging::RequestLogger)
        .mount("/", routes![index])
        .mount(
            "/api",
            routes![
                session::whoami,
                files::list_files,
                files::get_file,
                files::put_file,
                files::delete_file,
                files::delete_revision,
                manifest::get_manifest,
                manifest::put_manifest
            ],
        )
        .mount(
            "/api/auth",
            routes![
                auth::register,
                auth::register_finish,
                auth::login,
                auth::login_finish,
                session::logout,
            ],
        )
        .register(
            "/",
            catchers![
                error::unauthorized_catcher,
                error::forbidden_catcher,
                error::throttled_catcher
            ],
        )
}

#[rocket::main]
async fn main() {
    let cfg = config::Config::from_env();
    if let Err(e) = build_rocket(cfg).await.launch().await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
