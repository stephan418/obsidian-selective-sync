mod config;
mod store;

use std::sync::Arc;

use rocket::serde::json::{json, Json, Value};
use rocket::{get, launch, routes, State};

pub struct AppState {
    // Read by the contract routes from M1 (opaque-ke setup, sessions, manifest).
    #[allow(dead_code)]
    pub store: Arc<store::Store>,
    pub storage_kind: &'static str,
}

/// Placeholder route identifying the deployment. To be superseded by the
/// contract endpoints (plan.md §3) as milestones land.
#[get("/")]
fn index(state: &State<AppState>) -> Json<Value> {
    Json(json!({
        "service": "selective-sync-server",
        "version": env!("CARGO_PKG_VERSION"),
        "storage": state.storage_kind,
    }))
}

#[launch]
fn rocket() -> _ {
    let storage = config::StorageConfig::from_env();
    let store = store::Store::init(&storage).expect("storage init failed");

    rocket::custom(config::launch_figment())
        .manage(AppState {
            store: Arc::new(store),
            storage_kind: storage.kind_label(),
        })
        .mount("/", routes![index])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_route_responds() {
        use rocket::local::blocking::Client;
        use rocket::http::Status;

        let client = Client::tracked(rocket()).expect("valid rocket");
        let response = client.get("/").dispatch();
        assert_eq!(response.status(), Status::Ok);

        let body = response.into_json::<Value>().expect("json body");
        assert_eq!(
            body.get("service").and_then(Value::as_str),
            Some("selective-sync-server")
        );
        // Default env -> local backend label reported.
        assert_eq!(body.get("storage").and_then(Value::as_str), Some("local"));
    }
}
