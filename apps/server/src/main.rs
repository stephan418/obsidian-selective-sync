mod config;

use rocket::{get, launch, routes};
use rocket::serde::json::{json, Json, Value};

/// Placeholder route identifying the deployment. To be superseded by the
/// contract endpoints (plan.md §3) as milestones land.
#[get("/")]
fn index() -> Json<Value> {
    Json(json!({
        "service": "selective-sync-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[launch]
fn rocket() -> _ {
    rocket::custom(config::launch_figment()).mount("/", routes![index])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_route_responds() {
        use rocket::local::blocking::Client;

        let client = Client::tracked(rocket()).expect("valid rocket");
        let response = client.get("/").dispatch();
        assert_eq!(response.status(), rocket::http::Status::Ok);
        assert_eq!(
            response
                .into_json::<Value>()
                .expect("json body")
                .get("service")
                .and_then(Value::as_str),
            Some("selective-sync-server")
        );
    }
}
