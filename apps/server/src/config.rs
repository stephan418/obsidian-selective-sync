use std::net::IpAddr;

use rocket::figment::Figment;

const DEFAULT_HOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const DEFAULT_PORT: u16 = 8420;

/// Build the launch figment from environment (plan.md §7).
///
/// `HOST` and `PORT` default when unset; invalid values abort startup with a
/// clear message rather than binding somewhere unintended.
pub fn launch_figment() -> Figment {
    let host: IpAddr = match std::env::var("HOST") {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|e| panic!("invalid HOST '{raw}': {e}")),
        Err(_) => DEFAULT_HOST,
    };
    let port: u16 = match std::env::var("PORT") {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|e| panic!("invalid PORT '{raw}': {e}")),
        Err(_) => DEFAULT_PORT,
    };

    rocket::Config::figment()
        .merge(("address", host))
        .merge(("port", port))
}
