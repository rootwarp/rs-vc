//! The generated systemd unit and the binary agree: the unit's credential is the one the binary
//! reads, and the unit's name is the one whose credentials mount it accepts.

use cl_engine::jwt::CREDENTIAL;
use cl_engine::service::{SERVICE, UNIT};
use cl_node::units::{generate, Config, Service, CREDENTIALS_DIR};

#[test]
fn the_generated_unit_loads_the_credential_the_binary_reads() {
    let config = Config::default().with_chain_uid(990).unwrap();
    let units = generate(&config).unwrap();
    let unit = units
        .iter()
        .find(|unit| unit.name == UNIT)
        .unwrap_or_else(|| panic!("no unit {UNIT}"));
    let loads: Vec<&str> = unit
        .text
        .lines()
        .filter(|line| line.starts_with("LoadCredential"))
        .collect();
    assert_eq!(
        loads,
        [format!(
            "LoadCredential={CREDENTIAL}:{CREDENTIALS_DIR}/{CREDENTIAL}"
        )]
    );
    assert_eq!(Service::Engine.credentials(), [CREDENTIAL]);
    assert_eq!(Service::Engine.binary(), SERVICE);
}
