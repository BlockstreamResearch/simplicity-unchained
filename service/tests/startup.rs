mod common;

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use common::{ServiceProcess, configuration, test_directory, write_configuration};

const KEY: [u8; 32] = [0xcd; 32];

#[test]
fn missing_configuration_exits_unsuccessfully() {
    let directory = test_directory();
    ServiceProcess::spawn(directory.path(), None).assert_failure("Failed to load config");
    ServiceProcess::spawn(
        directory.path(),
        Some(&directory.path().join("missing.toml")),
    )
    .assert_failure("Failed to load config");
    ServiceProcess::spawn(directory.path(), Some(directory.path()))
        .assert_failure("Failed to load config");
}

#[test]
fn missing_empty_and_invalid_keys_fail_closed() {
    let directory = test_directory();
    for (key, error) in [
        ("".to_string(), "Invalid private key"),
        ("not-hex".to_string(), "Invalid private key hex"),
        (hex::encode([0; 32]), "Invalid private key"),
        (hex::encode([1; 31]), "Invalid private key"),
    ] {
        let file = write_configuration(directory.path(), &configuration(&key, 0));
        ServiceProcess::spawn(directory.path(), Some(file.path())).assert_failure(error);
    }
    let file = write_configuration(
        directory.path(),
        "[service]\nport = 0\nbitcoin_network = \"testnet4\"\n",
    );
    ServiceProcess::spawn(directory.path(), Some(file.path()))
        .assert_failure("failed to parse config");
}

#[test]
fn malformed_configuration_does_not_log_private_key_contents() {
    let directory = test_directory();
    let marker = "must-not-appear-in-logs";
    let file = write_configuration(
        directory.path(),
        &configuration(marker, 0).replace(
            &format!("private_key = \"{marker}\""),
            &format!("private_key = \"{marker}\" invalid"),
        ),
    );
    let logs = ServiceProcess::spawn(directory.path(), Some(file.path()))
        .assert_failure("failed to parse config");
    assert!(!logs.contains(marker));
}

#[test]
fn invalid_bitcoin_network_exits_unsuccessfully() {
    let directory = test_directory();
    let config = configuration(&hex::encode(KEY), 0);
    let file = write_configuration(
        directory.path(),
        &config.replace("testnet4", "invalid-network"),
    );
    ServiceProcess::spawn(directory.path(), Some(file.path()))
        .assert_failure("Failed to parse Bitcoin network");
}

#[test]
fn legacy_elements_field_cannot_replace_explicit_bitcoin_network() {
    let directory = test_directory();
    let config = format!(
        "{}elements_network = \"liquidtestnet\"\n",
        configuration(&hex::encode([0xcd; 32]), 0).replace("bitcoin_network = \"testnet4\"\n", ""),
    );
    let file = write_configuration(directory.path(), &config);
    ServiceProcess::spawn(directory.path(), Some(file.path()))
        .assert_failure("failed to parse config");
}

#[test]
fn occupied_port_exits_unsuccessfully() {
    let directory = test_directory();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let file = write_configuration(
        directory.path(),
        &configuration(&hex::encode(KEY), listener.local_addr().unwrap().port()),
    );
    ServiceProcess::spawn(directory.path(), Some(file.path())).assert_failure("Failed to bind");
}

#[test]
fn explicit_read_only_configuration_starts_and_serves_requests() {
    let directory = test_directory();
    let file = write_configuration(
        directory.path(),
        &format!(
            "{}elements_network = \"liquidtestnet\"\n",
            configuration(&hex::encode(KEY), 0),
        ),
    );
    let mut permissions = fs::metadata(file.path()).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(file.path(), permissions).unwrap();
    let mut process = ServiceProcess::spawn(directory.path(), Some(file.path()));
    let mut connection = TcpStream::connect(process.wait_until_listening()).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    connection.write_all(
        b"GET /simplicity-unchained/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ).unwrap();
    let mut response = String::new();
    connection.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("\"version\":"));
}

#[test]
fn shipped_example_has_no_usable_key() {
    let example: toml::Value = toml::from_str(include_str!("../config.example.toml")).unwrap();
    assert_eq!(example["service"]["private_key"].as_str(), Some(""));
    let directory = test_directory();
    let file = write_configuration(directory.path(), include_str!("../config.example.toml"));
    ServiceProcess::spawn(directory.path(), Some(file.path()))
        .assert_failure("Invalid private key");
}

#[test]
fn out_of_range_worker_limits_exit_unsuccessfully() {
    for (option, expected) in [
        ("worker_slots = 0", "worker_slots must be 1 to 1024"),
        (
            "worker_timeout_ms = 0",
            "worker_timeout_ms must be 1 to 5000",
        ),
        (
            "worker_timeout_ms = 5001",
            "worker_timeout_ms must be 1 to 5000",
        ),
    ] {
        let directory = test_directory();
        let contents = configuration(&hex::encode([0xcd; 32]), 1) + option;
        let file = write_configuration(directory.path(), &contents);
        ServiceProcess::spawn(directory.path(), Some(file.path())).assert_failure(expected);
    }
}

#[test]
fn unusable_jet_plugins_exit_unsuccessfully() {
    let directory = test_directory();
    let text = directory.path().join("text.so");
    std::fs::write(&text, "not a library").unwrap();
    for path in [text.as_path(), std::path::Path::new("missing.so")] {
        let option = format!("jet_plugin = {path:?}");
        let contents = configuration(&hex::encode([0xcd; 32]), 1) + &option;
        let file = write_configuration(directory.path(), &contents);
        ServiceProcess::spawn(directory.path(), Some(file.path()))
            .assert_failure(&format!("Failed to load jet plugin {}", path.display()));
    }
}

/// Deployed configurations must keep working.
#[test]
fn bitcoin_network_names_ignore_case() {
    let directory = test_directory();
    let contents = configuration(&hex::encode(KEY), 0).replace("testnet4", "Testnet4");
    let file = write_configuration(directory.path(), &contents);
    ServiceProcess::spawn(directory.path(), Some(file.path())).wait_until_listening();
}
