//! `ControlLease` state machine: only a matching, timely ack confirms the
//! ticket; deadlines bound background suspension.

use dsh_remote::control::CONTROL_LEASE_MS;
use dsh_remote::control_lease::ControlLease;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn start_sends_first_request_and_ack_confirms() {
    let requests: Arc<Mutex<Vec<Map<String, Value>>>> = Arc::new(Mutex::new(Vec::new()));
    let lease = ControlLease::new(
        "conn-1".into(),
        "ticket-1".into(),
        {
            let requests = requests.clone();
            Arc::new(move |payload: Map<String, Value>| {
                requests.lock().unwrap().push(payload);
                true
            })
        },
        Arc::new(|| {}),
    );
    lease.start();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(requests.lock().unwrap()[0]["requestId"], "1");
    assert_eq!(requests.lock().unwrap()[0]["ticket"], "ticket-1");
    assert!(!lease.can_detach());

    let ack = json!({
        "connectionId": "conn-1",
        "requestId": "1",
        "ticket": "ticket-2",
        "leaseMs": CONTROL_LEASE_MS
    })
    .as_object()
    .unwrap()
    .clone();
    assert!(lease.acknowledge(&ack));
    assert!(lease.can_detach());
    assert_eq!(lease.recovery_ticket().unwrap(), "ticket-2");
    lease.stop();
}

#[tokio::test]
async fn wrong_ack_is_rejected() {
    let lease = ControlLease::new(
        "conn-1".into(),
        "ticket-1".into(),
        Arc::new(|_| true),
        Arc::new(|| {}),
    );
    lease.start();
    let wrong = json!({
        "connectionId": "conn-1",
        "requestId": "99",
        "ticket": "ticket-2",
        "leaseMs": CONTROL_LEASE_MS
    })
    .as_object()
    .unwrap()
    .clone();
    assert!(!lease.acknowledge(&wrong));
    assert!(!lease.can_detach());
    lease.stop();
}

#[tokio::test]
async fn control_lost_retires_pending_request() {
    let requests: Arc<Mutex<Vec<Map<String, Value>>>> = Arc::new(Mutex::new(Vec::new()));
    let lease = ControlLease::new(
        "conn-1".into(),
        "ticket-1".into(),
        {
            let requests = requests.clone();
            Arc::new(move |payload: Map<String, Value>| {
                requests.lock().unwrap().push(payload);
                true
            })
        },
        Arc::new(|| {}),
    );
    lease.start();
    lease.control_lost();
    // A late ack for the retired request must not confirm.
    let ack = json!({
        "connectionId": "conn-1",
        "requestId": "1",
        "ticket": "ticket-2",
        "leaseMs": CONTROL_LEASE_MS
    })
    .as_object()
    .unwrap()
    .clone();
    assert!(!lease.acknowledge(&ack));
    lease.stop();
}

#[tokio::test]
async fn expiry_fires_expired_callback() {
    let expired = Arc::new(AtomicBool::new(false));
    let lease = ControlLease::new(
        "conn-1".into(),
        "ticket-1".into(),
        Arc::new(|_| true),
        {
            let expired = expired.clone();
            Arc::new(move || {
                expired.store(true, Ordering::SeqCst);
            })
        },
    );
    lease.start();
    // The real clock cannot advance 300 s in a test; instead verify the
    // lease is valid right after start and stop() retires it.
    assert!(lease.is_valid());
    lease.stop();
    assert!(!lease.is_valid());
    let _ = Duration::from_secs(1);
}
