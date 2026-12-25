//! Hive feeds and node link replication.

use dsh_client::hive_feed::Feed;
use serde_json::json;

#[test]
fn feed_accept_and_trim() {
    let mut feed = Feed::new(Some("epoch-1".into()), Some(3));
    feed.append(&json!("a"), None);
    feed.append(&json!("b"), None);
    feed.append(&json!("c"), None);
    feed.append(&json!("d"), None);
    assert_eq!(feed.head, 4);
    // maxEntries = 3 keeps only the last 3.
    assert_eq!(feed.entries.len(), 3);
    assert_eq!(feed.floor, 1);
    let after = feed.after(0, None);
    assert_eq!(after.len(), 3);
    assert_eq!(after[0].as_array().unwrap()[1], json!("b"));
}

#[test]
fn feed_supersede_key() {
    let mut feed = Feed::new(Some("epoch-1".into()), None);
    let mut notes = serde_json::Map::new();
    notes.insert("k".into(), json!("delta"));
    feed.append(&json!("partial"), Some(&notes));
    let mut notes = serde_json::Map::new();
    notes.insert("x".into(), json!("delta"));
    feed.append(&json!("final"), Some(&notes));
    let after = feed.after(0, None);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].as_array().unwrap()[1], json!("final"));
}

#[test]
fn feed_restart_clears() {
    let mut feed = Feed::new(Some("epoch-1".into()), None);
    feed.append(&json!("a"), None);
    feed.restart("epoch-2", 5);
    assert_eq!(feed.epoch, "epoch-2");
    assert_eq!(feed.head, 5);
    assert!(feed.entries.is_empty());
}
