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

#[tokio::test]
async fn two_nodes_replicate_feed() {
    use dsh_client::hive::{FeedPosition, HiveNode};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let a = HiveNode::new("a".into(), None, None, None, None);
    let b = HiveNode::new("b".into(), None, None, None, None);

    let _a_link = a.link(
        "b",
        {
            let b = b.clone();
            Arc::new(move |frame| {
                let b = b.clone();
                tokio::spawn(async move {
                    if let Some((_, link)) = b.links().into_iter().find(|(peer, _)| peer == "a") {
                        link.receive(&frame);
                    }
                });
            })
        },
    );
    let _b_link = b.link(
        "a",
        {
            let a = a.clone();
            Arc::new(move |frame| {
                let a = a.clone();
                tokio::spawn(async move {
                    if let Some((_, link)) = a.links().into_iter().find(|(peer, _)| peer == "b") {
                        link.receive(&frame);
                    }
                });
            })
        },
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.append("chat", &json!("hello"), None);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();
    let _sub = a.subscribe(
        "b/chat",
        FeedPosition::new(None, 0, None),
        Arc::new(move |entries, _change| {
            for entry in &entries {
                if let Some(body) = entry.as_array().and_then(|a| a.get(1)) {
                    seen_clone.lock().unwrap().push(body.clone());
                }
            }
        }),
        None,
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*seen.lock().unwrap(), vec![json!("hello")]);
}
