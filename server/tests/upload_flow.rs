//! Uploads nobody sends: how many an account may have, and that they go away.
//! Against testcontainers.

mod common;

use bysyc_server::attachments::remove_unclaimed;
use common::{Account, Harness, account, call, guild, setup};
use serde_json::{Value, json};

async fn reserve(h: &Harness, who: &Account, size: i64) -> (u16, Value) {
    let body = json!({"name": "a.bin", "size": size, "nonce": "AAAA"});
    let url = format!("{}/attachments", h.base_url);
    call("POST", url, &who.token, Some(body)).await
}

async fn upload_image(h: &Harness, who: &Account) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{}/attachments/image", h.base_url))
        .bearer_auth(&who.token)
        .body(b"RIFF\x04\0\0\0WEBPVP8 ".to_vec())
        .send()
        .await
        .expect("send");
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or_default())
}

fn id(answer: &Value) -> i64 {
    answer["attachment"]["id"].as_i64().expect("id")
}

async fn send(h: &Harness, who: &Account, channel: i64, attachment: i64) {
    let body = json!({"kind": "chat", "content": "AAAA", "reply_to": null,
                      "attachment_id": attachment});
    let url = format!("{}/channels/{channel}/messages", h.base_url);
    assert_eq!(call("POST", url, &who.token, Some(body)).await.0, 200);
}

#[tokio::test]
async fn unsent_uploads_are_limited_per_account() {
    let h = setup().await;
    let a = account(&h.state, "la").await;
    let b = account(&h.state, "lb").await;
    let g = guild(&h.state, &[a.id]).await;
    let (_, first) = reserve(&h, &a, 1).await;
    // At the count limit, however many ask at once.
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..60 {
        let url = format!("{}/attachments", h.base_url);
        let token = a.token.clone();
        let body = json!({"name": "a.bin", "size": 1, "nonce": "AAAA"});
        requests.spawn(async move { call("POST", url, &token, Some(body)).await.0 });
    }
    let answers = requests.join_all().await;
    assert_eq!(answers.iter().filter(|s| **s == 200).count(), 49);
    assert_eq!(answers.iter().filter(|s| **s == 429).count(), 11);
    let (status, answer) = upload_image(&h, &a).await;
    assert_eq!((status, &answer["code"]), (429, &json!("rate_limited")));
    // Sending one makes room, and nobody else is affected.
    send(&h, &a, g.text, id(&first)).await;
    assert_eq!(upload_image(&h, &a).await.0, 200);
    assert_eq!(reserve(&h, &a, 1).await.0, 429);

    // The total size counts too: ten of the largest.
    let largest = h.state.config.attachment_max_bytes as i64;
    for _ in 0..10 {
        assert_eq!(reserve(&h, &b, largest).await.0, 200);
    }
    assert_eq!(reserve(&h, &b, 1).await.0, 429);
}

#[tokio::test]
async fn unsent_uploads_are_removed_after_a_day() {
    let h = setup().await;
    let a = account(&h.state, "ra").await;
    let g = guild(&h.state, &[a.id]).await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        let (status, answer) = upload_image(&h, &a).await;
        assert_eq!(status, 200);
        ids.push(id(&answer));
    }
    let [old, older, fresh, sent] = ids[..] else {
        unreachable!()
    };
    send(&h, &a, g.text, sent).await;
    sqlx::query(
        "UPDATE attachments SET created_at = now() - interval '25 hours' WHERE id = ANY($1)",
    )
    .bind([old, older, sent])
    .execute(&h.state.pg)
    .await
    .expect("age");
    let mut links = Vec::new();
    for id in &ids {
        let url = format!("{}/attachments/{id}/download-url", h.base_url);
        let (_, link) = call("GET", url, &a.token, None).await;
        links.push(link["url"].as_str().expect("url").to_owned());
    }

    // Two processes at once.
    let (x, y) = tokio::join!(remove_unclaimed(&h.state), remove_unclaimed(&h.state));
    assert!(x.is_ok() && y.is_ok());
    let left: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM attachments WHERE uploader_id = $1 ORDER BY id")
            .bind(a.id)
            .fetch_all(&h.state.pg)
            .await
            .expect("rows");
    assert_eq!(left, [fresh, sent]);
    let mut stored = Vec::new();
    for link in links {
        let resp = reqwest::get(link).await.expect("get");
        stored.push(resp.status().as_u16());
    }
    assert_eq!(stored, [404, 404, 200, 200]);
}
