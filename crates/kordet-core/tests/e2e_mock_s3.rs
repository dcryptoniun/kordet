//! End-to-end integration tests for `kordet-core` against an in-process mock S3/R2 server.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{head, post};
use kordet_core::{
    CancelToken, DownloadOptions, S3Client, SendOptions, ShareLink, StateStore, StorageConfig,
    TransferEngine, TransferStatus,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockBucketState {
    objects: HashMap<String, Vec<u8>>,
    multiparts: HashMap<String, BTreeMap<u32, Vec<u8>>>,
    next_upload_id: u64,
    upload_part_hits: u32,
    corrupt_once_range_start: Option<u64>,
    corrupted_already: bool,
}

#[derive(Clone, Default)]
struct MockS3 {
    inner: Arc<Mutex<MockBucketState>>,
}

async fn start_mock_s3(state: MockS3) -> String {
    let app = Router::new()
        .route("/{bucket}", head(handle_head_bucket))
        .route(
            "/{bucket}/{*key}",
            post(handle_post)
                .put(handle_put)
                .get(handle_get)
                .delete(handle_delete),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn handle_head_bucket() -> StatusCode {
    StatusCode::OK
}

async fn handle_post(
    State(state): State<MockS3>,
    Path((bucket, key)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let full_key = format!("{bucket}/{key}");
    if q.contains_key("uploads") {
        let mut st = state.inner.lock().unwrap();
        st.next_upload_id += 1;
        let uid = format!("upload-{}", st.next_upload_id);
        st.multiparts.insert(uid.clone(), BTreeMap::new());
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"#
        );
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response();
    }
    if let Some(uid) = q.get("uploadId") {
        let xml_body = String::from_utf8_lossy(&body);
        let mut st = state.inner.lock().unwrap();
        let parts = st.multiparts.remove(uid).unwrap_or_default();
        let mut assembled = Vec::new();
        // Assemble in XML PartNumber order (sorted).
        for (num, data) in parts {
            let marker = format!("<PartNumber>{num}</PartNumber>");
            if xml_body.contains(&marker) {
                assembled.extend_from_slice(&data);
            }
        }
        st.objects.insert(full_key, assembled);
        return (
            StatusCode::OK,
            "<CompleteMultipartUploadResult></CompleteMultipartUploadResult>",
        )
            .into_response();
    }
    StatusCode::BAD_REQUEST.into_response()
}

async fn handle_put(
    State(state): State<MockS3>,
    Path((bucket, key)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let full_key = format!("{bucket}/{key}");
    if let (Some(part_str), Some(uid)) = (q.get("partNumber"), q.get("uploadId")) {
        let part_num: u32 = part_str.parse().unwrap();
        let etag = format!("\"{}\"", blake3::hash(&body).to_hex());
        let mut st = state.inner.lock().unwrap();
        st.upload_part_hits += 1;
        st.multiparts
            .entry(uid.clone())
            .or_default()
            .insert(part_num, body.to_vec());
        return (StatusCode::OK, [(header::ETAG, etag)], "").into_response();
    }
    let mut st = state.inner.lock().unwrap();
    st.objects.insert(full_key, body.to_vec());
    StatusCode::OK.into_response()
}

async fn handle_get(
    State(state): State<MockS3>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let full_key = format!("{bucket}/{key}");
    let mut st = state.inner.lock().unwrap();
    let Some(data) = st.objects.get(&full_key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(spec) = range_hdr.strip_prefix("bytes=")
    {
        let mut split = spec.split('-');
        let start: usize = split.next().unwrap().parse().unwrap();
        let end: usize = split
            .next()
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().unwrap())
            .unwrap_or(data.len().saturating_sub(1));
        let mut slice = data[start..=end.min(data.len() - 1)].to_vec();
        if st.corrupt_once_range_start == Some(start as u64) && !st.corrupted_already {
            st.corrupted_already = true;
            if let Some(first) = slice.first_mut() {
                *first ^= 0xFF;
            }
        }
        return (StatusCode::PARTIAL_CONTENT, slice).into_response();
    }
    (StatusCode::OK, data).into_response()
}

async fn handle_delete(
    State(state): State<MockS3>,
    Path((bucket, key)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let full_key = format!("{bucket}/{key}");
    let mut st = state.inner.lock().unwrap();
    if let Some(uid) = q.get("uploadId") {
        st.multiparts.remove(uid);
        return StatusCode::NO_CONTENT.into_response();
    }
    st.objects.remove(&full_key);
    StatusCode::NO_CONTENT.into_response()
}

fn make_engine(endpoint: &str) -> TransferEngine {
    let cfg = StorageConfig {
        endpoint: endpoint.into(),
        region: "auto".into(),
        bucket: "kordet-test".into(),
        access_key_id: "test-access-key".into(),
        secret_access_key: "test-secret-key".into(),
        force_path_style: true,
        portal_base_url: Some("https://dl.example.test".into()),
    };
    let s3 = S3Client::new(cfg).unwrap();
    let store = StateStore::open_in_memory().unwrap();
    TransferEngine::new(s3, store)
}

#[tokio::test]
async fn test_e2e_encrypted_file_send_download_and_purge() {
    let mock = MockS3::default();
    let endpoint = start_mock_s3(mock.clone()).await;
    let engine = make_engine(&endpoint);

    let dir = tempfile::tempdir().unwrap();
    let src_file = dir.path().join("footage.raw");
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(&src_file, &payload).unwrap();

    let up = engine
        .send_path(
            &src_file,
            SendOptions {
                chunk_size_override: Some(32 * 1024),
                concurrency: 4,
                presign_batch_size: 2,
                encrypt: true,
                ..Default::default()
            },
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(up.total_parts, 5);
    assert!(up.share_link.starts_with("https://dl.example.test/t/"));
    assert!(up.share_link.contains("#k="));

    // Confirm stored object is ciphertext (different from plaintext).
    {
        let st = mock.inner.lock().unwrap();
        let stored = st
            .objects
            .get(&format!("kordet-test/{}", up.manifest.payload_key))
            .unwrap();
        assert_ne!(stored.as_slice(), payload.as_slice());
        assert_eq!(stored.len(), payload.len() + 5 * 16);
    }

    // Download & verify byte-for-byte recovery.
    let link = ShareLink::parse(&up.share_link).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let dl = engine
        .download_transfer(
            &link,
            out_dir.path(),
            DownloadOptions::default(),
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(dl.merkle_root, up.merkle_root);
    assert_eq!(fs::read(&dl.output_path).unwrap(), payload);

    // Purge immediately and verify remote objects are gone.
    engine.purge_transfer(&up.transfer_id).await.unwrap();
    let rec = engine
        .state()
        .get_transfer(&up.transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, TransferStatus::Purged);
    let st = mock.inner.lock().unwrap();
    assert!(
        !st.objects
            .contains_key(&format!("kordet-test/{}", up.manifest.payload_key))
    );
}

#[tokio::test]
async fn test_e2e_corrupted_chunk_retries_automatically() {
    let mock = MockS3::default();
    let endpoint = start_mock_s3(mock.clone()).await;
    let engine = make_engine(&endpoint);

    let dir = tempfile::tempdir().unwrap();
    let src_file = dir.path().join("camera.braw");
    let payload: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 7) % 256) as u8).collect();
    fs::write(&src_file, &payload).unwrap();

    let up = engine
        .send_path(
            &src_file,
            SendOptions {
                chunk_size_override: Some(32 * 1024),
                concurrency: 2,
                encrypt: true,
                ..Default::default()
            },
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    // Inject corruption on the first download attempt of part 2.
    {
        let mut st = mock.inner.lock().unwrap();
        st.corrupt_once_range_start = Some(32 * 1024 + 16);
    }

    let link = ShareLink::parse(&up.share_link).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let dl = engine
        .download_transfer(
            &link,
            out_dir.path(),
            DownloadOptions::default(),
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(fs::read(&dl.output_path).unwrap(), payload);
    assert!(mock.inner.lock().unwrap().corrupted_already);
}

#[tokio::test]
async fn test_e2e_directory_virtual_tar_roundtrip() {
    let mock = MockS3::default();
    let endpoint = start_mock_s3(mock).await;
    let engine = make_engine(&endpoint);

    let src_root = tempfile::tempdir().unwrap();
    let project = src_root.path().join("film_project");
    fs::create_dir_all(project.join("audio")).unwrap();
    fs::create_dir_all(project.join("video")).unwrap();
    fs::write(project.join("readme.md"), b"Color grade notes").unwrap();
    fs::write(project.join("audio/stem1.wav"), vec![11u8; 40_000]).unwrap();
    fs::write(project.join("video/reel1.mov"), vec![22u8; 60_000]).unwrap();

    let up = engine
        .send_path(
            &project,
            SendOptions {
                chunk_size_override: Some(32 * 1024),
                concurrency: 4,
                encrypt: true,
                ..Default::default()
            },
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    assert!(up.is_archive);
    let link = ShareLink::parse(&up.share_link).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let dl = engine
        .download_transfer(
            &link,
            out_dir.path(),
            DownloadOptions::default(),
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(dl.extracted_files, Some(3));
    assert_eq!(
        fs::read(dl.output_path.join("readme.md")).unwrap(),
        b"Color grade notes"
    );
    assert_eq!(
        fs::read(dl.output_path.join("audio/stem1.wav")).unwrap(),
        vec![11u8; 40_000]
    );
    assert_eq!(
        fs::read(dl.output_path.join("video/reel1.mov")).unwrap(),
        vec![22u8; 60_000]
    );
}

#[tokio::test]
async fn test_e2e_anonymous_presigned_download_no_credentials() {
    let mock = MockS3::default();
    let endpoint = start_mock_s3(mock).await;
    let engine = make_engine(&endpoint);

    let dir = tempfile::tempdir().unwrap();
    let src_file = dir.path().join("deliverable.mov");
    let payload: Vec<u8> = (0..(120 * 1024)).map(|i| ((i * 13) % 253) as u8).collect();
    fs::write(&src_file, &payload).unwrap();

    let up = engine
        .send_path(
            &src_file,
            SendOptions {
                chunk_size_override: Some(32 * 1024),
                concurrency: 4,
                encrypt: true,
                embed_presigned_download: true,
                ..Default::default()
            },
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    let link = ShareLink::parse(&up.share_link).unwrap();
    assert!(link.has_presigned_download());

    // Download using ONLY the share link and an empty local StateStore (zero S3 credentials!).
    let receiver_state = StateStore::open_in_memory().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let dl = kordet_core::download_from_presigned_link(
        &link,
        out_dir.path(),
        &receiver_state,
        DownloadOptions::default(),
        None,
        CancelToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(dl.merkle_root, up.merkle_root);
    assert_eq!(fs::read(&dl.output_path).unwrap(), payload);
}

#[tokio::test]
async fn test_e2e_100_small_files_virtual_tar() {
    let mock = MockS3::default();
    let endpoint = start_mock_s3(mock).await;
    let engine = make_engine(&endpoint);

    let src_root = tempfile::tempdir().unwrap();
    let batch = src_root.path().join("tiny_assets");
    for i in 0..100u32 {
        let sub = batch.join(format!("dir_{}", i % 5));
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join(format!("asset_{i:03}.txt")),
            format!("payload-{i}"),
        )
        .unwrap();
    }

    let up = engine
        .send_path(
            &batch,
            SendOptions {
                chunk_size_override: Some(32 * 1024),
                concurrency: 4,
                encrypt: true,
                ..Default::default()
            },
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();

    let link = ShareLink::parse(&up.share_link).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let dl = engine
        .download_transfer(
            &link,
            out_dir.path(),
            DownloadOptions::default(),
            None,
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(dl.extracted_files, Some(100));
    assert_eq!(
        fs::read_to_string(dl.output_path.join("dir_2/asset_042.txt")).unwrap(),
        "payload-42"
    );
}
