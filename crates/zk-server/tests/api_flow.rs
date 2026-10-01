//! End-to-end over HTTP: enrol (FR-1), sync status (FR-1b), get a nonce
//! (FR-3), prove on the "device" (FR-2, FR-4, NFR-2), verify online (FR-5,
//! FR-7b), replay rejection (FR-6), revocation (FR-9).

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use rand::rngs::OsRng;
use serde_json::{json, Value};
use tower::ServiceExt;

use ark_serialize::CanonicalSerialize;
use zk_authority::IssuerPublicParams;
use zk_core::{CommitmentParams, Credential, Predicate, PredicateOp, StatusObject};
use zk_prover::{assemble_proof_packet_with_device, AssemblePacketInput, DeviceSecretKey};
use zk_server::{
    authority::Authority,
    encoding::{from_cbor_base64, to_cbor_base64},
    router,
    schema::demo_schema,
    AppState,
};

fn app() -> Router {
    router(AppState::new(Authority::generate(demo_schema()).unwrap()))
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(match body {
            Some(b) => Body::from(b.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

fn device_pk_hex(key: &DeviceSecretKey) -> String {
    let mut buf = Vec::new();
    key.public_key().serialize_compressed(&mut buf).unwrap();
    hex::encode(buf)
}

fn issue_body(holder_id: &str, device: &DeviceSecretKey) -> Value {
    json!({
        "holderId": holder_id,
        "dob": "1998-05-15",
        "name": "Alice",
        "citizenship": "LK",
        "income": 75000,
        "validityYears": 5,
        "devicePublicKey": device_pk_hex(device),
    })
}

fn prove(
    params: &IssuerPublicParams,
    credential: &Credential,
    device: &DeviceSecretKey,
    nonce_hex: &str,
    status: Option<&StatusObject>,
) -> String {
    let nonce: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
    let predicates = [Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    }];
    let packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &params.credential_pk,
            credential,
            schema: &params.schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &CommitmentParams::default(),
            status,
        },
        device,
        &mut OsRng,
    )
    .unwrap();
    to_cbor_base64(&packet).unwrap()
}

async fn new_nonce(app: &Router) -> String {
    let (code, body) = call(app, "POST", "/api/verifier/nonces", None).await;
    assert_eq!(code, StatusCode::OK);
    body["nonce"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn full_online_flow() {
    let app = app();

    let (code, body) = call(&app, "GET", "/api/authority/public-params", None).await;
    assert_eq!(code, StatusCode::OK);
    let params: IssuerPublicParams = serde_json::from_value(body).unwrap();

    // FR-1: enrol with only the device *public* key.
    let device = DeviceSecretKey::generate(&mut OsRng);
    let (code, body) = call(
        &app,
        "POST",
        "/api/authority/credentials",
        Some(issue_body("HOLDER-001", &device)),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let credential: Credential = from_cbor_base64(body["credential"].as_str().unwrap()).unwrap();
    assert_eq!(body["credentialId"], "HOLDER-001");

    // FR-1b: Prover syncs and caches a signed status object.
    let (code, body) = call(
        &app,
        "GET",
        "/api/authority/credentials/HOLDER-001/status",
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["isRevoked"], false);
    let status: StatusObject = from_cbor_base64(body["status"].as_str().unwrap()).unwrap();

    // FR-3/FR-5/FR-7b: prove on-device, verify online.
    let nonce = new_nonce(&app).await;
    let packet = prove(&params, &credential, &device, &nonce, Some(&status));
    let (code, body) = call(
        &app,
        "POST",
        "/api/verifier/verify",
        Some(json!({ "packet": packet })),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["valid"], true);
    assert_eq!(body["status"], "Fresh");
    assert_eq!(body["liveStatusChecked"], true);
    assert_eq!(body["results"][0]["satisfied"], true);

    // FR-8: the response carries no attribute values.
    let text = body.to_string();
    for raw in ["1998-05-15", "Alice", "75000"] {
        assert!(!text.contains(raw), "verifier response leaked {raw}");
    }

    // FR-6: replaying the same packet fails.
    let (code, _) = call(
        &app,
        "POST",
        "/api/verifier/verify",
        Some(json!({ "packet": packet })),
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    // FR-9: after revocation, the live check rejects even though the
    // Prover still presents its cached "not revoked" status.
    let (code, _) = call(
        &app,
        "POST",
        "/api/authority/credentials/HOLDER-001/revoke",
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let nonce = new_nonce(&app).await;
    let packet = prove(&params, &credential, &device, &nonce, Some(&status));
    let (code, body) = call(
        &app,
        "POST",
        "/api/verifier/verify",
        Some(json!({ "packet": packet })),
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"], "Credential has been revoked");
}

#[tokio::test]
async fn issuance_rejects_bad_input() {
    let app = app();
    let device = DeviceSecretKey::generate(&mut OsRng);

    let (code, _) = call(
        &app,
        "POST",
        "/api/authority/credentials",
        Some(issue_body("HOLDER-002", &device)),
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    // Re-enrolling the same holder id is refused.
    let (code, _) = call(
        &app,
        "POST",
        "/api/authority/credentials",
        Some(issue_body("HOLDER-002", &device)),
    )
    .await;
    assert_eq!(code, StatusCode::CONFLICT);

    let mut bad_key = issue_body("HOLDER-003", &device);
    bad_key["devicePublicKey"] = json!("00".repeat(48));
    let (code, _) = call(&app, "POST", "/api/authority/credentials", Some(bad_key)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, _) = call(&app, "GET", "/api/authority/credentials/NOPE/status", None).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn verify_rejects_garbage_packet() {
    let app = app();
    let (code, _) = call(
        &app,
        "POST",
        "/api/verifier/verify",
        Some(json!({ "packet": "not base64!" })),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
}
