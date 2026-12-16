//! Admission control and request decoding. tests/isolation.rs covers the operations.

use std::{convert::Infallible, pin::Pin, task, time::Duration};

use axum::{
    body::{Body, Bytes, HttpBody},
    http::Request,
};
use tower::ServiceExt;

use super::*;

const POST_PATHS: [&str; 6] = [
    "/simplicity-unchained/bitcoin/contract",
    "/simplicity-unchained/bitcoin/evaluate",
    "/simplicity-unchained/bitcoin/sign",
    "/simplicity-unchained/liquid/contract",
    "/simplicity-unchained/liquid/evaluate",
    "/simplicity-unchained/liquid/sign",
];

fn test_state() -> SignerState {
    SignerState::new(
        &hex::encode([0xcd; 32]),
        Network::Testnet4,
        Network::LiquidTestnet,
        WorkPool::for_tests(),
    )
    .unwrap()
}

async fn send(state: &SignerState, request: Request<Body>) -> Response {
    routes(state.clone()).oneshot(request).await.unwrap()
}

fn post(path: &str, body: &'static str) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn removed_profiles_answer_even_when_workers_are_busy() {
    let state = test_state();
    let slots = state.work.fill();
    for (path, expected) in [
        (
            "/simplicity-unchained/policy/bitcoin/sign",
            StatusCode::GONE,
        ),
        (
            "/simplicity-unchained/policy/liquid/capabilities",
            StatusCode::GONE,
        ),
        ("/simplicity-unchained/sign/psbt", StatusCode::NOT_FOUND),
        ("/simplicity-unchained/ethereum/sign", StatusCode::NOT_FOUND),
    ] {
        let response = send(&state, post(path, "{}")).await;
        assert_eq!(response.status(), expected, "{path}");
    }
    drop(slots);
}

#[tokio::test]
async fn busy_workers_refuse_work_before_reading_it() {
    let state = test_state();
    let slots = state.work.fill();
    for path in POST_PATHS {
        let response = send(&state, Request::post(path).body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    for path in ["version", "bitcoin/capabilities", "liquid/capabilities"] {
        let request = Request::get(format!("/simplicity-unchained/{path}"));
        let response = send(&state, request.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    drop(slots);
    state.work.assert_idle();
}

#[tokio::test]
async fn malformed_requests_release_their_slots() {
    let state = test_state();
    for path in POST_PATHS {
        for body in ["{}", r#"{"contract": {}, "extra": 1}"#] {
            let response = send(&state, post(path, body)).await;
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
        state.work.assert_idle();
    }
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let state = test_state();
    let request = Request::post(POST_PATHS[2])
        .header("content-type", "application/json")
        .body(Body::from(vec![b' '; MAX_BODY_BYTES + 1]))
        .unwrap();
    let response = send(&state, request).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn stalled_bodies_never_hold_slots_and_hit_the_request_deadline() {
    struct StalledBody;
    impl HttpBody for StalledBody {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
        ) -> task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            task::Poll::Pending
        }
    }
    let state = SignerState {
        work: WorkPool::new(2, Duration::from_millis(100)),
        ..test_state()
    };
    let stalled: Vec<_> = (0..4)
        .map(|_| {
            let request = Request::post(POST_PATHS[0])
                .header("content-type", "application/json")
                .body(Body::new(StalledBody))
                .unwrap();
            tokio::spawn(routes(state.clone()).oneshot(request))
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    state.work.assert_idle();
    for request in stalled {
        let response = tokio::time::timeout(Duration::from_secs(8), request)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    }
    state.work.assert_idle();
}
