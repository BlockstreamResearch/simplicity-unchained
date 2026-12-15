//! Accept loop that bounds how long, and how many, clients can hold connections open.
//!
//! `axum::serve` applies no header timeout, so idle clients could otherwise accumulate.

use std::{convert::Infallible, pin::pin, sync::Arc, time::Duration};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Also bounds buffered request bodies to this many times the body limit.
const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Covers the headers, the request deadline and writing the reply to a slow reader.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Time for requests in progress to finish after a stop signal. Docker and similar tools
/// kill the process 10 seconds after the signal by default.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Serves until `shutdown` completes, then lets requests in progress finish.
pub(crate) async fn serve(listener: TcpListener, app: Router, shutdown: impl Future<Output = ()>) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let stopping = watch::Sender::new(false);
    // Ending the accept loop drops the listener, so new connections are refused.
    tokio::select! {
        never = accept(listener, app, &connections, &stopping) => match never {},
        () = shutdown => {}
    }
    stopping.send_replace(true);
    let all_closed = connections.acquire_many(MAX_CONNECTIONS as u32);
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, all_closed)
        .await
        .is_err()
    {
        log::warn!("Closing connections that did not finish in time");
    }
}

async fn accept(
    listener: TcpListener,
    app: Router,
    connections: &Arc<Semaphore>,
    stopping: &watch::Sender<bool>,
) -> Infallible {
    loop {
        let permit = Arc::clone(connections)
            .acquire_owned()
            .await
            .expect("the connection semaphore is never closed");
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // For example, out of file descriptors: back off instead of spinning.
                log::error!("Failed to accept connection: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let service = TowerToHyperService::new(app.clone());
        let mut stopping = stopping.subscribe();
        tokio::spawn(async move {
            let _permit = permit;
            // One request per connection, so the timeout never interrupts a later one.
            let mut connection = pin!(
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
            );
            let stopped = async move {
                let _ = stopping.wait_for(|stopping| *stopping).await;
            };
            let finished = async {
                tokio::select! {
                    result = connection.as_mut() => return result,
                    () = stopped => {}
                }
                // Closes an idle connection at once and finishes a request in progress.
                connection.as_mut().graceful_shutdown();
                connection.await
            };
            match tokio::time::timeout(CONNECTION_TIMEOUT, finished).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => log::debug!("Connection error: {error}"),
                Err(_) => log::debug!("Connection timed out"),
            }
        });
    }
}
