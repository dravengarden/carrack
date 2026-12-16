//! HTTP transport construction for mainland cloud-drive endpoints.

/// Builds a client that never consumes ambient HTTP proxy configuration.
///
/// Hawk's transparent routing policy is enforced independently by Stormbird.
/// This guard prevents `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, or their
/// lowercase variants from silently adding a second proxy hop to provider
/// control-plane or data-plane traffic.
pub(crate) fn direct_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().no_proxy()
}

#[cfg(test)]
mod tests {
    use super::direct_http_client_builder;
    use httpmock::Method::GET;
    use httpmock::MockServer;
    use std::net::SocketAddr;
    use std::process::Command;
    use std::time::Duration;

    const CHILD_ADDRESS: &str = "CARRACK_DIRECT_HTTP_TEST_ADDRESS";
    const TEST_NAME: &str = "transport::tests::direct_client_ignores_ambient_proxy";

    #[test]
    fn direct_client_ignores_ambient_proxy() {
        if let Some(address) = std::env::var_os(CHILD_ADDRESS) {
            let address = address
                .to_str()
                .expect("child address is UTF-8")
                .parse::<SocketAddr>()
                .expect("child address is a socket address");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            runtime.block_on(async move {
                let client = direct_http_client_builder()
                    .resolve("direct-origin.invalid", address)
                    .timeout(Duration::from_secs(2))
                    .build()
                    .expect("direct client");
                let response = client
                    .get("http://direct-origin.invalid/probe")
                    .send()
                    .await
                    .expect("ambient proxy is ignored");
                assert!(response.status().is_success());
            });
            return;
        }

        let server = MockServer::start();
        let probe = server.mock(|when, then| {
            when.method(GET).path("/probe");
            then.status(204);
        });
        let output = Command::new(std::env::current_exe().expect("current test executable"))
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ADDRESS, server.address().to_string())
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .env("http_proxy", "http://127.0.0.1:9")
            .env("https_proxy", "http://127.0.0.1:9")
            .env("all_proxy", "http://127.0.0.1:9")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .expect("spawn isolated proxy-environment probe");
        assert!(
            output.status.success(),
            "direct client child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        probe.assert_calls(1);
    }
}
