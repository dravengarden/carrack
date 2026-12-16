//! Local fixture transport used to test the conformance harness itself.
//! The TLS branch simulates a blocked handshake, not TLS implementation;
//! downstream adapters must run the same suite through their real TLS stack.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    IgnoreInjection,
    IgnoreAbsoluteDeadline,
    SlowBody,
}

struct FixtureTransport {
    injection: Option<InjectedStall>,
    fault: Fault,
}

fn bounded_interval(deadline: Instant, stall: Duration) -> io::Result<Duration> {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(stall);
    if remaining.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(remaining)
    }
}

impl BlockingRangeTransport for FixtureTransport {
    fn open(
        &self,
        req: &PreparedRequest,
        _: usize,
        deadline: Instant,
        stall: Duration,
    ) -> Result<BlockingResponse, TransportError> {
        if let Some(injection) = &self.injection {
            if self.fault != Fault::IgnoreInjection {
                let end = Instant::now() + stall;
                injection.block_until(if self.fault == Fault::IgnoreAbsoluteDeadline {
                    end
                } else {
                    end.min(deadline)
                });
            }
            return Err(TransportError::Timeout);
        }
        self.open_socket(req, deadline, stall).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                TransportError::Timeout
            } else {
                TransportError::Interrupted
            }
        })
    }
}

impl FixtureTransport {
    fn open_socket(
        &self,
        req: &PreparedRequest,
        deadline: Instant,
        stall: Duration,
    ) -> io::Result<BlockingResponse> {
        let tls = req.url.starts_with("https://");
        let address: std::net::SocketAddr = req
            .url
            .split_once("://")
            .unwrap()
            .1
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let mut socket = TcpStream::connect_timeout(&address, bounded_interval(deadline, stall)?)?;
        socket.set_write_timeout(Some(bounded_interval(deadline, stall)?))?;
        if tls {
            // A handshake prefix triggers the loopback fixture's TLS stall.
            socket.write_all(&[0x16, 0x03, 0x01, 0, 1, 1])?;
            socket.set_read_timeout(Some(bounded_interval(deadline, stall)?))?;
            socket.read_exact(&mut [0])?;
            return Err(io::ErrorKind::InvalidData.into());
        }
        socket.write_all(
            b"GET /object HTTP/1.1\r\nHost: loopback\r\nAccept-Encoding: identity\r\n\r\n",
        )?;
        let headers_deadline = deadline.min(Instant::now() + stall);
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            socket.set_read_timeout(Some(bounded_interval(headers_deadline, stall)?))?;
            let mut octet = [0];
            socket.read_exact(&mut octet)?;
            header.push(octet[0]);
        }
        let mut lines = std::str::from_utf8(&header).unwrap().lines();
        assert_eq!(lines.next(), Some("HTTP/1.1 200 OK"));
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.to_owned(), value.trim().to_owned()))
            .collect();
        Ok(BlockingResponse {
            status: 200,
            raw_headers: headers,
            body: Box::new(SocketBody {
                socket,
                deadline,
                stall,
                remaining: 4,
                cancel: req.cancel_token().clone(),
                fault: self.fault,
            }),
        })
    }
}

struct SocketBody {
    socket: TcpStream,
    deadline: Instant,
    stall: Duration,
    remaining: usize,
    cancel: CancelToken,
    fault: Fault,
}

impl Read for SocketBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        if self.cancel.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let interval = if self.fault == Fault::SlowBody {
            self.stall.saturating_mul(3)
        } else {
            bounded_interval(self.deadline, self.stall)?
        };
        self.socket.set_read_timeout(Some(interval))?;
        let capacity = self.remaining.min(buf.len());
        let n = self.socket.read(&mut buf[..capacity])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n;
        Ok(n)
    }
}

fn fixture(
    fault: Fault,
) -> impl Fn(Option<InjectedStall>) -> Result<FixtureTransport, TransportError> {
    move |injection| Ok(FixtureTransport { injection, fault })
}

#[test]
fn all_seven_transport_cases_and_both_binding_limits() {
    let results = run_transport_conformance(fixture(Fault::None)).unwrap();
    assert_eq!(results.len(), 13);
    for case in [
        StallCase::Dns,
        StallCase::Connect,
        StallCase::TlsHandshake,
        StallCase::StatusLine,
        StallCase::Headers,
        StallCase::Body,
    ] {
        for binding in [BindingLimit::Stall, BindingLimit::Deadline] {
            assert!(
                results
                    .iter()
                    .any(|row| row.case == case && row.binding == binding)
            );
        }
    }
    assert!(
        results
            .iter()
            .any(|row| row.case == StallCase::Cancellation)
    );
}

#[test]
fn harness_rejects_unexercised_injection_and_ignored_deadline() {
    let error = run_transport_conformance(fixture(Fault::IgnoreInjection)).unwrap_err();
    assert_eq!(error.case, StallCase::Dns);
    assert!(error.reason.contains("never entered"));
    let error = run_transport_conformance(fixture(Fault::IgnoreAbsoluteDeadline)).unwrap_err();
    assert_eq!(error.case, StallCase::Dns);
    assert_eq!(error.binding, BindingLimit::Deadline);
    assert!(error.elapsed > error.limit);
}

#[test]
fn harness_rejects_late_body_and_slow_scope_drain() {
    let timing = ConformanceTiming::default();
    let error = socket_trial(
        &fixture(Fault::SlowBody),
        Trial {
            case: StallCase::Body,
            binding: BindingLimit::Stall,
            timing,
        },
    )
    .unwrap_err();
    assert_eq!(error.case, StallCase::Body);
    assert!(error.elapsed > error.limit);
    let error = cancellation_trial(
        &fixture(Fault::SlowBody),
        Trial {
            case: StallCase::Cancellation,
            binding: BindingLimit::Cancellation,
            timing,
        },
    )
    .unwrap_err();
    assert_eq!(error.case, StallCase::Cancellation);
    assert!(error.elapsed > error.limit);
}
