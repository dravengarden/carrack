//! Keep a scratch-based Cloudflare Container available for bounded exec jobs.

fn main() {
    loop {
        std::thread::park();
    }
}
