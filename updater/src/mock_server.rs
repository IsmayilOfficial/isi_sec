use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct MockServerRoutes {
    pub manifest_json: String,
    pub bundle_bytes: Vec<u8>,
    pub manifest_status: u16,
    pub bundle_status: u16,
}

/// Локальный HTTP/1.1 mock-сервер обновлений для интеграционных тестов.
/// Обслуживает `/manifest.json` и `/bundle.json` на loopback-порту 127.0.0.1.
pub struct MockUpdateServer {
    port: u16,
    routes: Arc<Mutex<MockServerRoutes>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockUpdateServer {
    pub fn start(manifest_json: String, bundle_bytes: Vec<u8>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();

        let routes = Arc::new(Mutex::new(MockServerRoutes {
            manifest_json,
            bundle_bytes,
            manifest_status: 200,
            bundle_status: 200,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));

        let thread_routes = Arc::clone(&routes);
        let thread_shutdown = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !thread_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                        let mut req_buf = [0u8; 4096];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");

                        let (status, content_type, body): (u16, &str, Vec<u8>) =
                            match thread_routes.lock() {
                                Ok(r) => {
                                    if path.starts_with("/manifest.json") {
                                        if r.manifest_status == 200 {
                                            (200, "application/json", r.manifest_json.as_bytes().to_vec())
                                        } else {
                                            (r.manifest_status, "text/plain", b"mock error".to_vec())
                                        }
                                    } else if path.starts_with("/bundle.json") {
                                        if r.bundle_status == 200 {
                                            (200, "application/json", r.bundle_bytes.clone())
                                        } else {
                                            (r.bundle_status, "text/plain", b"mock bundle error".to_vec())
                                        }
                                    } else {
                                        (404, "text/plain", b"not found".to_vec())
                                    }
                                }
                                Err(_) => (500, "text/plain", b"state poisoned".to_vec()),
                            };

                        let reason = match status {
                            200 => "OK",
                            404 => "Not Found",
                            _ => "Internal Server Error",
                        };
                        let header = format!(
                            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            status,
                            reason,
                            content_type,
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port,
            routes,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn manifest_url(&self) -> String {
        format!("{}/manifest.json", self.base_url())
    }

    pub fn bundle_url(&self) -> String {
        format!("{}/bundle.json", self.base_url())
    }

    pub fn set_payload(&self, manifest_json: String, bundle_bytes: Vec<u8>) {
        if let Ok(mut r) = self.routes.lock() {
            r.manifest_json = manifest_json;
            r.bundle_bytes = bundle_bytes;
            r.manifest_status = 200;
            r.bundle_status = 200;
        }
    }

    pub fn set_statuses(&self, manifest_status: u16, bundle_status: u16) {
        if let Ok(mut r) = self.routes.lock() {
            r.manifest_status = manifest_status;
            r.bundle_status = bundle_status;
        }
    }
}

impl Drop for MockUpdateServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
