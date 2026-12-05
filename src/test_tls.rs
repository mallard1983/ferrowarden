//! A throwaway HTTPS server for unit tests (test builds only): the trust
//! tests need a real handshake against a certificate from a CA the test made.

use std::net::SocketAddr;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A server for `localhost` whose certificate was issued by a CA made for this
/// one server. It answers every request `200 {}`.
pub struct TlsServer {
    pub addr: SocketAddr,
    /// The CA that issued the server's certificate, as PEM.
    pub ca_pem: String,
}

impl TlsServer {
    pub fn url(&self) -> String {
        format!("https://localhost:{}/", self.addr.port())
    }
}

/// A client that trusts the public roots only, for tests that need a client
/// and no particular trust (`reqwest` has no TLS provider of its own).
pub fn public_client() -> reqwest::Client {
    let config = crate::tls::client_config(
        crate::tls::Profile::Compatible,
        crate::tls::Class::Forward,
        crate::tls::public_roots(),
    )
    .unwrap();
    crate::tls::http_client(&config).build().unwrap()
}

/// A CA, as PEM, that issued nothing a test server uses.
pub fn unrelated_ca_pem() -> String {
    make_ca().0.pem()
}

fn make_ca() -> (rcgen::Certificate, KeyPair, CertificateParams) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "test CA");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    (cert, key, params)
}

pub async fn serve() -> TlsServer {
    serve_with_profile(crate::tls::Profile::Compatible).await
}

/// Like [`serve`], with the listeners' configuration under `profile`.
pub async fn serve_with_profile(profile: crate::tls::Profile) -> TlsServer {
    let (ca, ca_key, ca_params) = make_ca();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();

    let config = crate::tls::server_config(
        profile,
        vec![CertificateDer::from(leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    TlsServer {
        addr,
        ca_pem: ca.pem(),
    }
}
