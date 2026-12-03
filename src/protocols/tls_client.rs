//! Cliente TLS de **inspección** (rustls).
//!
//! Un auditor necesita conectar con servidores cuyo certificado es autofirmado, ha
//! caducado o no corresponde a la IP: precisamente lo que se quiere detectar. Por eso este
//! cliente **no valida la cadena de certificados** (el certificado se registra y se evalúa
//! después), pero **sí verifica las firmas del handshake**, de modo que la sesión es
//! criptográficamente coherente con la clave del certificado presentado.
//!
//! Nunca se usa para enviar datos sensibles: solo peticiones de inspección.

use std::io;
use std::net::{IpAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::io::connect;
use crate::core::model::TlsVersion;

/// Verificador que acepta cualquier certificado pero comprueba las firmas del handshake.
#[derive(Debug)]
struct InspectionVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InspectionVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Resultado de un handshake de inspección.
pub struct InspectedTls {
    /// Flujo cifrado listo para usar.
    pub stream: TlsStream<TcpStream>,
    /// Versión negociada.
    pub version: Option<TlsVersion>,
    /// Suite de cifrado negociada.
    pub cipher: Option<String>,
    /// Certificado del servidor (DER), si lo envió.
    pub certificate: Option<Vec<u8>>,
}

/// Configuración de inspección limitada a `versions` (TLS 1.2 y/o 1.3).
///
/// # Errors
///
/// Error si el proveedor criptográfico no admite las versiones pedidas.
pub fn inspection_config(
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(InspectionVerifier {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config =
        ClientConfig::builder_with_provider(Arc::clone(&provider) as Arc<CryptoProvider>)
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Conecta por TCP y negocia TLS con `config`. La IP se usa como nombre (sin SNI).
///
/// # Errors
///
/// Error de E/S, timeout o fallo del handshake (como [`io::ErrorKind::InvalidData`]).
pub async fn connect_tls(
    addr: SocketAddrV4,
    config: Arc<ClientConfig>,
    limit: Duration,
) -> io::Result<InspectedTls> {
    let tcp = connect(addr, limit).await?;
    let name = ServerName::IpAddress(IpAddr::V4(*addr.ip()).into());
    let stream = timeout(limit, TlsConnector::from(config).connect(name, tcp))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let (_, session) = stream.get_ref();
    let version = session.protocol_version().and_then(|v| match v {
        rustls::ProtocolVersion::TLSv1_2 => Some(TlsVersion::Tls12),
        rustls::ProtocolVersion::TLSv1_3 => Some(TlsVersion::Tls13),
        _ => None,
    });
    let cipher = session
        .negotiated_cipher_suite()
        .and_then(|suite| suite.suite().as_str().map(str::to_owned));
    let certificate = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|cert| cert.as_ref().to_vec());
    Ok(InspectedTls {
        stream,
        version,
        cipher,
        certificate,
    })
}

/// Configuración por defecto: TLS 1.2 y 1.3, con ALPN HTTP/1.1.
///
/// # Errors
///
/// Ver [`inspection_config`].
pub fn default_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    inspection_config(rustls::DEFAULT_VERSIONS, &[b"http/1.1"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuraciones_validas() {
        assert!(default_config().is_ok());
        assert!(inspection_config(&[&rustls::version::TLS13], &[]).is_ok());
        assert!(inspection_config(&[&rustls::version::TLS12], &[]).is_ok());
    }

    #[tokio::test]
    async fn handshake_fallido_contra_servidor_no_tls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = sock.write_all(b"SSH-2.0-Prueba\r\n").await;
            }
        });
        let addr = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
        let result = connect_tls(addr, default_config().unwrap(), Duration::from_secs(2)).await;
        assert!(result.is_err());
    }
}
