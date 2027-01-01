use std::fmt::Write as _;

use base64::Engine as _;

/// Canonical pinned certificates and equivalent payload spellings for every writer.
pub(super) fn fixture() -> (String, Vec<String>, Vec<String>) {
    let cert = |name: &str| {
        rcgen::generate_simple_self_signed(vec![name.to_string()])
            .unwrap()
            .cert
    };
    let root = cert("root.example");
    let intermediate = cert("intermediate.example");
    let unpinned = cert("unpinned.example");
    let expected = format!("{}{}", root.pem(), intermediate.pem());
    let pins = fingerprints(&expected);
    let rewrap = |der: &[u8]| {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(48) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    };
    let wrapped = format!("{}{}", rewrap(root.der()), rewrap(intermediate.der()));
    let variants = vec![
        expected.clone(),
        expected.trim_end().to_string(),
        expected.replace('\n', "\r\n"),
        format!(
            "header\n{}between certificates\n{}",
            root.pem(),
            intermediate.pem()
        ),
        format!("{}{}{}", root.pem(), root.pem(), intermediate.pem()),
        format!("{}{}{}", root.pem(), unpinned.pem(), intermediate.pem()),
        wrapped.clone(),
        format!("header\n{wrapped}between\n{}{}", root.pem(), unpinned.pem()).replace('\n', "\r\n"),
    ];
    (expected, pins, variants)
}

fn fingerprints(pem: &str) -> Vec<String> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .map(|cert| {
            let digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.unwrap().as_ref());
            let mut fingerprint = String::new();
            for byte in digest.as_ref() {
                write!(fingerprint, "{byte:02x}").unwrap();
            }
            fingerprint
        })
        .collect()
}
