use std::io::Read;
use std::ops::{Add, Deref};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic;
use std::{fmt, fs, net, thread, time};

use pretty_assertions::assert_eq;

/* Note:
 *
 * In the tests below, we are relying on the fact that cargo sets
 * `LD_LIBRARY_PATH` (or equivalent) so that artifacts it built
 * are preferred to others.  This means processes we run from here
 * that depend on OpenSSL will use our libssl.so.
 *
 * We set LD_LIBRARY_PATH="" to disable this where we want
 * to actually use OpenSSL's libssl.
 *
 * The test programs called below should use streams according to these rules:
 *
 * - **stdout** should contain the same output whether this program is run against
 *   bona-fide openssl or rustls-libssl.
 *
 * - **stderr**: may contain log output for tests that see error conditions.  This output
 *   need not match between openssl and rustls-libssl and such tests should not assert
 *   equality between stderr.  Tests that do not expect errors _should_ assert `stderr`
 *   equality, to ensure there is no noisy log output or spurious error stack usage.
 *
 * Note that the content of openssl error stacks is _not_ a stable interface
 * (file names, line numbers, function names, messages can all change between versions
 * of upstream openssl).  However, we try to ensure that interesting errors
 * have the same error code (see `ERR_peek_error`).
 */

// Constrain one client and one server fixture so both libraries must report
// the same negotiated group NID. Other handshakes exercise their defaults.
const FIXED_GROUP: &str = "P-384";

#[test]
#[ignore]
fn client_unauthenticated() {
    let (port, port_str) = choose_port();

    let _server = KillOnDrop(Some(
        Command::new("openssl")
            .args([
                "s_server",
                "-cert",
                "test-ca/rsa/end.cert",
                "-cert_chain",
                "test-ca/rsa/inter.cert",
                "-key",
                "test-ca/rsa/end.key",
                "-alpn",
                "hello,world",
                "-accept",
                &format!("localhost:{port}"),
                "-rev",
            ])
            .env("LD_LIBRARY_PATH", "")
            .spawn()
            .expect("failed to start openssl s_server"),
    ));

    wait_for_port(port);

    // server is unauthenticated
    let openssl_insecure_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .args(["target/client", "localhost", &port_str, "insecure"])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    let rustls_insecure_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/client", "localhost", &port_str, "insecure"])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    assert_eq!(openssl_insecure_output, rustls_insecure_output);

    // server is authenticated, client has no creds
    let openssl_secure_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    let rustls_secure_output = Command::new("tests/maybe-valgrind.sh")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    assert_eq!(openssl_secure_output, rustls_secure_output);

    // server is authenticated, client has creds but server doesn't ask for them
    let openssl_offered_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
            "test-ca/rsa/client.key",
            "test-ca/rsa/client.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    let rustls_offered_output = Command::new("tests/maybe-valgrind.sh")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
            "test-ca/rsa/client.key",
            "test-ca/rsa/client.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    assert_eq!(openssl_offered_output, rustls_offered_output);
}

#[test]
#[ignore]
fn client_auth() {
    let (port, port_str) = choose_port();

    let _server = KillOnDrop(Some(
        Command::new("openssl")
            .args([
                "s_server",
                "-groups",
                FIXED_GROUP,
                "-cert",
                "test-ca/rsa/end.cert",
                "-cert_chain",
                "test-ca/rsa/inter.cert",
                "-key",
                "test-ca/rsa/end.key",
                "-alpn",
                "hello,world",
                "-Verify",
                "1",
                "-CAfile",
                "test-ca/rsa/ca.cert",
                "-accept",
                &format!("localhost:{port}"),
                "-rev",
            ])
            .env("LD_LIBRARY_PATH", "")
            .spawn()
            .expect("failed to start openssl s_server"),
    ));

    wait_for_port(port);

    // mutual auth
    let openssl_authed_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
            "test-ca/rsa/client.key",
            "test-ca/rsa/client.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    let rustls_authed_output = Command::new("tests/maybe-valgrind.sh")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
            "test-ca/rsa/client.key",
            "test-ca/rsa/client.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    assert_eq!(openssl_authed_output, rustls_authed_output);

    // failed auth
    let openssl_failed_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    let rustls_failed_output = Command::new("tests/maybe-valgrind.sh")
        .args([
            "target/client",
            "localhost",
            &port_str,
            "test-ca/rsa/ca.cert",
        ])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    // nb. only stdout need match; stderr contains full error details (filenames, line numbers, etc.)
    assert_eq!(openssl_failed_output.stdout, rustls_failed_output.stdout);
}

#[test]
#[ignore]
fn client_real_world() {
    let openssl_output = Command::new("tests/maybe-valgrind.sh")
        .env("LD_LIBRARY_PATH", "")
        .env("NO_ECHO", "1")
        .args(["target/client", "jbp.io", "443", "default"])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    let rustls_output = Command::new("tests/maybe-valgrind.sh")
        .env("NO_ECHO", "1")
        .args(["target/client", "jbp.io", "443", "default"])
        .stdout(Stdio::piped())
        .output()
        .map(output_with_default_groups)
        .unwrap();

    assert_eq!(openssl_output, rustls_output);
}

#[test]
#[ignore]
fn config() {
    let openssl_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/config"])
        .env("LD_LIBRARY_PATH", "")
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    let rustls_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/config"])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    assert_eq!(openssl_output, rustls_output);
}

#[test]
#[ignore]
fn constants() {
    let openssl_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/constants"])
        .env("LD_LIBRARY_PATH", "")
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    let rustls_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/constants"])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    assert_eq!(openssl_output, rustls_output);
}

#[test]
#[ignore]
fn ciphers() {
    let openssl_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/ciphers"])
        .env("LD_LIBRARY_PATH", "")
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    let rustls_output = Command::new("tests/maybe-valgrind.sh")
        .args(["target/ciphers"])
        .stdout(Stdio::piped())
        .output()
        .map(print_output)
        .unwrap();

    assert_eq!(openssl_output, rustls_output);
}

#[test]
#[ignore]
fn server() {
    fn curl(port: u16, extra_args: &[&str]) {
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "-v",
                "--curves",
                FIXED_GROUP,
                "--header",
                "Host: localhost",
                "--cacert",
                "test-ca/rsa/ca.cert",
                &format!("https://localhost:{port}/"),
            ])
            .args(extra_args)
            .stdout(Stdio::piped())
            .output()
            .map(print_output)
            .unwrap();
    }

    let mut openssl_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "internal+external",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut openssl_server, "openssl server");
    curl(port, &[]);

    let openssl_output = print_output(openssl_server.wait_with_timeout());

    let mut rustls_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "internal+external",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut rustls_server, "rustls server");
    curl(port, &[]);

    let rustls_output = print_output(rustls_server.wait_with_timeout());
    assert_eq!(openssl_output, rustls_output);

    let mut openssl_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "ticket",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut openssl_server, "openssl server");
    curl(port, &[]);

    let openssl_output = print_output(openssl_server.wait_with_timeout());

    let mut rustls_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "ticket",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut rustls_server, "rustls server");
    curl(port, &[]);

    let rustls_output = print_output(rustls_server.wait_with_timeout());
    assert_eq!(openssl_output, rustls_output);

    // TLS1.2 creates a stateful session during the handshake, which
    // exercises the session callbacks (TLS1.3 does not: tickets are disabled).
    //
    // ALPN is disabled because OpenSSL calls the ALPN callback after the cert
    // callback in TLS1.2, but we always call it before.
    let mut openssl_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "internal+external",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut openssl_server, "openssl server");
    curl(port, &["--tls-max", "1.2", "--no-alpn"]);

    let openssl_output = print_output(openssl_server.wait_with_timeout());

    let mut rustls_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "target/server",
                "0",
                "test-ca/rsa/server.key",
                "test-ca/rsa/server.cert",
                "unauth",
                "internal+external",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut rustls_server, "rustls server");
    curl(port, &["--tls-max", "1.2", "--no-alpn"]);

    let rustls_output = print_output(rustls_server.wait_with_timeout());
    assert_eq!(openssl_output, rustls_output);
}

fn server_with_key_algorithm(key_type: &str, sig_algs: &str, version_flag: &str) {
    fn connect(port: u16, key_type: &str, sig_algs: &str, version_flag: &str) {
        Command::new("openssl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "s_client",
                "-connect",
                &format!("localhost:{port}"),
                "-sigalgs",
                sig_algs,
                "-CAfile",
                &format!("test-ca/{key_type}/ca.cert"),
                "-verify",
                "1",
                version_flag,
            ])
            .stdout(Stdio::piped())
            .output()
            .map(print_output)
            .unwrap();
    }

    let mut openssl_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "target/server",
                "0",
                &format!("test-ca/{key_type}/server.key"),
                &format!("test-ca/{key_type}/server.cert"),
                "unauth",
                "none",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut openssl_server, "openssl server");
    connect(port, key_type, sig_algs, version_flag);

    let openssl_output = output_with_default_groups(openssl_server.wait_with_timeout());

    let mut rustls_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "target/server",
                "0",
                &format!("test-ca/{key_type}/server.key"),
                &format!("test-ca/{key_type}/server.cert"),
                "unauth",
                "none",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let port = wait_for_port_announcement(&mut rustls_server, "rustls server");
    connect(port, key_type, sig_algs, version_flag);

    let rustls_output = output_with_default_groups(rustls_server.wait_with_timeout());
    assert_eq!(openssl_output, rustls_output);
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pss_rsae_sha256() {
    server_with_key_algorithm("rsa", "rsa_pss_rsae_sha256", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pss_rsae_sha384() {
    server_with_key_algorithm("rsa", "rsa_pss_rsae_sha384", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pss_rsae_sha512() {
    server_with_key_algorithm("rsa", "rsa_pss_rsae_sha512", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pkcs1_sha256() {
    server_with_key_algorithm("rsa", "rsa_pkcs1_sha256", "-tls1_2");
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pkcs1_sha384() {
    server_with_key_algorithm("rsa", "rsa_pkcs1_sha384", "-tls1_2");
}

#[test]
#[ignore]
fn server_key_algorithm_rsa_pkcs1_sha512() {
    server_with_key_algorithm("rsa", "rsa_pkcs1_sha512", "-tls1_2");
}

#[test]
#[ignore]
fn server_key_algorithm_ed25519() {
    server_with_key_algorithm("ed25519", "ed25519", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_ecdsa_secp256r1_sha256() {
    server_with_key_algorithm("ecdsa-p256", "ecdsa_secp256r1_sha256", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_ecdsa_secp384r1_sha384() {
    server_with_key_algorithm("ecdsa-p384", "ecdsa_secp384r1_sha384", "-tls1_3");
}

#[test]
#[ignore]
fn server_key_algorithm_ecdsa_secp521r1_sha512() {
    server_with_key_algorithm("ecdsa-p521", "ecdsa_secp521r1_sha512", "-tls1_3");
}

const NGINX_LOG_LEVEL: &str = "info";

#[test]
#[ignore]
fn nginx() {
    fs::create_dir_all("target/nginx-tmp/basic/html").unwrap();
    fs::write(
        "target/nginx-tmp/basic/server.conf",
        include_str!("nginx.conf"),
    )
    .unwrap();

    let big_file = vec![b'a'; 5 * 1024 * 1024];
    fs::write("target/nginx-tmp/basic/html/large.html", &big_file).unwrap();

    let nginx_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "nginx",
                "-g",
                &format!("error_log stderr {NGINX_LOG_LEVEL};"),
                "-p",
                "./target/nginx-tmp/basic",
                "-c",
                "server.conf",
            ])
            .spawn()
            .unwrap(),
    ));
    wait_for_port(8443);

    // basic single request
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args(["--cacert", "test-ca/rsa/ca.cert", "https://localhost:8443/"])
            .stdout(Stdio::piped())
            .output()
            .map(print_output)
            .unwrap()
            .stdout,
        b"hello world\n"
    );

    for (port, reused) in [
        (8443, '.'),
        (8444, 'r'),
        (8445, 'r'),
        (8446, 'r'),
        (8449, 'r'),
    ] {
        // multiple requests without http connection reuse
        // (second should be a TLS resumption if possible)
        assert_eq!(
            Command::new("curl")
                .env("LD_LIBRARY_PATH", "")
                .args([
                    "--verbose",
                    "--cacert",
                    "test-ca/rsa/ca.cert",
                    "-H",
                    "connection: close",
                    &format!("https://localhost:{port}/"),
                    &format!("https://localhost:{port}/ssl-agreed"),
                    &format!("https://localhost:{port}/ssl-server-name"),
                    &format!("https://localhost:{port}/ssl-was-reused")
                ])
                .stdout(Stdio::piped())
                .output()
                .map(print_output)
                .unwrap()
                .stdout,
            format!(
                "hello world\n\
                     protocol:TLSv1.3,cipher:TLS_AES_256_GCM_SHA384\n\
                     server-name:localhost\n\
                     reused:{reused}\n"
            )
            .as_bytes(),
        );
        println!("PASS: resumption test for port={port} reused={reused}");
    }

    // big download (throttled by curl to ensure non-blocking writes work)
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "--cacert",
                "test-ca/rsa/ca.cert",
                "--limit-rate",
                "1M",
                "https://localhost:8443/large.html"
            ])
            .stdout(Stdio::piped())
            .output()
            .unwrap()
            .stdout,
        big_file
    );

    drop(nginx_server);
}

#[test]
#[ignore]
fn nginx_1_24() {
    let (major, minor) = nginx_version();
    if major != 1 || minor < 24 {
        println!("skipping Nginx 1.24 tests, installed version is {major}.{minor}.x");
        return;
    }

    fs::create_dir_all("target/nginx-tmp/1_24/html").unwrap();
    fs::write(
        "target/nginx-tmp/1_24/server.conf",
        include_str!("nginx_1_24.conf"),
    )
    .unwrap();

    let nginx_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args([
                "nginx",
                "-g",
                &format!("error_log stderr {NGINX_LOG_LEVEL};"),
                "-p",
                "./target/nginx-tmp/1_24",
                "-c",
                "server.conf",
            ])
            .spawn()
            .unwrap(),
    ));
    wait_for_port(8447);
    wait_for_port(8448);

    // TLS 1.2 to the TLS 1.3 only port should fail w/ exit code 35
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "--cacert",
                "test-ca/rsa/ca.cert",
                "--tls-max",
                "1.2",
                "https://localhost:8447/ssl-agreed"
            ])
            .stdout(Stdio::piped())
            .status()
            .unwrap()
            .code()
            .unwrap(),
        35
    );
    // TLS 1.3 to the TLS 1.3 only port should succeed.
    // The ED25519 CA cert should allow verification to succeed, showing the overrides of
    // the ED25519 ssl_certificate/ssl_certificate_key directives worked.
    //
    // Note that curl+openssl by default prefers ECDSA/ED25519 to RSA, but this
    // port is capable of selecting either.  We could test for both if/when we have
    // curl 8.14.0 or later, using the new `--sigalgs` parameter.
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "--cacert",
                "test-ca/ed25519/ca.cert",
                "--tlsv1.3",
                "https://localhost:8447/ssl-agreed"
            ])
            .stdout(Stdio::piped())
            .output()
            .unwrap()
            .stdout,
        "protocol:TLSv1.3,cipher:TLS_AES_256_GCM_SHA384\n".as_bytes()
    );

    // TLS 1.3 to the TLS 1.2 only port should fail w/ exit code 35
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "--cacert",
                "test-ca/ed25519/ca.cert",
                "--tlsv1.3",
                "https://localhost:8448/ssl-agreed"
            ])
            .stdout(Stdio::piped())
            .status()
            .unwrap()
            .code()
            .unwrap(),
        35
    );
    // TLS 1.2 to the TLS 1.2 only port should succeed.
    assert_eq!(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "--cacert",
                "test-ca/rsa/ca.cert",
                "--tlsv1.2",
                "https://localhost:8448/ssl-agreed"
            ])
            .stdout(Stdio::piped())
            .output()
            .unwrap()
            .stdout,
        "protocol:TLSv1.2,cipher:ECDHE-RSA-AES256-GCM-SHA384\n".as_bytes()
    );

    drop(nginx_server);
}

// Return the major and minor version components of the Nginx binary in `$PATH`.
fn nginx_version() -> (u32, u32) {
    let nginx_version_output = Command::new("nginx").args(["-v"]).output().unwrap();
    let nginx_version_output = String::from_utf8_lossy(&nginx_version_output.stderr);
    let raw_version = nginx_version_output
        .lines()
        .next()
        .unwrap()
        .strip_prefix("nginx version: nginx/")
        .unwrap();
    let mut version_components = raw_version.split('.');
    let must_parse_numeric = |c: &str| c.parse::<u32>().unwrap();
    (
        version_components.next().map(must_parse_numeric).unwrap(),
        version_components.next().map(must_parse_numeric).unwrap(),
    )
}

#[test]
#[ignore]
fn haproxy() {
    fs::write(
        "test-ca/rsa/server.both",
        (fs::read_to_string("test-ca/rsa/server.key").unwrap()
            + &fs::read_to_string("test-ca/rsa/server.cert").unwrap())
            .as_bytes(),
    )
    .unwrap();

    let mut haproxy_server = KillOnDrop(Some(
        Command::new("tests/maybe-valgrind.sh")
            .args(["haproxy", "-VVV", "-dv", "--", "tests/haproxy.conf"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    wait_for_port(9443);

    // Check front-end TLS works via status monitor
    assert!(Command::new("curl")
        .env("LD_LIBRARY_PATH", "")
        .args([
            "-s",
            "--cacert",
            "test-ca/rsa/ca.cert",
            "https://localhost:9443/monitor"
        ])
        .stdout(Stdio::piped())
        .status()
        .unwrap()
        .success());

    // Run backend server and check haproxy can connect
    let backend = KillOnDrop(Some(
        Command::new("openssl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "s_server",
                "-cert",
                "test-ca/ecdsa-p256/server.cert",
                "-key",
                "test-ca/ecdsa-p256/server.key",
                "-accept",
                "127.0.0.1:10443",
                "-www",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to start openssl s_server"),
    ));
    wait_for_port(10443);

    // Check frontend & backend TLS works
    assert!(String::from_utf8(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "-s",
                "--cacert",
                "test-ca/rsa/ca.cert",
                "https://localhost:9443/",
            ])
            .stdout(Stdio::piped())
            .output()
            .map(print_output)
            .unwrap()
            .stdout
            .clone(),
    )
    .expect("stdout contained invalid utf8")
    .contains("Ciphers common between both SSL end points:"));

    // And check it was actually talking to the backend
    drop(backend);
    assert!(String::from_utf8(
        Command::new("curl")
            .env("LD_LIBRARY_PATH", "")
            .args([
                "-s",
                "--cacert",
                "test-ca/rsa/ca.cert",
                "https://localhost:9443/",
            ])
            .stdout(Stdio::piped())
            .output()
            .map(print_output)
            .unwrap()
            .stdout
            .clone()
    )
    .expect("stdout contained invalid utf8")
    .contains("503 Service Unavailable"));

    // evaluate errors output by haproxy to stderr.
    let mut child = haproxy_server.take_inner();
    child.kill().unwrap();
    let output = child.wait_with_output().unwrap();
    let output = print_output(output);
    let stderr =
        String::from_utf8(output.stderr.clone()).expect("haproxy stderr is not valid utf8");

    // eventually we will want there to be zero of these.
    assert!(stderr.matches("OpenSSL error").count() > 0);
}

struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn take_inner(&mut self) -> Child {
        self.0.take().unwrap()
    }

    fn wait_with_timeout(&mut self) -> Output {
        let mut child = self.take_inner();

        // close stdin in case child is waiting for us
        child.stdin.take();

        let timeout_secs = 30;
        let deadline = time::SystemTime::now().add(time::Duration::from_secs(timeout_secs));

        loop {
            if time::SystemTime::now() > deadline {
                panic!("subprocess did not end within {timeout_secs} seconds");
            }
            if child.try_wait().expect("subprocess broken").is_some() {
                return child.wait_with_output().unwrap();
            };
            thread::sleep(time::Duration::from_millis(500));
        }
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            child.kill().expect("failed to kill subprocess");
            child.wait().expect("failed to wait for killed subprocess");
        }
    }
}

fn print_output(out: Output) -> PrettyOutput {
    let p = PrettyOutput(out);
    println!("output: {p:?}");
    p
}

// With default groups the two handshakes may negotiate different groups.
fn output_with_default_groups(out: Output) -> PrettyOutput {
    let mut output = print_output(out);
    let stdout = std::str::from_utf8(&output.0.stdout).unwrap();
    let (before, group_and_rest) = stdout
        .split_once("negotiated group NID: ")
        .expect("handshake should report the negotiated group");
    let (nid, after) = group_and_rest.split_once('\n').unwrap();
    assert!(
        nid.parse::<i32>().unwrap() > 0,
        "invalid negotiated group NID: {nid}"
    );
    output.0.stdout = format!("{before}negotiated group NID: <varies>\n{after}").into_bytes();
    output
}

#[derive(PartialEq)]
struct PrettyOutput(Output);

impl fmt::Debug for PrettyOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("status", &self.0.status)
            .field("stdout", &"<follows>")
            .field("stderr", &"<follows>")
            .finish()?;

        // ensure line endings in command output appear literally, so
        // pretty_assertions can make a nice diff.
        writeln!(f)?;
        for l in String::from_utf8(self.0.stdout.clone()).unwrap().lines() {
            writeln!(f, "stdout => {l}")?;
        }
        for l in String::from_utf8(self.0.stderr.clone()).unwrap().lines() {
            writeln!(f, "stderr => {l}")?;
        }
        Ok(())
    }
}

impl Deref for PrettyOutput {
    type Target = Output;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Wait until we can connect to localhost:port.
fn wait_for_port(port: u16) -> Option<()> {
    let mut count = 0;
    loop {
        thread::sleep(time::Duration::from_millis(500));
        if net::TcpStream::connect(("localhost", port)).is_ok() {
            return Some(());
        }
        println!("waiting for port {port}");
        count += 1;
        if count == 30 {
            return None;
        }
    }
}

/// Read from the `Child`'s `stdout` until it says which port is is listening on.
///
/// To ensure this function can be used several times in succession
/// on a given `Child`, this must not read bytes from its `stdout`
/// that appear after `expected`.
fn wait_for_port_announcement(proc: &mut KillOnDrop, which: &str) -> u16 {
    let mut buffer = String::new();
    let child = proc.0.as_mut().unwrap();

    let expected = "listening on ";

    loop {
        let mut input = [0u8];
        let new = child.stdout.as_mut().unwrap().read(&mut input).unwrap();
        if new != 1 {
            println!("{which} child stdout premature EOF -- read so far {buffer:?}");
            print_output(proc.take_inner().wait_with_output().unwrap());
            panic!();
        }
        buffer.push(input[0] as char);

        if buffer.contains(expected) && buffer.ends_with("\n") {
            let last_line = buffer.lines().last().unwrap();
            let port = last_line.strip_prefix(expected).unwrap();
            return port.parse().unwrap();
        }

        assert!(
            buffer.len() < 128,
            "{expected:?} did not appear in first part of {which} {child:?} (instead it was {buffer:?}"
        );

        match child.try_wait() {
            Ok(Some(status)) => panic!("{which} process exited already with {status}"),
            Ok(None) => {}
            Err(e) => panic!("{which} subprocess broken {e:?}"),
        };
    }
}

fn choose_port() -> (u16, String) {
    static NEXT_PORT: atomic::AtomicU16 = atomic::AtomicU16::new(5555);
    let port = NEXT_PORT.fetch_add(1, atomic::Ordering::SeqCst);
    (port, port.to_string())
}
