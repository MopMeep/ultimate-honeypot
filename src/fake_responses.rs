// Fake HTTP responses for honeypot

use lazy_static::lazy_static;

lazy_static! {
    pub static ref FAKE_HTTP_RESPONSES: Vec<(&'static str, &'static str)> = vec![
        ("/wp-admin/", include_str!("../fake/wp-admin.html")),
        ("/wp-login.php", include_str!("../fake/wp-login.html")),
        ("/xmlrpc.php", include_str!("../fake/xmlrpc.html")),
        ("/.env", include_str!("../fake/env.txt")),
        ("/config.json", include_str!("../fake/config.json")),
        ("/.git/config", include_str!("../fake/git-config.txt")),
        (
            "/docker-compose.yml",
            include_str!("../fake/docker-compose.yml")
        ),
        ("/.kube/config", include_str!("../fake/kube-config.txt")),
        (
            "/.aws/credentials",
            include_str!("../fake/aws-credentials.txt")
        ),
        ("/.ssh/id_rsa", include_str!("../fake/id_rsa.txt")),
    ];
}

pub const DEFAULT_HTTP_RESPONSE: &str = r#"<!DOCTYPE html>
<html><head><title>Welcome to nginx!</title></head>
<body><h1>Welcome to nginx!</h1></body></html>"#;

pub fn get_fake_http_response(path: &str) -> String {
    for (prefix, response) in FAKE_HTTP_RESPONSES.iter() {
        if path.starts_with(*prefix) {
            return response.to_string();
        }
    }
    DEFAULT_HTTP_RESPONSE.to_string()
}
