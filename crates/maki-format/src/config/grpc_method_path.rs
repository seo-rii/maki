//! gRPC method paths (SPEC §18): `[crypto.grpc] encrypt_path` and
//! `decrypt_path`, and HTTP operation paths: `[crypto.http.*] path`.
//!
//! Configuration validation and the gRPC provider check a method path with
//! the same [`check_grpc_method_path`], and validation and the HTTP provider
//! check an operation path with the same [`check_http_operation_path`], so a
//! path that validates is one the provider builds and sends exactly as
//! written, and `volume create` never accepts a path that fails every
//! attach.

/// The longest method path the gRPC client's URI type
/// (`http::uri::PathAndQuery`, at most `u16::MAX - 1` bytes) can hold.
pub const MAX_GRPC_METHOD_PATH_BYTES: usize = 65_534;

/// Check a gRPC method path as it is sent. HTTP/2 carries it as the `:path`
/// pseudo-header, which RFC 9113 §8.3.1 defines as an RFC 3986
/// `absolute-path`, optionally followed by `?` and a query: the path must
/// start with `/` and may contain only letters, digits, the characters
/// `-._~!$&'()*+,;=:@/`, `%XX` escapes and `?`. A `#` fragment is refused
/// because it is never sent, and `*` or a bare `?query` because they name no
/// method. Every path this accepts is one the client's URI type parses
/// unchanged.
///
/// The error says what is wrong without quoting the path, which may carry a
/// token.
pub fn check_grpc_method_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("must start with '/'");
    }
    if path.len() > MAX_GRPC_METHOD_PATH_BYTES {
        return Err("must be at most 65534 bytes long");
    }
    check_path_and_query_bytes(path)
}

/// Check an HTTP operation path as the HTTP provider sends it. The provider
/// joins it to the endpoint URL with the WHATWG URL parser, which would
/// percent-encode a space or a quote, drop a tab or a line end, read `\` as
/// `/` and remove `.` and `..` segments (also spelled with `%2e`), so the
/// request would go to another path than the one written. The path must
/// start with `/` and hold only the characters [`check_grpc_method_path`]
/// allows, no `.` or `..` segment before its query, and no `'` in its query,
/// which the parser escapes there. A `#` fragment is accepted and never
/// sent, like the endpoint URL's; its text is not checked.
///
/// The error says what is wrong without quoting the path, which may carry a
/// token.
pub fn check_http_operation_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("must start with a slash");
    }
    let sent = path.split_once('#').map_or(path, |(sent, _)| sent);
    check_path_and_query_bytes(sent)?;
    let (route, query) = sent
        .split_once('?')
        .map_or((sent, None), |(route, query)| (route, Some(query)));
    if route.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().as_str(),
            "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
        )
    }) {
        return Err("must not contain a '.' or '..' segment, which the URL parser removes");
    }
    if query.is_some_and(|query| query.contains('\'')) {
        return Err("must not contain a ' in its query, which the URL parser sends as %27");
    }
    // What the provider sends is the parsed path and query. The rules above
    // describe every difference; this keeps a missed one from being sent.
    let parsed = url::Url::parse(&format!("http://maki-operation.invalid{sent}"))
        .map_err(|_| "cannot be parsed as a URL path")?;
    let route_sent = match parsed.query() {
        Some(query) => sent
            .strip_suffix(query)
            .and_then(|rest| rest.strip_suffix('?')),
        None => Some(sent),
    };
    if route_sent != Some(parsed.path()) {
        return Err("would not be sent as written");
    }
    Ok(())
}

/// The bytes of `absolute-path [ "?" query ]`: RFC 3986 path and query
/// characters and `%XX` escapes, never a `#`.
fn check_path_and_query_bytes(path: &str) -> Result<(), &'static str> {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let escape = bytes.get(i + 1..i + 3);
                if !escape.is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) {
                    return Err("has a '%' that does not start a %XX escape");
                }
                i += 3;
                continue;
            }
            b'#' => {
                return Err("must not contain '#': a URI fragment is never sent");
            }
            byte if is_path_or_query_byte(byte) => {}
            _ => {
                return Err(
                    "may contain only letters, digits, -._~!$&'()*+,;=:@/?, and %XX escapes \
                     (RFC 3986 path and query characters)",
                );
            }
        }
        i += 1;
    }
    Ok(())
}

/// RFC 3986 `pchar` without `pct-encoded`, plus `/` and `?`: every byte of
/// `absolute-path [ "?" query ]` other than an escape.
fn is_path_or_query_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'?'
        )
}

/// A gateway may route by endpoint path or query in addition to the RPC method.
pub fn grpc_request_path(url: &str, method: &str) -> Result<http::uri::PathAndQuery, &'static str> {
    check_grpc_method_path(method)?;
    let uri = url
        .parse::<http::Uri>()
        .map_err(|_| "has an invalid endpoint URL")?;
    let (method, query) = method
        .split_once('?')
        .map_or((method, None), |(p, q)| (p, Some(q)));
    let mut path = format!("{}{method}", uri.path().trim_end_matches('/'));
    if let Some(base_query) = uri.query() {
        path.push('?');
        path.push_str(base_query);
        if let Some(method_query) = query.filter(|q| !q.is_empty()) {
            if !base_query.is_empty() {
                path.push('&');
            }
            path.push_str(method_query);
        }
    } else if let Some(method_query) = query {
        path.push('?');
        path.push_str(method_query);
    }
    check_grpc_method_path(&path)?;
    path.parse().map_err(|_| "cannot be sent as a request path")
}
