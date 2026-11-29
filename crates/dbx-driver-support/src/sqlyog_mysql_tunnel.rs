use base64::Engine;
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{timeout, Duration};

use crate::navicat_mysql_tunnel::{
    mysql_handshake_greeting, mysql_ok_packet, parse_use_database, read_packet, send_mysql_error,
    validate_stateless_query, write_packet, write_query_result, CLIENT_PROTOCOL_41, NavicatColumn, NavicatResult,
};

const REQUEST_AUTOCOMMIT_SQL: &str = "SET SESSION autocommit = 1";
/// Charset sent to SQLyogTunnel.php so the gateway issues `SET NAMES utf8mb4`.
/// Without an explicit <charset> the script leaves the MySQL session at latin1,
/// which turns utf8 column comments into literal '?' characters.
const REQUEST_CHARSET: &str = "utf8mb4";

#[derive(Clone)]
pub struct SqlyogMysqlEndpoint {
    url: Url,
    host: String,
    port: u16,
    username: String,
    password: String,
    database: String,
    request_timeout: Duration,
    client: Client,
}

impl SqlyogMysqlEndpoint {
    pub fn new(
        url: &str,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        database: Option<&str>,
        connect_timeout_secs: u64,
        query_timeout_secs: u64,
    ) -> Result<Self, String> {
        let url = Url::parse(url.trim()).map_err(|error| format!("Invalid SQLyog tunnel URL: {error}"))?;
        match url.scheme() {
            "https" => {}
            "http" => log::warn!(
                "[sqlyog-http] using unencrypted HTTP tunnel; database credentials and SQL are exposed in transit"
            ),
            other => return Err(format!("Unsupported SQLyog tunnel URL scheme: {other}")),
        }
        if !url.path().to_ascii_lowercase().ends_with(".php") {
            return Err(
                "SQLyog tunnel URL must point to the PHP tunnel script, for example https://example.com/SQLyogTunnel.php"
                    .to_string(),
            );
        }
        if host.trim().is_empty() || port == 0 {
            return Err("SQLyog tunnel requires a MySQL target host and port".to_string());
        }
        Ok(Self {
            url,
            host: host.to_string(),
            port,
            username: username.to_string(),
            password: password.to_string(),
            database: database.unwrap_or_default().to_string(),
            // A tunnel request carries one SQL statement and its full result set,
            // so its budget must follow the query timeout, not the (much shorter)
            // connect timeout. 0 means the UI's "no limit" -> use a generous cap.
            request_timeout: Duration::from_secs(
                (if query_timeout_secs == 0 { 300 } else { query_timeout_secs })
                    .max(connect_timeout_secs)
                    .max(1),
            ),
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| format!("Failed to create SQLyog HTTP client: {error}"))?,
        })
    }

    /// SQLyogTunnel.php exposes the MySQL API as XML web services. Since SQLyog
    /// 5.1 the client POSTs an XML document as the *raw* request body (read from
    /// `php://input`); it is NOT an urlencoded form. Each element may carry an
    /// `E="1"` attribute meaning its text is standard base64. The `query`
    /// element carries `B="1"` to run a `;`-separated batch and return only the
    /// last statement's result, which lets us establish autocommit in the same
    /// HTTP request (each request otherwise opens a fresh MySQL session).
    fn build_request_body(&self, database: &str, sql: &str) -> String {
        let encode = |value: &str| base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
        // Batch statements are separated with `;`. The tunnel script splits on
        // ';' while respecting quotes/comments, so a trailing semicolon in the
        // user SQL is fine and string literals containing ';' stay intact.
        let batch_sql = format!("{REQUEST_AUTOCOMMIT_SQL}; {sql}");
        format!(
            "<xml>\
             <host E=\"1\">{host}</host>\
             <port E=\"1\">{port}</port>\
             <user E=\"1\">{user}</user>\
             <password E=\"1\">{password}</password>\
             <db E=\"1\">{db}</db>\
             <charset E=\"1\">{charset}</charset>\
             <query B=\"1\" E=\"1\">{query}</query>\
             </xml>",
            host = encode(&self.host),
            port = encode(&self.port.to_string()),
            user = encode(&self.username),
            password = encode(&self.password),
            db = encode(database),
            // SQLyogTunnel.php (v5.1+) no longer reads charset from the server;
            // it only issues `SET NAMES <charset>` when the client sends an
            // explicit <charset> element. Without it the gateway session stays
            // latin1, and MySQL converts non-latin1 text (e.g. utf8 column
            // comments queried from information_schema) into literal '?' bytes.
            charset = encode(REQUEST_CHARSET),
            query = encode(&batch_sql),
        )
    }

    async fn query(&self, database: &str, sql: &str) -> Result<NavicatResult, String> {
        let started = std::time::Instant::now();
        let body = self.build_request_body(database, sql);
        log::debug!(
            "[sqlyog-http] POST tunnel request target={}:{} db={} sql_bytes={} timeout_secs={}",
            self.host,
            self.port,
            if database.is_empty() { "<none>" } else { "<set>" },
            sql.len(),
            self.request_timeout.as_secs()
        );
        let (status, response_url, content_type, body) = timeout(self.request_timeout, async {
            let response = self
                .client
                .post(self.url.clone())
                .header(CONTENT_TYPE, "text/xml; charset=UTF-8")
                .body(body)
                .send()
                .await?;
            let status = response.status();
            let mut response_url = response.url().clone();
            let _ = response_url.set_username("");
            let _ = response_url.set_password(None);
            response_url.set_query(None);
            response_url.set_fragment(None);
            let content_type = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let body = response.bytes().await?;
            Ok::<_, reqwest::Error>((status, response_url, content_type, body))
        })
        .await
        .map_err(|_| {
            log::warn!(
                "[sqlyog-http] request timed out after {:?} target={}:{}",
                started.elapsed(),
                self.host,
                self.port
            );
            "SQLyog HTTP tunnel request timed out".to_string()
        })?
        .map_err(|error| {
            log::warn!(
                "[sqlyog-http] request transport error after {:?} target={}:{}: {error}",
                started.elapsed(),
                self.host,
                self.port
            );
            format!("SQLyog HTTP tunnel request failed: {error}")
        })?;
        log::debug!(
            "[sqlyog-http] response status={} content_type={:?} final_url={} bytes={} elapsed={:?}",
            status,
            content_type,
            response_url,
            body.len(),
            started.elapsed()
        );
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body);
            return Err(format!("SQLyog HTTP tunnel returned HTTP {status}: {}", text.trim()));
        }
        let text = String::from_utf8_lossy(&body);
        parse_sqlyog_response(&text).map_err(|error| {
            log::warn!("[sqlyog-http] {error}; final_url={response_url}",);
            error
        })
    }
}

/// Parse the XML response produced by SQLyogTunnel.php.
///
/// Success with a result set:
///   <xml><result v="11.5"><e_i></e_i><s_v>..</s_v><m_i></m_i><a_r>0</a_r>
///   <i_i>0</i_i><f_i c="1"><f><n>id</n><t>t</t><m>2</m><d></d><ty>int</ty></f></f_i>
///   <r_i c="1"><r><c l="1">MQ==</c></r></r_i></result></xml>
/// Error:
///   <xml><result v="11.5"><e_i><e_n>1045</e_n><e_d>..</e_d></e_i></result></xml>
/// Cell values are standard base64; `_` is an empty value and `(NULL)` is NULL.
fn parse_sqlyog_response(text: &str) -> Result<NavicatResult, String> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut saw_result = false;
    let mut in_result = false;
    let mut buf = String::new();

    let mut error_no: u32 = 0;
    let mut error_desc = String::new();
    let mut affected_rows: u64 = 0;
    let mut insert_id: u64 = 0;
    let mut columns: Vec<NavicatColumn> = Vec::new();
    let mut rows: Vec<Vec<Option<Vec<u8>>>> = Vec::new();

    // Per-element accumulators while parsing <f> (field) and <r> (row).
    let mut col_name = Vec::new();
    let mut col_table = Vec::new();
    let mut col_type_name = String::new();
    let mut col_length: u32 = 0;
    let mut in_column = false;
    let mut row: Vec<Option<Vec<u8>>> = Vec::new();
    let mut in_row = false;
    let mut cell_len_attr: usize = 0;
    let mut in_cell = false;
    // Which scalar leaf is currently collecting text inside <result>.
    #[derive(Clone, Copy, PartialEq)]
    enum Leaf {
        None,
        ErrorNo,
        ErrorDesc,
        AffectedRows,
        InsertId,
        ColName,
        ColTable,
        ColMaxLen,
        ColType,
        Cell,
    }
    let mut leaf = Leaf::None;

    let mut cell_error: Option<String> = None;

    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(error) => {
                return Err(format!(
                    "Malformed SQLyog tunnel response (expected a <result> XML envelope): {error}"
                ))
            }
        };
        match event {
            Event::Start(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                buf.clear();
                if name == "result" {
                    saw_result = true;
                    in_result = true;
                    continue;
                }
                if !in_result {
                    continue;
                }
                match name.as_str() {
                    "e_n" => leaf = Leaf::ErrorNo,
                    "e_d" => leaf = Leaf::ErrorDesc,
                    "a_r" => leaf = Leaf::AffectedRows,
                    "i_i" => leaf = Leaf::InsertId,
                    "f" => {
                        col_name.clear();
                        col_table.clear();
                        col_type_name.clear();
                        col_length = 0;
                        in_column = true;
                    }
                    "n" if in_column => leaf = Leaf::ColName,
                    "t" if in_column => leaf = Leaf::ColTable,
                    "m" if in_column => leaf = Leaf::ColMaxLen,
                    "ty" if in_column => leaf = Leaf::ColType,
                    "r" => {
                        row.clear();
                        in_row = true;
                    }
                    "c" if in_row => {
                        cell_len_attr = e
                            .attributes()
                            .filter_map(|attr| attr.ok())
                            .find(|attr| attr.key.as_ref() == b"l")
                            .and_then(|attr| String::from_utf8_lossy(&attr.value).parse().ok())
                            .unwrap_or(0);
                        in_cell = true;
                        leaf = Leaf::Cell;
                    }
                    _ => {}
                }
            }
            Event::Text(e) => {
                if in_result {
                    let value = e.unescape().map_err(|error| format!("Malformed SQLyog XML text: {error}"))?;
                    buf.push_str(value.as_ref());
                }
            }
            Event::CData(e) => {
                if in_result {
                    buf.push_str(&String::from_utf8_lossy(&e));
                }
            }
            Event::End(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if in_result {
                    match name.as_str() {
                        "e_n" => error_no = buf.trim().parse().unwrap_or(0),
                        "e_d" => error_desc = buf.trim().to_string(),
                        "a_r" => affected_rows = buf.trim().parse().unwrap_or(0),
                        "i_i" => insert_id = buf.trim().parse().unwrap_or(0),
                        "n" if leaf == Leaf::ColName => col_name = buf.as_bytes().to_vec(),
                        "t" if leaf == Leaf::ColTable => col_table = buf.as_bytes().to_vec(),
                        "m" if leaf == Leaf::ColMaxLen => col_length = buf.trim().parse().unwrap_or(0),
                        "ty" if leaf == Leaf::ColType => col_type_name = buf.trim().to_string(),
                        "f" => {
                            columns.push(NavicatColumn {
                                name: col_name.clone(),
                                table: col_table.clone(),
                                column_type: mysql_type_code(&col_type_name),
                                flags: 0,
                                length: col_length,
                            });
                            in_column = false;
                        }
                        "c" if in_cell => match decode_cell(buf.trim(), cell_len_attr) {
                            Ok(value) => row.push(value),
                            Err(error) => cell_error = Some(error),
                        },
                        "r" => {
                            rows.push(std::mem::take(&mut row));
                            in_row = false;
                        }
                        "result" => in_result = false,
                        _ => {}
                    }
                    if name == "c" {
                        in_cell = false;
                    }
                    leaf = Leaf::None;
                    buf.clear();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        if cell_error.is_some() {
            break;
        }
    }

    if let Some(error) = cell_error {
        return Err(error);
    }
    if !saw_result {
        return Err(format!(
            "Invalid SQLyog tunnel response: expected a <result> XML envelope, got {:?}",
            preview(text)
        ));
    }
    if error_no != 0 || !error_desc.is_empty() {
        return Err(format!(
            "MySQL error {error_no}: {}",
            if error_desc.is_empty() { "unknown error" } else { &error_desc }
        ));
    }

    Ok(NavicatResult {
        affected_rows,
        last_insert_id: insert_id,
        columns,
        rows,
        info: String::new(),
    })
}

fn preview(text: &str) -> String {
    text.chars().take(160).collect()
}

fn decode_cell(raw: &str, len: usize) -> Result<Option<Vec<u8>>, String> {
    if raw == "(NULL)" {
        return Ok(None);
    }
    if raw == "_" && len == 0 {
        return Ok(Some(Vec::new()));
    }
    if raw.is_empty() {
        return Ok(Some(Vec::new()));
    }
    base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map(Some)
        .map_err(|error| format!("Invalid base64 in SQLyog result cell: {error}"))
}

/// Map SQLyog's textual field type (from `yog_mysql_field_type`) to the MySQL
/// wire-protocol type code expected by NavicatResult / write_query_result.
fn mysql_type_code(type_name: &str) -> u8 {
    match type_name.to_ascii_lowercase().as_str() {
        "tiny" | "tinyint" => 1,
        "short" | "smallint" => 2,
        "int" | "integer" => 3,
        "mediumint" => 9,
        "int24" => 9,
        "long" | "longlong" | "bigint" => 8,
        "float" => 4,
        "double" | "real" => 5,
        "decimal" | "newdecimal" => 246,
        "null" => 6,
        "timestamp" => 7,
        "date" => 10,
        "time" => 11,
        "datetime" => 12,
        "year" => 13,
        "bit" => 16,
        "json" => 245,
        "blob" | "tinyblob" | "mediumblob" | "longblob" => 252,
        "enum" | "set" => 253,
        "string" | "varchar" | "char" | "text" | "tinytext" | "mediumtext" | "longtext" | "binary" | "varbinary"
        | "geometry" => 253,
        _ => 253,
    }
}

pub async fn serve(listener: TcpListener, endpoint: SqlyogMysqlEndpoint) {
    let endpoint = Arc::new(endpoint);
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let peer = stream.peer_addr().ok();
                    let endpoint = endpoint.clone();
                    clients.spawn(async move {
                        let mut stream = stream;
                        if let Err(error) = serve_client(&mut stream, endpoint).await {
                            log::warn!("[sqlyog-mysql] local client session failed peer={peer:?}: {error}");
                            let _ = send_mysql_error(&mut stream, 1, 1105, &error).await;
                        }
                    });
                }
                Err(_) => break,
            },
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn serve_client(stream: &mut TcpStream, endpoint: Arc<SqlyogMysqlEndpoint>) -> Result<(), String> {
    let peer = stream.peer_addr().ok();
    let seed_a = uuid::Uuid::new_v4();
    let seed_b = uuid::Uuid::new_v4();
    let mut auth_seed = [0; 20];
    auth_seed[..16].copy_from_slice(seed_a.as_bytes());
    auth_seed[16..].copy_from_slice(&seed_b.as_bytes()[..4]);
    let greeting = mysql_handshake_greeting(&auth_seed);
    write_packet(stream, 0, &greeting).await?;
    log::debug!("[sqlyog-mysql] sent protocol greeting peer={peer:?} bytes={}", greeting.len());

    let (sequence, handshake) = read_packet(stream).await.map_err(|error| {
        log::warn!("[sqlyog-mysql] failed waiting for client handshake peer={peer:?}: {error}");
        error
    })?;
    log::debug!(
        "[sqlyog-mysql] received client handshake peer={peer:?} sequence={sequence} bytes={} capabilities=0x{:08x}",
        handshake.len(),
        handshake.get(..4).and_then(|bytes| <[u8; 4]>::try_from(bytes).ok()).map(u32::from_le_bytes).unwrap_or(0)
    );
    if handshake.len() < 32 {
        return Err("Invalid MySQL handshake response".to_string());
    }
    let client_capabilities = u32::from_le_bytes(handshake[0..4].try_into().unwrap());
    if client_capabilities & CLIENT_PROTOCOL_41 == 0 {
        return send_mysql_error(stream, sequence.wrapping_add(1), 1043, "MySQL protocol 4.1 is required").await;
    }
    write_packet(stream, sequence.wrapping_add(1), &mysql_ok_packet(0, 0, "")).await?;
    log::debug!("[sqlyog-mysql] authenticated local client peer={peer:?}");

    let mut database = endpoint.database.clone();
    loop {
        let (sequence, packet) = match read_packet(stream).await {
            Ok(packet) => packet,
            Err(error) if error == "MySQL client disconnected" => return Ok(()),
            Err(error) => {
                log::warn!("[sqlyog-mysql] failed reading client command peer={peer:?}: {error}");
                return Err(error);
            }
        };
        let Some((&command, payload)) = packet.split_first() else {
            continue;
        };
        log::debug!(
            "[sqlyog-mysql] received command peer={peer:?} command=0x{command:02x} sequence={sequence} payload_bytes={}",
            payload.len()
        );
        match command {
            0x01 => return Ok(()),
            0x0e => write_packet(stream, sequence.wrapping_add(1), &mysql_ok_packet(0, 0, "")).await?,
            0x02 => {
                database = String::from_utf8_lossy(payload).to_string();
                write_packet(stream, sequence.wrapping_add(1), &mysql_ok_packet(0, 0, "")).await?;
            }
            0x03 => {
                let sql = String::from_utf8_lossy(payload).to_string();
                if let Err(error) = validate_stateless_query(&sql) {
                    send_mysql_error(stream, sequence.wrapping_add(1), 1235, &error).await?;
                    continue;
                }
                if let Some(next_database) = parse_use_database(&sql) {
                    database = next_database;
                    write_packet(stream, sequence.wrapping_add(1), &mysql_ok_packet(0, 0, "")).await?;
                    continue;
                }
                match endpoint.query(&database, &sql).await {
                    Ok(result) => write_query_result(stream, result).await?,
                    Err(error) => send_mysql_error(stream, sequence.wrapping_add(1), 1105, &error).await?,
                }
            }
            0x16 => {
                send_mysql_error(
                    stream,
                    sequence.wrapping_add(1),
                    1295,
                    "Prepared statements are not supported by SQLyog HTTP tunnels",
                )
                .await?
            }
            _ => {
                send_mysql_error(stream, sequence.wrapping_add(1), 1047, "Unsupported command for SQLyog HTTP tunnel")
                    .await?
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_cell, mysql_type_code, parse_sqlyog_response, SqlyogMysqlEndpoint};
    use base64::Engine;

    fn endpoint() -> SqlyogMysqlEndpoint {
        SqlyogMysqlEndpoint::new(
            "https://db.example.com/SQLyogTunnel.php",
            "10.0.0.5",
            3306,
            "root",
            "p@ss&<word",
            Some("shop"),
            10,
            10,
        )
        .unwrap()
    }

    #[test]
    fn http_timeout_follows_query_timeout_not_connect_timeout() {
        let make = |connect: u64, query: u64| {
            SqlyogMysqlEndpoint::new("https://db.example.com/t.php", "h", 3306, "u", "p", None, connect, query)
                .unwrap()
                .request_timeout
                .as_secs()
        };
        // Large exports must get the query budget (60s), not the 10s connect timeout.
        assert_eq!(make(10, 60), 60);
        // UI "no limit" (0) still gets a generous bound, never the tiny connect timeout.
        assert_eq!(make(10, 0), 300);
        // Never shorter than the connect timeout.
        assert_eq!(make(30, 5), 30);
    }

    #[test]
    fn request_body_is_raw_xml_with_base64_elements() {
        let body = endpoint().build_request_body("shop", "SELECT 'a&b' FROM t WHERE x=';'");
        assert!(body.starts_with("<xml>"));
        assert!(body.contains("<query B=\"1\" E=\"1\">"));
        assert!(body.contains("<host E=\"1\">"));
        // Credentials with XML-special characters must be safe (base64).
        assert!(!body.contains("p@ss&<word"));

        // The gateway must receive an explicit charset, otherwise its MySQL
        // session stays latin1 and utf8 column comments turn into '?'.
        let charset_encoded = body
            .split("<charset E=\"1\">")
            .nth(1)
            .expect("request XML must include <charset>")
            .split("</charset>")
            .next()
            .unwrap();
        let charset = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(charset_encoded)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(charset, "utf8mb4");

        // Decode the query element and verify batch autocommit + user SQL.
        let encoded = body
            .split("<query B=\"1\" E=\"1\">")
            .nth(1)
            .unwrap()
            .split("</query>")
            .next()
            .unwrap();
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
        let sql = String::from_utf8(decoded).unwrap();
        assert_eq!(sql, "SET SESSION autocommit = 1; SELECT 'a&b' FROM t WHERE x=';'");
    }

    #[test]
    fn parses_real_result_set() {
        let xml = "<xml><result v=\"11.5\"><e_i></e_i><s_v>8.0.36</s_v><m_i></m_i>\
            <a_r>0</a_r><i_i>0</i_i><f_i c=\"2\">\
            <f><n>id</n><t>users</t><m>2</m><d></d><ty>int</ty></f>\
            <f><n>name</n><t>users</t><m>8</m><d></d><ty>varchar</ty></f>\
            </f_i><r_i c=\"2\">\
            <r><c l=\"1\">MQ==</c><c l=\"4\">YWxpY2U=</c></r>\
            <r><c l=\"1\">Mg==</c><c l=\"0\">_</c></r>\
            </r_i></result></xml>";
        let result = parse_sqlyog_response(xml).unwrap();
        assert_eq!(result.columns.len(), 2);
        assert_eq!(result.columns[0].name, b"id");
        assert_eq!(result.columns[0].column_type, 3);
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.rows[0][0].as_deref(), Some(b"1".as_slice()));
        assert_eq!(result.rows[0][1].as_deref(), Some(b"alice".as_slice()));
        assert_eq!(result.rows[1][1].as_deref(), Some(b"".as_slice()));
    }

    #[test]
    fn parses_null_and_non_result_query() {
        let xml = "<xml><result v=\"11.5\"><e_i></e_i><s_v>8.0.36</s_v><m_i></m_i>\
            <a_r>3</a_r><i_i>42</i_i><f_i c=\"0\"></f_i><r_i></r_i></result></xml>";
        let result = parse_sqlyog_response(xml).unwrap();
        assert_eq!(result.affected_rows, 3);
        assert_eq!(result.last_insert_id, 42);
        assert!(result.columns.is_empty());
        assert!(result.rows.is_empty());

        assert_eq!(decode_cell("(NULL)", 6).unwrap(), None);
        assert_eq!(decode_cell("_", 0).unwrap(), Some(Vec::new()));
    }

    #[test]
    fn parses_real_gateway_response_with_bare_fieldcount() {
        // Verbatim response from dbauth.ecgtool.com (MariaDB 5.5.60), including
        // the bare fieldcount digit between <i_i> and <f_i> that SQLyog emits.
        let xml = "<xml><result v=\"11.5\"><e_i></e_i><s_v>5.5.60-MariaDB</s_v><m_i></m_i>\
            <a_r>1</a_r><i_i>0</i_i>1<f_i c=\"1\"><f><n>answer</n><t></t><m>2</m><d></d>\
            <ty>bigint</ty></f></f_i><r_i c=\"1\"><r><c l=\"2\">NDI=</c></r></r_i></result></xml>";
        let result = parse_sqlyog_response(xml).unwrap();
        assert_eq!(result.columns.len(), 1);
        assert_eq!(result.columns[0].name, b"answer");
        assert_eq!(result.columns[0].column_type, 8); // bigint
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0][0].as_deref(), Some(b"42".as_slice()));
    }

    #[test]
    fn parses_gateway_xml_error() {
        let xml = "<result v=\"11.5\"><e_i><e_n>4</e_n>\
            <e_d>Not well-formed (invalid token)</e_d></e_i></result>";
        let error = parse_sqlyog_response(xml).unwrap_err();
        assert!(error.contains("4"));
        assert!(error.contains("Not well-formed"));
    }

    #[test]
    fn rejects_non_xml_response() {
        let error = parse_sqlyog_response("\u{0}\u{0}\u{4}W\u{0}\u{ce}").unwrap_err();
        assert!(error.contains("<result>"));
    }

    #[test]
    fn maps_field_types() {
        assert_eq!(mysql_type_code("int"), 3);
        assert_eq!(mysql_type_code("bigint"), 8);
        assert_eq!(mysql_type_code("varchar"), 253);
        assert_eq!(mysql_type_code("blob"), 252);
        assert_eq!(mysql_type_code("date"), 10);
        assert_eq!(mysql_type_code("unknown"), 253);
    }
}
