// Cassandra / ScyllaDB CQL Native Protocol v4 client: TCP/TLS transport,
// STARTUP + SASL PLAIN auth, multi-node failover, QUERY, PREPARE, EXECUTE,
// paging, and BATCH.
//
//     import "cassandra";
//     import "time";
//
//     let dl = until_of(time.mono() + 5_000_000_000);
//     guard let c = cassandra.connect("cassandra://127.0.0.1:9042/app", dl) else |e| { panic(e); }
//     let rs = cassandra.query(c, "SELECT release_version FROM system.local", [], dl);

import "builder";
import "encoding";
import "net";
import "strings";

pub gc struct Config {
    hosts: [str],
    keyspace: str,
    username: str,
    password: str,
    consistency: int,
    page_size: int,
    use_tls: bool,
    ca_path: str,
    max_frame_bytes: int,
}

pub gc struct QueryOptions {
    consistency: int,
    page_size: int,
    paging_state: bytes,
    serial_consistency: int,
    timestamp: opt[int],
}

pub gc struct BatchItem {
    is_prepared: bool,
    cql: str,
    prepared_id: bytes,
    values: [Value],
}

pub gc struct Batch {
    kind: int,
    items: [BatchItem],
}

pub gc struct Conn {
    config: Config,
    fd: i32,
    tls: opt[rawptr],
    lock: mutex,
    next_stream: int,
    closed: bool,
    rbuf: bytes,
    rpos: int,
}

pub fn default_config(host: str) -> Config {
    return Config {
        hosts: [host],
        keyspace: "",
        username: "",
        password: "",
        consistency: CL_ONE,
        page_size: 5000,
        use_tls: false,
        ca_path: "",
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
    };
}

pub fn query_options(c: Conn) -> QueryOptions {
    let no_ts: opt[int] = none;
    return QueryOptions {
        consistency: c.config.consistency,
        page_size: c.config.page_size,
        paging_state: b"",
        serial_consistency: 0,
        timestamp: no_ts,
    };
}

pub fn parse_consistency(name: str) -> result[int, str] {
    let u = strings.to_upper(strings.trim(name));
    return switch u {
        case "ANY" { ok(CL_ANY) }
        case "ONE" { ok(CL_ONE) }
        case "TWO" { ok(CL_TWO) }
        case "THREE" { ok(CL_THREE) }
        case "QUORUM" { ok(CL_QUORUM) }
        case "ALL" { ok(CL_ALL) }
        case "LOCAL_QUORUM" { ok(CL_LOCAL_QUORUM) }
        case "EACH_QUORUM" { ok(CL_EACH_QUORUM) }
        case "SERIAL" { ok(CL_SERIAL) }
        case "LOCAL_SERIAL" { ok(CL_LOCAL_SERIAL) }
        case "LOCAL_ONE" { ok(CL_LOCAL_ONE) }
        default { err("cassandra: unknown consistency level '" + name + "'") }
    };
}

// Validate a CQL keyspace identifier.
pub fn check_keyspace(ks: str) -> result[bool, str] {
    if len(ks) == 0 || len(ks) > 48 {
        return err("cassandra: keyspace must be 1 to 48 characters");
    }
    for b in to_bytes(ks) {
        let v = b as int;
        let ok_ch = (v >= 65 && v <= 90) || (v >= 97 && v <= 122) || (v >= 48 && v <= 57) || v == 95;
        if !ok_ch {
            return err("cassandra: keyspace contains invalid character");
        }
    }
    return ok(true);
}

// Parse cassandra:// or scylla:// URL:
//   cassandra://[user[:pass]@]host1[:9042],host2[:9042][/keyspace][?consistency=LOCAL_QUORUM&tls=1]
pub fn parse_url(raw_url: str) -> result[Config, str] {
    let s = strings.trim(raw_url);
    if len(s) == 0 {
        return err("cassandra: URL cannot be empty");
    }
    let rest = "";
    let use_tls = false;
    if strings.has_prefix(s, "cassandra+tls://") {
        rest = strings.slice(s, 16, len(s));
        use_tls = true;
    } else if strings.has_prefix(s, "scylla+tls://") {
        rest = strings.slice(s, 13, len(s));
        use_tls = true;
    } else if strings.has_prefix(s, "cassandra://") {
        rest = strings.slice(s, 12, len(s));
    } else if strings.has_prefix(s, "scylla://") {
        rest = strings.slice(s, 9, len(s));
    } else {
        return err("cassandra: URL must start with cassandra://, scylla://, cassandra+tls://, or scylla+tls://");
    }

    let query_str = "";
    let qidx = strings.find(rest, "?");
    if qidx >= 0 {
        query_str = strings.slice(rest, qidx + 1, len(rest));
        rest = strings.slice(rest, 0, qidx);
    }

    let keyspace = "";
    let slash = strings.find(rest, "/");
    if slash >= 0 {
        let ks_raw = strings.slice(rest, slash + 1, len(rest));
        rest = strings.slice(rest, 0, slash);
        if len(ks_raw) > 0 {
            guard let dec = encoding.url_decode(ks_raw) else |e| {
                return err("cassandra: bad keyspace in URL: " + e);
            }
            keyspace = dec;
        }
    }

    let username = "";
    let password = "";
    let at = strings.rfind(rest, "@");
    if at >= 0 {
        let ui = strings.slice(rest, 0, at);
        rest = strings.slice(rest, at + 1, len(rest));
        let colon = strings.find(ui, ":");
        if colon >= 0 {
            guard let u = encoding.url_decode(strings.slice(ui, 0, colon)) else |e| {
                return err("cassandra: bad username in URL: " + e);
            }
            guard let p = encoding.url_decode(strings.slice(ui, colon + 1, len(ui))) else |e| {
                return err("cassandra: bad password in URL: " + e);
            }
            username = u;
            password = p;
        } else {
            guard let u = encoding.url_decode(ui) else |e| {
                return err("cassandra: bad username in URL: " + e);
            }
            username = u;
        }
    }

    if len(rest) == 0 {
        return err("cassandra: URL is missing host");
    }

    let hosts: [str] = [];
    for h_raw in strings.split(rest, ",") {
        let h = strings.trim(h_raw);
        if len(h) > 0 {
            push(hosts, h);
        }
    }
    if len(hosts) == 0 {
        return err("cassandra: URL is missing host");
    }

    let cfg = default_config(hosts[0]);
    cfg.hosts = hosts;
    cfg.keyspace = keyspace;
    cfg.username = username;
    cfg.password = password;
    cfg.use_tls = use_tls;

    if len(query_str) > 0 {
        for pair in strings.split(query_str, "&") {
            if len(pair) == 0 { continue; }
            let eq = strings.find(pair, "=");
            let k = pair;
            let v = "";
            if eq >= 0 {
                k = strings.slice(pair, 0, eq);
                v = strings.slice(pair, eq + 1, len(pair));
            }
            if k == "tls" {
                cfg.use_tls = (v == "1" || v == "true");
            } else if k == "consistency" && len(v) > 0 {
                guard let cl = parse_consistency(v) else |e| { return err(e); }
                cfg.consistency = cl;
            } else if k == "page_size" && len(v) > 0 {
                guard let ps = to_int(v) else |e| { return err("cassandra: invalid page_size: " + e); }
                cfg.page_size = ps;
            } else if k == "ca_path" && len(v) > 0 {
                guard let ca = encoding.url_decode(v) else |e| { return err("cassandra: bad ca_path: " + e); }
                cfg.ca_path = ca;
            }
        }
    }
    return ok(cfg);
}

fn split_host_port(hp: str) -> result[[str], str] {
    let s = strings.trim(hp);
    if len(s) == 0 {
        return err("cassandra: empty host");
    }
    let colon = strings.rfind(s, ":");
    if colon < 0 {
        return ok([s, "9042"]);
    }
    let host = strings.slice(s, 0, colon);
    let port_s = strings.slice(s, colon + 1, len(s));
    if len(host) == 0 || len(port_s) == 0 {
        return err("cassandra: invalid host:port '" + hp + "'");
    }
    return ok([host, port_s]);
}

// --- Low-level framed I/O ---

fn write_all(c: Conn, data: bytes, deadline: until) -> result[bool, str] {
    let sent = 0;
    let total = len(data);
    while sent < total {
        let slice = data[sent..total];
        if let tls_ptr = c.tls {
            guard let n = net.tls_send_until(tls_ptr, slice, deadline) else |e| {
                c.closed = true;
                return err("cassandra: tls send: " + e);
            }
            if n <= 0 {
                c.closed = true;
                return err("cassandra: connection closed during send");
            }
            sent += n as int;
        } else {
            guard let n = net.send_until(c.fd, slice, deadline) else |e| {
                c.closed = true;
                return err("cassandra: send: " + e);
            }
            if n <= 0 {
                c.closed = true;
                return err("cassandra: connection closed during send");
            }
            sent += n as int;
        }
    }
    return ok(true);
}

fn read_n(c: Conn, n: int, deadline: until) -> result[bytes, str] {
    if n == 0 {
        return ok(b"");
    }
    let avail = len(c.rbuf) - c.rpos;
    if avail >= n {
        let out = c.rbuf[c.rpos..c.rpos + n];
        c.rpos += n;
        if c.rpos == len(c.rbuf) {
            c.rbuf = b"";
            c.rpos = 0;
        }
        return ok(out);
    }

    let b = builder.new_bytes();
    if avail > 0 {
        b.write(c.rbuf[c.rpos..len(c.rbuf)]);
        c.rbuf = b"";
        c.rpos = 0;
    }
    let need = n - avail;
    while need > 0 {
        let want = 65536;
        if need > want { want = need; }
        let chunk = b"";
        if let tls_ptr = c.tls {
            guard let ch = net.tls_recv_until(tls_ptr, want, deadline) else |e| {
                c.closed = true;
                return err("cassandra: tls recv: " + e);
            }
            chunk = ch;
        } else {
            guard let ch = net.recv_until(c.fd, want, deadline) else |e| {
                c.closed = true;
                return err("cassandra: recv: " + e);
            }
            chunk = ch;
        }
        if len(chunk) == 0 {
            c.closed = true;
            return err("cassandra: unexpected EOF");
        }
        if len(chunk) <= need {
            b.write(chunk);
            need -= len(chunk);
        } else {
            b.write(chunk[0..need]);
            c.rbuf = chunk[need..len(chunk)];
            c.rpos = 0;
            need = 0;
        }
    }
    return ok(b.finish());
}

fn round_trip_locked(c: Conn, opcode: int, body: bytes, deadline: until) -> result[Frame, str] {
    if c.closed {
        return err("cassandra: connection is closed");
    }
    c.next_stream = (c.next_stream % 32000) + 1;
    let stream = c.next_stream;
    let wire = encode_frame(PROTO_REQ_V4, 0, stream, opcode, body);
    guard let _ok = write_all(c, wire, deadline) else |e| { return err(e); }

    guard let hdr = read_n(c, 9, deadline) else |e| { return err(e); }
    let hr = new_reader(hdr);
    guard let ver = read_u8(hr) else |e| { return err(e); }
    guard let flags = read_u8(hr) else |e| { return err(e); }
    guard let rstream = read_u16(hr) else |e| { return err(e); }
    guard let rop = read_u8(hr) else |e| { return err(e); }
    guard let length = read_u32(hr) else |e| { return err(e); }

    if ver != PROTO_RESP_V4 {
        c.closed = true;
        return err("cassandra: unexpected response protocol version " + to_str(ver));
    }
    if length > c.config.max_frame_bytes {
        c.closed = true;
        return err("cassandra: response frame exceeds max_frame_bytes (" + to_str(length) + ")");
    }
    guard let payload = read_n(c, length, deadline) else |e| { return err(e); }

    // Strip optional tracing UUID / custom payload / warnings prefix if server set flags.
    let body_r = new_reader(payload);
    if (flags & FLAG_TRACING) != 0 {
        guard let _tid = read_exact(body_r, 16) else |e| { return err(e); }
    }
    if (flags & FLAG_CUSTOM_PAYLOAD) != 0 {
        guard let np = read_u16(body_r) else |e| { return err(e); }
        for _i in 0..np {
            guard let _k = read_string(body_r) else |e| { return err(e); }
            guard let _v = read_opt_bytes(body_r) else |e| { return err(e); }
        }
    }
    if (flags & FLAG_WARNING) != 0 {
        guard let _ws = read_string_list(body_r) else |e| { return err(e); }
    }
    let clean_body = payload[body_r.pos..len(payload)];
    return ok(Frame {
        version: ver,
        flags: flags,
        stream: rstream,
        opcode: rop,
        body: clean_body,
    });
}

fn round_trip(c: Conn, opcode: int, body: bytes, deadline: until) -> result[Frame, str] {
    mutex_lock(c.lock);
    defer mutex_unlock(c.lock);
    return round_trip_locked(c, opcode, body, deadline);
}

fn encode_sasl_plain(user: str, pass: str) -> bytes {
    let b = builder.new_bytes();
    b.write_byte(0);
    b.write_str(user);
    b.write_byte(0);
    b.write_str(pass);
    return b.finish();
}

fn handshake(c: Conn, deadline: until) -> result[bool, str] {
    let w = new_writer();
    let opts: map[str]str = {"CQL_VERSION": "3.0.0"};
    write_string_map(w, opts);
    guard let f = round_trip(c, OP_STARTUP, writer_finish(w), deadline) else |e| { return err(e); }
    if f.opcode == OP_READY {
        return ok(true);
    }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode == OP_AUTHENTICATE {
        let token = encode_sasl_plain(c.config.username, c.config.password);
        let aw = new_writer();
        write_bytes(aw, token);
        guard let af = round_trip(c, OP_AUTH_RESPONSE, writer_finish(aw), deadline) else |e| { return err(e); }
        if af.opcode == OP_AUTH_SUCCESS {
            return ok(true);
        }
        if af.opcode == OP_ERROR {
            return err(parse_cql_error(af.body));
        }
        return err("cassandra: unexpected auth response opcode " + to_str(af.opcode));
    }
    return err("cassandra: unexpected startup response opcode " + to_str(f.opcode));
}

fn dial_single(cfg: Config, host_port: str, deadline: until) -> result[Conn, str] {
    guard let hp = split_host_port(host_port) else |e| { return err(e); }
    let host = hp[0];
    guard let port = to_int(hp[1]) else |e| { return err("cassandra: invalid port: " + e); }

    let fd: i32 = -1;
    let tls_opt: opt[rawptr] = none;
    if cfg.use_tls {
        guard let ctx = net.tls_client_ctx(cfg.ca_path) else |e| {
            return err("cassandra: tls ctx: " + e);
        }
        guard let tptr = net.tls_dial_until(host, port, ctx, deadline) else |e| {
            return err("cassandra: tls dial " + host_port + ": " + e);
        }
        tls_opt = some(tptr);
    } else {
        guard let raw_fd = net.dial_until(host, port, deadline) else |e| {
            return err("cassandra: dial " + host_port + ": " + e);
        }
        fd = raw_fd;
    }

    let c = Conn {
        config: cfg,
        fd: fd,
        tls: tls_opt,
        lock: make_mutex(),
        next_stream: 0,
        closed: false,
        rbuf: b"",
        rpos: 0,
    };
    guard let _hs = handshake(c, deadline) else |e| {
        close(c);
        return err(e);
    }
    if len(cfg.keyspace) > 0 {
        guard let _ks = use_keyspace(c, cfg.keyspace, deadline) else |e| {
            close(c);
            return err(e);
        }
    }
    return ok(c);
}

pub fn connect_config(cfg: Config, deadline: until) -> result[Conn, str] {
    if len(cfg.hosts) == 0 {
        return err("cassandra: at least one host is required");
    }
    let max_fb = cfg.max_frame_bytes;
    if max_fb <= 0 {
        max_fb = DEFAULT_MAX_FRAME_BYTES;
    }
    let clean_cfg = Config {
        hosts: cfg.hosts,
        keyspace: cfg.keyspace,
        username: cfg.username,
        password: cfg.password,
        consistency: cfg.consistency,
        page_size: cfg.page_size,
        use_tls: cfg.use_tls,
        ca_path: cfg.ca_path,
        max_frame_bytes: max_fb,
    };
    let last_err = "";
    for h in clean_cfg.hosts {
        let cr = dial_single(clean_cfg, h, deadline);
        if let conn = cr {
            return ok(conn);
        } else |e| {
            last_err = e;
        }
    }
    return err(last_err);
}

pub fn connect(url: str, deadline: until) -> result[Conn, str] {
    guard let cfg = parse_url(url) else |e| { return err(e); }
    return connect_config(cfg, deadline);
}

pub fn from_env(getenv: fn(str) -> opt[str], deadline: until) -> result[Conn, str] {
    let url = getenv("CASSANDRA_URL") ?? (getenv("SCYLLA_URL") ?? "");
    if len(url) > 0 {
        return connect(url, deadline);
    }
    let hosts_raw = getenv("CASSANDRA_HOSTS") ?? "127.0.0.1:9042";
    let hosts: [str] = [];
    for h in strings.split(hosts_raw, ",") {
        let t = strings.trim(h);
        if len(t) > 0 { push(hosts, t); }
    }
    let cfg = default_config("127.0.0.1:9042");
    if len(hosts) > 0 { cfg.hosts = hosts; }
    cfg.keyspace = getenv("CASSANDRA_KEYSPACE") ?? "";
    cfg.username = getenv("CASSANDRA_USER") ?? "";
    cfg.password = getenv("CASSANDRA_PASSWORD") ?? "";
    let tls = getenv("CASSANDRA_TLS") ?? "";
    if tls == "1" || tls == "true" { cfg.use_tls = true; }
    cfg.ca_path = getenv("CASSANDRA_CA_PATH") ?? "";
    return connect_config(cfg, deadline);
}

pub fn close(c: Conn) {
    mutex_lock(c.lock);
    defer mutex_unlock(c.lock);
    if c.closed { return; }
    c.closed = true;
    if let tls_ptr = c.tls {
        net.tls_close(tls_ptr);
    } else if c.fd >= 0 {
        net.close(c.fd);
    }
}

pub fn usable(c: Conn) -> bool {
    mutex_lock(c.lock);
    defer mutex_unlock(c.lock);
    return !c.closed;
}

// --- High-level CQL operations ---

pub fn options(c: Conn, deadline: until) -> result[map[str][str], str] {
    guard let f = round_trip(c, OP_OPTIONS, b"", deadline) else |e| { return err(e); }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode != OP_SUPPORTED {
        return err("cassandra: expected SUPPORTED, got opcode " + to_str(f.opcode));
    }
    let r = new_reader(f.body);
    return read_string_multimap(r);
}

pub fn ping(c: Conn, deadline: until) -> result[bool, str] {
    guard let _opts = options(c, deadline) else |e| { return err(e); }
    return ok(true);
}

fn write_query_params(w: Writer, values: [Value], opts: QueryOptions) {
    write_u16(w, opts.consistency);
    let flags = 0;
    if len(values) > 0 { flags = flags | QFLAG_VALUES; }
    if opts.page_size > 0 { flags = flags | QFLAG_PAGE_SIZE; }
    if len(opts.paging_state) > 0 { flags = flags | QFLAG_PAGING_STATE; }
    if opts.serial_consistency > 0 { flags = flags | QFLAG_SERIAL_CONSISTENCY; }
    if let _ts = opts.timestamp { flags = flags | QFLAG_DEFAULT_TIMESTAMP; }
    write_u8(w, flags);

    if len(values) > 0 {
        write_u16(w, len(values));
        for v in values {
            write_value(w, v);
        }
    }
    if opts.page_size > 0 {
        write_i32(w, opts.page_size);
    }
    if len(opts.paging_state) > 0 {
        write_bytes(w, opts.paging_state);
    }
    if opts.serial_consistency > 0 {
        write_u16(w, opts.serial_consistency);
    }
    if let ts = opts.timestamp {
        write_i64(w, ts);
    }
}

pub fn query_with(
    c: Conn,
    cql: str,
    values: [Value],
    opts: QueryOptions,
    deadline: until,
) -> result[Rows, str] {
    let w = new_writer();
    write_long_string(w, cql);
    write_query_params(w, values, opts);
    guard let f = round_trip(c, OP_QUERY, writer_finish(w), deadline) else |e| { return err(e); }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode != OP_RESULT {
        return err("cassandra: expected RESULT, got opcode " + to_str(f.opcode));
    }
    return decode_result_frame(f.body);
}

pub fn query(c: Conn, cql: str, values: [Value], deadline: until) -> result[Rows, str] {
    return query_with(c, cql, values, query_options(c), deadline);
}

pub fn exec(c: Conn, cql: str, values: [Value], deadline: until) -> result[bool, str] {
    guard let _rs = query(c, cql, values, deadline) else |e| { return err(e); }
    return ok(true);
}

pub fn use_keyspace(c: Conn, keyspace: str, deadline: until) -> result[bool, str] {
    guard let _ok = check_keyspace(keyspace) else |e| { return err(e); }
    let empty_vals: [Value] = [];
    guard let _rs = query(c, "USE " + keyspace, empty_vals, deadline) else |e| { return err(e); }
    return ok(true);
}

pub fn prepare(c: Conn, cql: str, deadline: until) -> result[Prepared, str] {
    let w = new_writer();
    write_long_string(w, cql);
    guard let f = round_trip(c, OP_PREPARE, writer_finish(w), deadline) else |e| { return err(e); }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode != OP_RESULT {
        return err("cassandra: expected RESULT for PREPARE, got opcode " + to_str(f.opcode));
    }
    guard let rs = decode_result_frame(f.body) else |e| { return err(e); }
    if rs.kind != RESULT_PREPARED {
        return err("cassandra: expected PREPARED result kind");
    }
    return ok(Prepared { id: rs.prepared_id, cql: cql });
}

pub fn execute_with(
    c: Conn,
    stmt: Prepared,
    values: [Value],
    opts: QueryOptions,
    deadline: until,
) -> result[Rows, str] {
    let w = new_writer();
    write_short_bytes(w, stmt.id);
    write_query_params(w, values, opts);
    guard let f = round_trip(c, OP_EXECUTE, writer_finish(w), deadline) else |e| { return err(e); }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode != OP_RESULT {
        return err("cassandra: expected RESULT for EXECUTE, got opcode " + to_str(f.opcode));
    }
    return decode_result_frame(f.body);
}

pub fn execute(c: Conn, stmt: Prepared, values: [Value], deadline: until) -> result[Rows, str] {
    return execute_with(c, stmt, values, query_options(c), deadline);
}

// --- Batch operations ---

pub fn new_batch(kind: int) -> Batch {
    let items: [BatchItem] = [];
    return Batch { kind: kind, items: items };
}

pub fn batch_add_query(b: Batch, cql: str, values: [Value]) {
    push(b.items, BatchItem {
        is_prepared: false,
        cql: cql,
        prepared_id: b"",
        values: values,
    });
}

pub fn batch_add_prepared(b: Batch, stmt: Prepared, values: [Value]) {
    push(b.items, BatchItem {
        is_prepared: true,
        cql: "",
        prepared_id: stmt.id,
        values: values,
    });
}

pub fn batch_len(b: Batch) -> int {
    return len(b.items);
}

pub fn batch_exec(c: Conn, b: Batch, consistency: int, deadline: until) -> result[bool, str] {
    if len(b.items) == 0 {
        return ok(true);
    }
    let w = new_writer();
    write_u8(w, b.kind);
    write_u16(w, len(b.items));
    for item in b.items {
        if item.is_prepared {
            write_u8(w, 1);
            write_short_bytes(w, item.prepared_id);
        } else {
            write_u8(w, 0);
            write_long_string(w, item.cql);
        }
        write_u16(w, len(item.values));
        for v in item.values {
            write_value(w, v);
        }
    }
    write_u16(w, consistency);
    write_u8(w, 0); // flags

    guard let f = round_trip(c, OP_BATCH, writer_finish(w), deadline) else |e| { return err(e); }
    if f.opcode == OP_ERROR {
        return err(parse_cql_error(f.body));
    }
    if f.opcode != OP_RESULT {
        return err("cassandra: expected RESULT for BATCH, got opcode " + to_str(f.opcode));
    }
    return ok(true);
}
