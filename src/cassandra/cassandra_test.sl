import "net";
import "strings";
import "time";
import "uuid";

fn test_parse_url_and_consistency() {
    guard let cfg = parse_url("scylla+tls://alice:p%40ss@n1.local:9042,n2.local:9042/events?consistency=LOCAL_QUORUM&page_size=250") else |e| { panic(e); }
    assert(len(cfg.hosts) == 2 && cfg.hosts[0] == "n1.local:9042" && cfg.hosts[1] == "n2.local:9042");
    assert(cfg.keyspace == "events");
    assert(cfg.username == "alice" && cfg.password == "p@ss");
    assert(cfg.use_tls == true);
    assert(cfg.consistency == CL_LOCAL_QUORUM);
    assert(cfg.page_size == 250);

    for bad in ["", "http://localhost:9042", "cassandra://"] {
        if let _c = parse_url(bad) {
            panic("accepted bad url: " + bad);
        }
    }
    assert(check_keyspace("my_ks_1") ?? false);
    assert(!(check_keyspace("bad; DROP") ?? false));
}

fn test_wire_primitives_and_errors() {
    let w = new_writer();
    write_u8(w, 0x84);
    write_u16(w, 1025);
    write_i32(w, -42);
    write_i64(w, -9000000000000);
    write_string(w, "hello");
    write_short_bytes(w, b"\x01\x02\x03");
    let data = writer_finish(w);

    let r = new_reader(data);
    assert((read_u8(r) ?? 0) == 0x84);
    assert((read_u16(r) ?? 0) == 1025);
    assert((read_i32(r) ?? 0) == -42);
    assert((read_i64(r) ?? 0) == -9000000000000);
    assert((read_string(r) ?? "") == "hello");
    assert(len(read_short_bytes(r) ?? b"") == 3);
    assert(reader_remaining(r) == 0);

    let ew = new_writer();
    write_i32(ew, 0x2000);
    write_string(ew, "line 1:0 no viable alternative");
    let emsg = parse_cql_error(writer_finish(ew));
    assert(strings.contains(emsg, "SyntaxError") && strings.contains(emsg, "no viable alternative"), emsg);
}

// --- In-process mock CQL v4 TCP server ---

gc struct MockCqlState {
    lock: mutex,
    got_auth: bool,
    got_use_ks: str,
    last_query: str,
    batch_count: int,
}

fn read_exact_fd(fd: i32, n: int) -> opt[bytes] {
    let dl = until_of(time.mono() + 5_000_000_000);
    let out = b"";
    while len(out) < n {
        let rr = net.recv_until(fd, n - len(out), dl);
        guard let ch = rr else { return none; }
        if len(ch) == 0 { return none; }
        out = out + ch;
    }
    return some(out);
}

fn send_cql_frame(fd: i32, stream: int, opcode: int, body: bytes) {
    let wire = encode_frame(PROTO_RESP_V4, 0, stream, opcode, body);
    let _ = net.send(fd, wire);
}

fn build_mock_rows(id_uuid: str, name: str, count_val: int, score: float, active: bool, with_paging: bool) -> bytes {
    let w = new_writer();
    write_i32(w, RESULT_ROWS);
    let flags = 0x0001; // global_tables_spec
    if with_paging { flags = flags | 0x0002; }
    write_i32(w, flags);
    write_i32(w, 6); // 6 columns
    if with_paging {
        write_bytes(w, b"page-2-token");
    }
    write_string(w, "app");
    write_string(w, "users");
    // Column specs.
    write_string(w, "id"); write_u16(w, TYPE_UUID);
    write_string(w, "name"); write_u16(w, TYPE_VARCHAR);
    write_string(w, "visits"); write_u16(w, TYPE_BIGINT);
    write_string(w, "score"); write_u16(w, TYPE_DOUBLE);
    write_string(w, "active"); write_u16(w, TYPE_BOOLEAN);
    write_string(w, "note"); write_u16(w, TYPE_VARCHAR);

    // 1 row.
    write_i32(w, 1);
    let uval = arg_uuid(id_uuid) ?? arg_null();
    write_value(w, uval);
    write_value(w, arg_text(name));
    write_value(w, arg_bigint(count_val));
    write_value(w, arg_double(score));
    write_value(w, arg_bool(active));
    write_value(w, arg_null());
    return writer_finish(w);
}

fn handle_cql_conn(fd: i32, st: MockCqlState, require_auth: bool) {
    defer net.close(fd);
    for _step in 0..30 {
        guard let hdr = read_exact_fd(fd, 9) else { return; }
        let hr = new_reader(hdr);
        let _ver = read_u8(hr) ?? 0;
        let _flags = read_u8(hr) ?? 0;
        let stream = read_u16(hr) ?? 0;
        let op = read_u8(hr) ?? 0;
        let length = read_u32(hr) ?? 0;
        let body = b"";
        if length > 0 {
            guard let b = read_exact_fd(fd, length) else { return; }
            body = b;
        }

        if op == OP_STARTUP {
            if require_auth {
                let aw = new_writer();
                write_string(aw, "org.apache.cassandra.auth.PasswordAuthenticator");
                send_cql_frame(fd, stream, OP_AUTHENTICATE, writer_finish(aw));
            } else {
                send_cql_frame(fd, stream, OP_READY, b"");
            }
            continue;
        }
        if op == OP_AUTH_RESPONSE {
            let ar = new_reader(body);
            let tok = (read_opt_bytes(ar) ?? none) ?? b"";
            let want = encode_sasl_plain("alice", "secret");
            if tok == want {
                mutex_lock(st.lock);
                st.got_auth = true;
                mutex_unlock(st.lock);
                let sw = new_writer();
                write_bytes(sw, b"");
                send_cql_frame(fd, stream, OP_AUTH_SUCCESS, writer_finish(sw));
            } else {
                let ew = new_writer();
                write_i32(ew, 0x0100);
                write_string(ew, "bad credentials");
                send_cql_frame(fd, stream, OP_ERROR, writer_finish(ew));
            }
            continue;
        }
        if op == OP_OPTIONS {
            let sw = new_writer();
            write_u16(sw, 1);
            write_string(sw, "CQL_VERSION");
            write_u16(sw, 1);
            write_string(sw, "3.4.6");
            send_cql_frame(fd, stream, OP_SUPPORTED, writer_finish(sw));
            continue;
        }
        if op == OP_QUERY {
            let qr = new_reader(body);
            let cql = read_long_string(qr) ?? "";
            mutex_lock(st.lock);
            st.last_query = cql;
            mutex_unlock(st.lock);

            if strings.has_prefix(cql, "USE ") {
                let ks = strings.slice(cql, 4, len(cql));
                mutex_lock(st.lock);
                st.got_use_ks = ks;
                mutex_unlock(st.lock);
                let rw = new_writer();
                write_i32(rw, RESULT_SET_KEYSPACE);
                write_string(rw, ks);
                send_cql_frame(fd, stream, OP_RESULT, writer_finish(rw));
                continue;
            }
            if strings.contains(cql, "BAD_SYNTAX") {
                let ew = new_writer();
                write_i32(ew, 0x2000);
                write_string(ew, "syntax error");
                send_cql_frame(fd, stream, OP_ERROR, writer_finish(ew));
                continue;
            }
            let rows_body = build_mock_rows("550e8400-e29b-41d4-a716-446655440000", "ada", 123456789012, 99.5, true, true);
            send_cql_frame(fd, stream, OP_RESULT, rows_body);
            continue;
        }
        if op == OP_PREPARE {
            let pw = new_writer();
            write_i32(pw, RESULT_PREPARED);
            write_short_bytes(pw, b"\xAA\xBB\xCC\xDD");
            send_cql_frame(fd, stream, OP_RESULT, writer_finish(pw));
            continue;
        }
        if op == OP_EXECUTE {
            let rows_body = build_mock_rows("550e8400-e29b-41d4-a716-446655440000", "grace", -7, 3.25, false, false);
            send_cql_frame(fd, stream, OP_RESULT, rows_body);
            continue;
        }
        if op == OP_BATCH {
            let br = new_reader(body);
            let _kind = read_u8(br) ?? 0;
            let n_items = read_u16(br) ?? 0;
            mutex_lock(st.lock);
            st.batch_count = n_items;
            mutex_unlock(st.lock);
            let rw = new_writer();
            write_i32(rw, RESULT_VOID);
            send_cql_frame(fd, stream, OP_RESULT, writer_finish(rw));
            continue;
        }
    }
}

fn serve_mock_cql(lfd: i32, st: MockCqlState) {
    for _i in 0..4 {
        let ar = net.accept(lfd);
        guard let cfd = ar else { return; }
        spawn handle_cql_conn(cfd, st, true);
    }
}

fn test_mock_cql_end_to_end() {
    guard let lfd = net.listen(0) else |e| { panic(e); }
    defer net.close(lfd);
    guard let port = net.port(lfd) else |e| { panic(e); }

    let st = MockCqlState {
        lock: make_mutex(),
        got_auth: false,
        got_use_ks: "",
        last_query: "",
        batch_count: 0,
    };
    spawn serve_mock_cql(lfd, st);

    let dl = until_of(time.mono() + 5_000_000_000);
    // Test multi-node failover (dead port 1 -> live mock server) + SASL auth + keyspace.
    let url = "cassandra://alice:secret@127.0.0.1:1,127.0.0.1:" + to_str(port) + "/app?consistency=LOCAL_QUORUM";
    guard let c = connect(url, dl) else |e| { panic("connect: " + e); }
    defer close(c);

    assert(usable(c));
    assert(st.got_auth == true);
    assert(st.got_use_ks == "app");

    // Ping & OPTIONS.
    assert(ping(c, dl) ?? false);
    guard let sup = options(c, dl) else |e| { panic(e); }
    assert(has(sup, "CQL_VERSION") && sup["CQL_VERSION"][0] == "3.4.6");

    // Query with typed cells + paging state.
    let vals = [arg_text("ada")];
    guard let rs = query(c, "SELECT id, name, visits, score, active, note FROM users WHERE name = ?", vals, dl) else |e| { panic(e); }
    assert(rows_len(rs) == 1);
    assert(rs.has_more_pages == true && rs.paging_state == b"page-2-token");
    assert((col_uuid(rs, 0, "id") ?? "") == "550e8400-e29b-41d4-a716-446655440000");
    assert((col_str(rs, 0, "name") ?? "") == "ada");
    assert((col_int(rs, 0, "visits") ?? 0) == 123456789012);
    assert((col_float(rs, 0, "score") ?? 0.0) == 99.5);
    assert((col_bool(rs, 0, "active") ?? false) == true);
    assert(is_null_col(rs, 0, "note") == true);

    // Prepare + Execute.
    guard let stmt = prepare(c, "SELECT id, name, visits, score, active, note FROM users WHERE id = ?", dl) else |e| { panic(e); }
    assert(stmt.id == b"\xAA\xBB\xCC\xDD");
    guard let uid_arg = arg_uuid("550e8400-e29b-41d4-a716-446655440000") else |e| { panic(e); }
    guard let ers = execute(c, stmt, [uid_arg], dl) else |e| { panic(e); }
    assert((col_str(ers, 0, "name") ?? "") == "grace");
    assert((col_int(ers, 0, "visits") ?? 0) == -7);
    assert((col_float(ers, 0, "score") ?? 0.0) == 3.25);
    assert((col_bool(ers, 0, "active") ?? true) == false);

    // Batch (1 raw query + 1 prepared).
    let b = new_batch(BATCH_LOGGED);
    batch_add_query(b, "INSERT INTO users (name) VALUES (?)", [arg_text("x")]);
    batch_add_prepared(b, stmt, [uid_arg]);
    assert(batch_len(b) == 2);
    assert(batch_exec(c, b, CL_QUORUM, dl) ?? false);
    assert(st.batch_count == 2);

    // Error frame.
    let empty_v: [Value] = [];
    let er = query(c, "SELECT BAD_SYNTAX", empty_v, dl);
    if let _r = er {
        panic("expected syntax error");
    } else |e| {
        assert(strings.contains(e, "SyntaxError"), e);
    }
}
