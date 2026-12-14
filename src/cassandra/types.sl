// CQL value constructors, column metadata, result set decoding, and typed cell accessors.

import "encoding";
import "uuid";

// CQL Result kinds.
pub let RESULT_VOID = 0x0001;
pub let RESULT_ROWS = 0x0002;
pub let RESULT_SET_KEYSPACE = 0x0003;
pub let RESULT_PREPARED = 0x0004;
pub let RESULT_SCHEMA_CHANGE = 0x0005;

// CQL Data Type IDs.
pub let TYPE_CUSTOM = 0x0000;
pub let TYPE_ASCII = 0x0001;
pub let TYPE_BIGINT = 0x0002;
pub let TYPE_BLOB = 0x0003;
pub let TYPE_BOOLEAN = 0x0004;
pub let TYPE_COUNTER = 0x0005;
pub let TYPE_DECIMAL = 0x0006;
pub let TYPE_DOUBLE = 0x0007;
pub let TYPE_FLOAT = 0x0008;
pub let TYPE_INT = 0x0009;
pub let TYPE_TIMESTAMP = 0x000B;
pub let TYPE_UUID = 0x000C;
pub let TYPE_VARCHAR = 0x000D;
pub let TYPE_VARINT = 0x000E;
pub let TYPE_TIMEUUID = 0x000F;
pub let TYPE_INET = 0x0010;
pub let TYPE_DATE = 0x0011;
pub let TYPE_TIME = 0x0012;
pub let TYPE_SMALLINT = 0x0013;
pub let TYPE_TINYINT = 0x0014;
pub let TYPE_LIST = 0x0020;
pub let TYPE_MAP = 0x0021;
pub let TYPE_SET = 0x0022;
pub let TYPE_UDT = 0x0030;
pub let TYPE_TUPLE = 0x0031;

// Encoded bind parameter for QUERY / EXECUTE / BATCH.
// kind: 0 = value, -1 = null, -2 = unset.
pub gc struct Value {
    kind: int,
    data: bytes,
}

pub gc struct ColumnSpec {
    keyspace: str,
    table: str,
    name: str,
    type_id: int,
}

pub gc struct Rows {
    kind: int,
    columns: [ColumnSpec],
    col_index: map[str]int,
    rows: [[opt[bytes]]],
    paging_state: bytes,
    has_more_pages: bool,
    keyspace: str,
    prepared_id: bytes,
}

pub gc struct Prepared {
    id: bytes,
    cql: str,
}

// --- Bind value constructors ---

pub fn arg_null() -> Value {
    return Value { kind: -1, data: b"" };
}

pub fn arg_unset() -> Value {
    return Value { kind: -2, data: b"" };
}

pub fn arg_blob(b: bytes) -> Value {
    return Value { kind: 0, data: b };
}

pub fn arg_text(s: str) -> Value {
    return Value { kind: 0, data: to_bytes(s) };
}

pub fn arg_bool(v: bool) -> Value {
    let w = new_writer();
    if v {
        write_u8(w, 1);
    } else {
        write_u8(w, 0);
    }
    return Value { kind: 0, data: writer_finish(w) };
}

pub fn arg_tinyint(v: int) -> Value {
    let w = new_writer();
    write_u8(w, v);
    return Value { kind: 0, data: writer_finish(w) };
}

pub fn arg_smallint(v: int) -> Value {
    let w = new_writer();
    write_u16(w, v);
    return Value { kind: 0, data: writer_finish(w) };
}

pub fn arg_int(v: int) -> Value {
    let w = new_writer();
    write_i32(w, v);
    return Value { kind: 0, data: writer_finish(w) };
}

pub fn arg_bigint(v: int) -> Value {
    let w = new_writer();
    write_i64(w, v);
    return Value { kind: 0, data: writer_finish(w) };
}

// Milliseconds since Unix epoch (CQL timestamp).
pub fn arg_timestamp(unix_ms: int) -> Value {
    return arg_bigint(unix_ms);
}

pub fn arg_double(v: float) -> Value {
    let le = encoding.float64_to_le(v);
    let w = new_writer();
    for i in 0..8 {
        write_u8(w, le[7 - i] as int);
    }
    return Value { kind: 0, data: writer_finish(w) };
}

pub fn arg_uuid(u: str) -> result[Value, str] {
    guard let b = uuid.to_binary(u) else |e| { return err("cassandra: invalid uuid: " + e); }
    return ok(Value { kind: 0, data: b });
}

fn write_value(w: Writer, v: Value) {
    if v.kind == -1 {
        write_i32(w, -1);
    } else if v.kind == -2 {
        write_i32(w, -2);
    } else {
        write_bytes(w, v.data);
    }
}

// --- Metadata & RESULT frame decoding ---

fn skip_type_option(r: Reader) -> result[int, str] {
    guard let tid = read_u16(r) else |e| { return err(e); }
    if tid == TYPE_CUSTOM {
        guard let _s = read_string(r) else |e| { return err(e); }
    } else if tid == TYPE_LIST || tid == TYPE_SET {
        guard let _el = skip_type_option(r) else |e| { return err(e); }
    } else if tid == TYPE_MAP {
        guard let _k = skip_type_option(r) else |e| { return err(e); }
        guard let _v = skip_type_option(r) else |e| { return err(e); }
    } else if tid == TYPE_UDT {
        guard let _ks = read_string(r) else |e| { return err(e); }
        guard let _nm = read_string(r) else |e| { return err(e); }
        guard let nf = read_u16(r) else |e| { return err(e); }
        for _i in 0..nf {
            guard let _fn = read_string(r) else |e| { return err(e); }
            guard let _ft = skip_type_option(r) else |e| { return err(e); }
        }
    } else if tid == TYPE_TUPLE {
        guard let nf = read_u16(r) else |e| { return err(e); }
        for _i in 0..nf {
            guard let _ft = skip_type_option(r) else |e| { return err(e); }
        }
    }
    return ok(tid);
}

fn decode_result_rows(r: Reader) -> result[Rows, str] {
    guard let flags = read_i32(r) else |e| { return err(e); }
    guard let col_count = read_i32(r) else |e| { return err(e); }
    if col_count < 0 {
        return err("cassandra: negative column count");
    }

    let has_global = (flags & 0x0001) != 0;
    let has_more = (flags & 0x0002) != 0;
    let no_meta = (flags & 0x0004) != 0;

    let paging = b"";
    if has_more {
        guard let ps_opt = read_opt_bytes(r) else |e| { return err(e); }
        paging = ps_opt ?? b"";
    }

    let cols: [ColumnSpec] = [];
    let col_idx: map[str]int = {};
    if !no_meta {
        let global_ks = "";
        let global_tbl = "";
        if has_global {
            guard let gks = read_string(r) else |e| { return err(e); }
            guard let gtbl = read_string(r) else |e| { return err(e); }
            global_ks = gks;
            global_tbl = gtbl;
        }
        for i in 0..col_count {
            let ks = global_ks;
            let tbl = global_tbl;
            if !has_global {
                guard let cks = read_string(r) else |e| { return err(e); }
                guard let ctbl = read_string(r) else |e| { return err(e); }
                ks = cks;
                tbl = ctbl;
            }
            guard let name = read_string(r) else |e| { return err(e); }
            guard let tid = skip_type_option(r) else |e| { return err(e); }
            push(cols, ColumnSpec { keyspace: ks, table: tbl, name: name, type_id: tid });
            col_idx[name] = i;
        }
    }

    guard let row_count = read_i32(r) else |e| { return err(e); }
    if row_count < 0 {
        return err("cassandra: negative row count");
    }
    let rows: [[opt[bytes]]] = [];
    for _ri in 0..row_count {
        let row: [opt[bytes]] = [];
        for _ci in 0..col_count {
            guard let cell = read_opt_bytes(r) else |e| { return err(e); }
            push(row, cell);
        }
        push(rows, row);
    }

    return ok(Rows {
        kind: RESULT_ROWS,
        columns: cols,
        col_index: col_idx,
        rows: rows,
        paging_state: paging,
        has_more_pages: has_more,
        keyspace: "",
        prepared_id: b"",
    });
}

pub fn decode_result_frame(body: bytes) -> result[Rows, str] {
    let r = new_reader(body);
    guard let kind = read_i32(r) else |e| { return err(e); }
    let empty_cols: [ColumnSpec] = [];
    let empty_idx: map[str]int = {};
    let empty_rows: [[opt[bytes]]] = [];

    if kind == RESULT_VOID || kind == RESULT_SCHEMA_CHANGE {
        return ok(Rows {
            kind: kind,
            columns: empty_cols,
            col_index: empty_idx,
            rows: empty_rows,
            paging_state: b"",
            has_more_pages: false,
            keyspace: "",
            prepared_id: b"",
        });
    }
    if kind == RESULT_SET_KEYSPACE {
        guard let ks = read_string(r) else |e| { return err(e); }
        return ok(Rows {
            kind: kind,
            columns: empty_cols,
            col_index: empty_idx,
            rows: empty_rows,
            paging_state: b"",
            has_more_pages: false,
            keyspace: ks,
            prepared_id: b"",
        });
    }
    if kind == RESULT_PREPARED {
        guard let pid = read_short_bytes(r) else |e| { return err(e); }
        return ok(Rows {
            kind: kind,
            columns: empty_cols,
            col_index: empty_idx,
            rows: empty_rows,
            paging_state: b"",
            has_more_pages: false,
            keyspace: "",
            prepared_id: pid,
        });
    }
    if kind == RESULT_ROWS {
        return decode_result_rows(r);
    }
    return err("cassandra: unknown RESULT kind: " + to_str(kind));
}

// --- Typed cell accessors ---

pub fn rows_len(rs: Rows) -> int {
    return len(rs.rows);
}

fn check_cell(rs: Rows, row: int, col: int) -> result[opt[bytes], str] {
    if row < 0 || row >= len(rs.rows) {
        return err("cassandra: row index out of bounds");
    }
    let r = rs.rows[row];
    if col < 0 || col >= len(r) {
        return err("cassandra: column index out of bounds");
    }
    return ok(r[col]);
}

pub fn is_null(rs: Rows, row: int, col: int) -> bool {
    guard let cell = check_cell(rs, row, col) else { return true; }
    if let _b = cell { return false; }
    return true;
}

pub fn get_bytes(rs: Rows, row: int, col: int) -> result[bytes, str] {
    guard let cell = check_cell(rs, row, col) else |e| { return err(e); }
    guard let b = cell else { return err("cassandra: column is null"); }
    return ok(b);
}

pub fn get_str(rs: Rows, row: int, col: int) -> result[str, str] {
    guard let b = get_bytes(rs, row, col) else |e| { return err(e); }
    return ok(to_str(b));
}

pub fn get_bool(rs: Rows, row: int, col: int) -> result[bool, str] {
    guard let b = get_bytes(rs, row, col) else |e| { return err(e); }
    if len(b) != 1 {
        return err("cassandra: expected 1 byte for boolean");
    }
    return ok((b[0] as int) != 0);
}

// Decodes 1-, 2-, 4-, or 8-byte signed big-endian integers (tinyint, smallint, int, bigint, counter, timestamp).
pub fn get_int(rs: Rows, row: int, col: int) -> result[int, str] {
    guard let b = get_bytes(rs, row, col) else |e| { return err(e); }
    let n = len(b);
    if n == 1 {
        let v = b[0] as int;
        if v >= 128 { return ok(v - 256); }
        return ok(v);
    }
    if n == 2 {
        let v = ((b[0] as int) << 8) | (b[1] as int);
        if v >= 32768 { return ok(v - 65536); }
        return ok(v);
    }
    if n == 4 {
        let r = new_reader(b);
        return read_i32(r);
    }
    if n == 8 {
        let r = new_reader(b);
        return read_i64(r);
    }
    return err("cassandra: unexpected integer byte length: " + to_str(n));
}

pub fn get_float(rs: Rows, row: int, col: int) -> result[float, str] {
    guard let b = get_bytes(rs, row, col) else |e| { return err(e); }
    if len(b) != 8 {
        return err("cassandra: expected 8 bytes for double");
    }
    let w = new_writer();
    for i in 0..8 {
        write_u8(w, b[7 - i] as int);
    }
    return encoding.float64_from_le(writer_finish(w));
}

pub fn get_uuid(rs: Rows, row: int, col: int) -> result[str, str] {
    guard let b = get_bytes(rs, row, col) else |e| { return err(e); }
    return uuid.from_binary(b);
}

fn col_pos(rs: Rows, name: str) -> result[int, str] {
    if !has(rs.col_index, name) {
        return err("cassandra: unknown column '" + name + "'");
    }
    return ok(rs.col_index[name]);
}

pub fn is_null_col(rs: Rows, row: int, name: str) -> bool {
    guard let idx = col_pos(rs, name) else { return true; }
    return is_null(rs, row, idx);
}

pub fn col_bytes(rs: Rows, row: int, name: str) -> result[bytes, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_bytes(rs, row, idx);
}

pub fn col_str(rs: Rows, row: int, name: str) -> result[str, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_str(rs, row, idx);
}

pub fn col_int(rs: Rows, row: int, name: str) -> result[int, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_int(rs, row, idx);
}

pub fn col_bool(rs: Rows, row: int, name: str) -> result[bool, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_bool(rs, row, idx);
}

pub fn col_float(rs: Rows, row: int, name: str) -> result[float, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_float(rs, row, idx);
}

pub fn col_uuid(rs: Rows, row: int, name: str) -> result[str, str] {
    guard let idx = col_pos(rs, name) else |e| { return err(e); }
    return get_uuid(rs, row, idx);
}
