// CQL Native Protocol v4 binary framing, wire primitives, and error codes.

import "builder";

pub let PROTO_REQ_V4 = 0x04;
pub let PROTO_RESP_V4 = 0x84;

pub let DEFAULT_MAX_FRAME_BYTES = 33554432; // 32 MiB

// Frame flags.
pub let FLAG_COMPRESSION = 0x01;
pub let FLAG_TRACING = 0x02;
pub let FLAG_CUSTOM_PAYLOAD = 0x04;
pub let FLAG_WARNING = 0x08;

// Opcodes.
pub let OP_ERROR = 0x00;
pub let OP_STARTUP = 0x01;
pub let OP_READY = 0x02;
pub let OP_AUTHENTICATE = 0x03;
pub let OP_OPTIONS = 0x05;
pub let OP_SUPPORTED = 0x06;
pub let OP_QUERY = 0x07;
pub let OP_RESULT = 0x08;
pub let OP_PREPARE = 0x09;
pub let OP_EXECUTE = 0x0A;
pub let OP_REGISTER = 0x0B;
pub let OP_EVENT = 0x0C;
pub let OP_BATCH = 0x0D;
pub let OP_AUTH_CHALLENGE = 0x0E;
pub let OP_AUTH_RESPONSE = 0x0F;
pub let OP_AUTH_SUCCESS = 0x10;

// Consistency levels.
pub let CL_ANY = 0x0000;
pub let CL_ONE = 0x0001;
pub let CL_TWO = 0x0002;
pub let CL_THREE = 0x0003;
pub let CL_QUORUM = 0x0004;
pub let CL_ALL = 0x0005;
pub let CL_LOCAL_QUORUM = 0x0006;
pub let CL_EACH_QUORUM = 0x0007;
pub let CL_SERIAL = 0x0008;
pub let CL_LOCAL_SERIAL = 0x0009;
pub let CL_LOCAL_ONE = 0x000A;

// Query / Execute flags.
pub let QFLAG_VALUES = 0x01;
pub let QFLAG_SKIP_METADATA = 0x02;
pub let QFLAG_PAGE_SIZE = 0x04;
pub let QFLAG_PAGING_STATE = 0x08;
pub let QFLAG_SERIAL_CONSISTENCY = 0x10;
pub let QFLAG_DEFAULT_TIMESTAMP = 0x20;
pub let QFLAG_NAMES_FOR_VALUES = 0x40;

// Batch kinds.
pub let BATCH_LOGGED = 0;
pub let BATCH_UNLOGGED = 1;
pub let BATCH_COUNTER = 2;

pub gc struct Frame {
    version: int,
    flags: int,
    stream: int,
    opcode: int,
    body: bytes,
}

pub gc struct Writer {
    buf: builder.Bytes,
}

pub gc struct Reader {
    data: bytes,
    pos: int,
}

pub fn new_writer() -> Writer {
    return Writer { buf: builder.new_bytes() };
}

pub fn writer_finish(w: Writer) -> bytes {
    return w.buf.finish();
}

pub fn write_u8(w: Writer, v: int) {
    w.buf.write_byte(v & 0xFF);
}

pub fn write_u16(w: Writer, v: int) {
    w.buf.write_byte((v >> 8) & 0xFF);
    w.buf.write_byte(v & 0xFF);
}

pub fn write_i32(w: Writer, v: int) {
    w.buf.write_byte((v >> 24) & 0xFF);
    w.buf.write_byte((v >> 16) & 0xFF);
    w.buf.write_byte((v >> 8) & 0xFF);
    w.buf.write_byte(v & 0xFF);
}

pub fn write_i64(w: Writer, v: int) {
    w.buf.write_byte((v >> 56) & 0xFF);
    w.buf.write_byte((v >> 48) & 0xFF);
    w.buf.write_byte((v >> 40) & 0xFF);
    w.buf.write_byte((v >> 32) & 0xFF);
    w.buf.write_byte((v >> 24) & 0xFF);
    w.buf.write_byte((v >> 16) & 0xFF);
    w.buf.write_byte((v >> 8) & 0xFF);
    w.buf.write_byte(v & 0xFF);
}

pub fn write_string(w: Writer, s: str) {
    let b = to_bytes(s);
    write_u16(w, len(b));
    w.buf.write(b);
}

pub fn write_long_string(w: Writer, s: str) {
    let b = to_bytes(s);
    write_i32(w, len(b));
    w.buf.write(b);
}

pub fn write_bytes(w: Writer, b: bytes) {
    write_i32(w, len(b));
    w.buf.write(b);
}

pub fn write_short_bytes(w: Writer, b: bytes) {
    write_u16(w, len(b));
    w.buf.write(b);
}

pub fn write_string_map(w: Writer, m: map[str]str) {
    write_u16(w, len(m));
    for k, v in m {
        write_string(w, k);
        write_string(w, v);
    }
}

pub fn encode_frame(version: int, flags: int, stream: int, opcode: int, body: bytes) -> bytes {
    let w = new_writer();
    write_u8(w, version);
    write_u8(w, flags);
    write_u16(w, stream);
    write_u8(w, opcode);
    write_i32(w, len(body));
    w.buf.write(body);
    return writer_finish(w);
}

pub fn new_reader(data: bytes) -> Reader {
    return Reader { data: data, pos: 0 };
}

pub fn reader_remaining(r: Reader) -> int {
    return len(r.data) - r.pos;
}

pub fn read_u8(r: Reader) -> result[int, str] {
    if r.pos + 1 > len(r.data) {
        return err("cassandra: unexpected EOF reading u8");
    }
    let v = r.data[r.pos] as int;
    r.pos += 1;
    return ok(v);
}

pub fn read_u16(r: Reader) -> result[int, str] {
    if r.pos + 2 > len(r.data) {
        return err("cassandra: unexpected EOF reading u16");
    }
    let b0 = r.data[r.pos] as int;
    let b1 = r.data[r.pos + 1] as int;
    r.pos += 2;
    return ok((b0 << 8) | b1);
}

pub fn read_i32(r: Reader) -> result[int, str] {
    if r.pos + 4 > len(r.data) {
        return err("cassandra: unexpected EOF reading i32");
    }
    let b0 = r.data[r.pos] as int;
    let b1 = r.data[r.pos + 1] as int;
    let b2 = r.data[r.pos + 2] as int;
    let b3 = r.data[r.pos + 3] as int;
    r.pos += 4;
    let u = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    // Sign-extend 32-bit two's complement to 64-bit int.
    if (u & 0x80000000) != 0 {
        return ok(u - 4294967296);
    }
    return ok(u);
}

pub fn read_u32(r: Reader) -> result[int, str] {
    if r.pos + 4 > len(r.data) {
        return err("cassandra: unexpected EOF reading u32");
    }
    let b0 = r.data[r.pos] as int;
    let b1 = r.data[r.pos + 1] as int;
    let b2 = r.data[r.pos + 2] as int;
    let b3 = r.data[r.pos + 3] as int;
    r.pos += 4;
    return ok((b0 << 24) | (b1 << 16) | (b2 << 8) | b3);
}

pub fn read_i64(r: Reader) -> result[int, str] {
    if r.pos + 8 > len(r.data) {
        return err("cassandra: unexpected EOF reading i64");
    }
    let v = 0;
    for i in 0..8 {
        v = (v << 8) | (r.data[r.pos + i] as int);
    }
    r.pos += 8;
    return ok(v);
}

pub fn read_exact(r: Reader, n: int) -> result[bytes, str] {
    if n < 0 || r.pos + n > len(r.data) {
        return err("cassandra: unexpected EOF reading " + to_str(n) + " bytes");
    }
    let slice = r.data[r.pos..r.pos + n];
    r.pos += n;
    return ok(slice);
}

pub fn read_string(r: Reader) -> result[str, str] {
    guard let n = read_u16(r) else |e| { return err(e); }
    guard let b = read_exact(r, n) else |e| { return err(e); }
    return ok(to_str(b));
}

pub fn read_long_string(r: Reader) -> result[str, str] {
    guard let n = read_i32(r) else |e| { return err(e); }
    if n < 0 {
        return err("cassandra: negative long string length");
    }
    guard let b = read_exact(r, n) else |e| { return err(e); }
    return ok(to_str(b));
}

pub fn read_short_bytes(r: Reader) -> result[bytes, str] {
    guard let n = read_u16(r) else |e| { return err(e); }
    return read_exact(r, n);
}

pub fn read_opt_bytes(r: Reader) -> result[opt[bytes], str] {
    guard let n = read_i32(r) else |e| { return err(e); }
    if n < 0 {
        let none_b: opt[bytes] = none;
        return ok(none_b);
    }
    guard let b = read_exact(r, n) else |e| { return err(e); }
    return ok(some(b));
}

pub fn read_string_list(r: Reader) -> result[[str], str] {
    guard let n = read_u16(r) else |e| { return err(e); }
    let out: [str] = [];
    for _i in 0..n {
        guard let s = read_string(r) else |e| { return err(e); }
        push(out, s);
    }
    return ok(out);
}

pub fn read_string_multimap(r: Reader) -> result[map[str][str], str] {
    guard let n = read_u16(r) else |e| { return err(e); }
    let out: map[str][str] = {};
    for _i in 0..n {
        guard let k = read_string(r) else |e| { return err(e); }
        guard let vals = read_string_list(r) else |e| { return err(e); }
        out[k] = vals;
    }
    return ok(out);
}

pub fn error_name(code: int) -> str {
    return switch code {
        case 0x0000 { "ServerError" }
        case 0x000A { "ProtocolError" }
        case 0x0100 { "AuthenticationError" }
        case 0x1000 { "Unavailable" }
        case 0x1001 { "Overloaded" }
        case 0x1002 { "IsBootstrapping" }
        case 0x1003 { "TruncateError" }
        case 0x1100 { "WriteTimeout" }
        case 0x1200 { "ReadTimeout" }
        case 0x1300 { "ReadFailure" }
        case 0x1400 { "FunctionFailure" }
        case 0x1500 { "WriteFailure" }
        case 0x2000 { "SyntaxError" }
        case 0x2100 { "Unauthorized" }
        case 0x2200 { "Invalid" }
        case 0x2300 { "ConfigError" }
        case 0x2400 { "AlreadyExists" }
        case 0x2500 { "Unprepared" }
        default { "Error" }
    };
}

pub fn parse_cql_error(body: bytes) -> str {
    let r = new_reader(body);
    guard let code = read_i32(r) else |e| { return "cassandra: malformed ERROR frame: " + e; }
    guard let msg = read_string(r) else |e| { return "cassandra: malformed ERROR message: " + e; }
    return "cassandra: " + error_name(code) + " (" + to_str(code) + "): " + msg;
}
