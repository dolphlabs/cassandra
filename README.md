# cassandra

A CQL Native Protocol v4 client for Apache Cassandra and ScyllaDB in slang.
It speaks the binary CQL v4 wire protocol directly over TCP or TLS (`net`),
supporting SASL `PLAIN` authentication, multi-node failover, parameterized
queries, `PREPARE`/`EXECUTE`, paging (`paging_state`), `BATCH` (logged,
unlogged, counter), consistency levels, and typed cell decoding (`int`,
`bigint`, `smallint`, `tinyint`, `double`, `boolean`, `text`, `blob`, `uuid`).

Needs slang 0.3.0 or later.

```
pkg cassandra git https://github.com/dolphlabs/cassandra.git tag v0.1.0 dir src/cassandra
```

```slang
import "cassandra";
import "time";

let dl = until_of(time.mono() + 5_000_000_000);
guard let c = cassandra.connect("cassandra://127.0.0.1:9042/app?consistency=LOCAL_QUORUM", dl) else |e| {
    panic(e);
}

guard let stmt = cassandra.prepare(c, "SELECT id, name, visits FROM users WHERE id = ?", dl) else |e| {
    panic(e);
}
guard let uid = cassandra.arg_uuid("550e8400-e29b-41d4-a716-446655440000") else |e| { panic(e); }
guard let rs = cassandra.execute(c, stmt, [uid], dl) else |e| { panic(e); }
for i in 0..cassandra.rows_len(rs) {
    let name = cassandra.col_str(rs, i, "name") ?? "";
    let visits = cassandra.col_int(rs, i, "visits") ?? 0;
    println(name + ": " + to_str(visits));
}
cassandra.close(c);
```

## Configuration

- `cassandra.connect(url, deadline)` parses `cassandra://`, `scylla://`,
  `cassandra+tls://`, and `scylla+tls://` URLs with comma-separated hosts,
  optional `user:pass@`, `/keyspace`, and `?consistency=LOCAL_QUORUM&page_size=5000&tls=1`.
- `cassandra.from_env(proc.getenv, deadline)` reads `CASSANDRA_URL` /
  `SCYLLA_URL`, or `CASSANDRA_HOSTS`, `CASSANDRA_KEYSPACE`, `CASSANDRA_USER`,
  `CASSANDRA_PASSWORD`, `CASSANDRA_TLS`, `CASSANDRA_CA_PATH`.

`make test` runs unit and in-process mock CQL v4 server tests. `make live`
runs the client against `scylladb/scylla` in Docker. MIT licence.
