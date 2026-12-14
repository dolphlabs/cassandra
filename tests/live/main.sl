import "cassandra";
import "proc";
import "time";

let dl = until_of(time.mono() + 15_000_000_000);
let url = proc.getenv("CASSANDRA_URL") ?? "cassandra://127.0.0.1:19042";
guard let c = cassandra.connect(url, dl) else |e| { panic(e); }

guard let ok_ping = cassandra.ping(c, dl) else |e| { panic(e); }
println("ping=" + to_str(ok_ping));

let no_vals: [cassandra.Value] = [];
guard let _ks = cassandra.exec(c, "CREATE KEYSPACE IF NOT EXISTS live_ks WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}", no_vals, dl) else |e| { panic(e); }
guard let _use = cassandra.use_keyspace(c, "live_ks", dl) else |e| { panic(e); }
guard let _tbl = cassandra.exec(c, "CREATE TABLE IF NOT EXISTS items (id int PRIMARY KEY, name text)", no_vals, dl) else |e| { panic(e); }

guard let ins = cassandra.prepare(c, "INSERT INTO items (id, name) VALUES (?, ?)", dl) else |e| { panic(e); }
guard let _e1 = cassandra.execute(c, ins, [cassandra.arg_int(1), cassandra.arg_text("alpha")], dl) else |e| { panic(e); }

guard let rs = cassandra.query(c, "SELECT id, name FROM items WHERE id = ?", [cassandra.arg_int(1)], dl) else |e| { panic(e); }
println("rows=" + to_str(cassandra.rows_len(rs)));
println("item=" + to_str(cassandra.col_int(rs, 0, "id") ?? 0) + ":" + (cassandra.col_str(rs, 0, "name") ?? ""));
cassandra.close(c);
