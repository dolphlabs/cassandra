SLANGC ?= slangc

.PHONY: test live
test:
	$(SLANGC) test src/cassandra

# The client against scylladb/scylla in Docker (needs docker).
live:
	SLANGC="$(SLANGC)" sh ./tests/live/run.sh
