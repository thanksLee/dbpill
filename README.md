# dbpill

This is a PostgreSQL proxy that intercepts all queries & provides a web interface to profile them, sort them, auto-suggest indexes to improve performance, and immediately apply changes & measure improvements, with instant rollback when performance isn't improved. See https://dbpill.com for more info

# Quick run

```
npm install
npm run dev postgresql://user:pass@host:5432/dbname

npm run dev 'postgresql://deepeda:deepeda1234!@192.168.50.20:5500/deepeda_db' -- --verbose

npx tsx run.ts --mode development --port 3000 'postgresql://deepeda:deepeda1234!@192.168.50.20:5500/deepeda_db'


psql "postgresql://deepeda:deepeda1234\!@localhost:5433/deepeda_db" -c "SELECT version();"
```

There are two main components:

* The PostgreSQL `proxy` that intercepts & logs every query
* The `webapp` which displays, analyzes & optimizes the queries

# Requirements

Node version 22+ is required (for node:sqlite built-in package)
