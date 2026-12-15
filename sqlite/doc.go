// Package sqlite provides a SQLite backend implementation for the auth module.
// It implements auth.ManagementService using database/sql with modernc.org/sqlite.
// Password changes can share a SQL transaction through WithTx or InTx.
package sqlite
