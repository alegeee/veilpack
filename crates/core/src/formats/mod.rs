//! Format-aware readers/writers. Each one streams from `impl BufRead`
//! to `impl Write`, so it works on files, stdin/stdout and in-memory buffers.

pub mod csv;
mod field;
pub mod json;
pub mod plain;
