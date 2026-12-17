//! The audit archive: sealed journal segments, encrypted to the operator's
//! age recipients and uploaded to S3-compatible storage under Object Lock
//! (issue #35, part b), and the review that reads it back and checks the
//! whole chain (part c, `ferrowarden audit`). See docs/audit-archive.md.

pub mod age;
mod bech32;
pub mod review;
pub mod review_cli;
pub mod s3;
pub mod upload;
