//! What a program can see from outside of the C++ containers and the sort that Dash Core depends on,
//! as a GCC 13.3.0 build has them: dashd's Linux releases name that compiler (`readelf -p .comment`).
//!
//! Every rule here was learned by running compiled probes; see `observe/`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod counts;
pub mod sort;
pub mod table;
