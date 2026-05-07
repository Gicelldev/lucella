//! Lucella Schema Language Compiler
//!
//! Compiles `.lucella` schema files into server/client boilerplate code.
//!
//! ## Pipeline
//! ```text
//! .lucella file
//!   → Lexer    (text → tokens)
//!   → Parser   (tokens → AST)
//!   → TypeChecker (validate types & references)
//!   → CodeGen  (AST → Rust / TypeScript / Python)
//! ```
//!
//! ## Example Schema
//! ```text
//! namespace UserService {
//!   type User {
//!     id: string
//!     name: string
//!     age: int32
//!     active: bool
//!   }
//!
//!   service UserService {
//!     getUser(id: string) -> User
//!     listUsers() -> stream User
//!     createUser(name: string, age: int32) -> User
//!   }
//! }
//! ```

pub mod ast;
pub mod codegen;
pub mod lexer;
pub mod parser;
pub mod typechecker;

use crate::error::{LucellaError, LucellaResult};

/// Compile a `.lucella` schema string into Rust server boilerplate
pub fn compile_to_rust(source: &str) -> LucellaResult<String> {
    let tokens = lexer::tokenize(source)?;
    let schema = parser::parse(tokens)?;
    typechecker::check(&schema)?;
    Ok(codegen::rust::generate(&schema))
}

/// Compile a `.lucella` schema string into TypeScript client SDK
pub fn compile_to_typescript(source: &str) -> LucellaResult<String> {
    let tokens = lexer::tokenize(source)?;
    let schema = parser::parse(tokens)?;
    typechecker::check(&schema)?;
    Ok(codegen::typescript::generate(&schema))
}

/// Parse a schema and return the AST (for tooling/introspection)
pub fn parse_schema(source: &str) -> LucellaResult<ast::Schema> {
    let tokens = lexer::tokenize(source)?;
    let schema = parser::parse(tokens)?;
    typechecker::check(&schema)?;
    Ok(schema)
}
