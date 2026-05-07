//! Lucella Schema AST (Abstract Syntax Tree)
//!
//! Represents the parsed structure of a `.lucella` schema file.
//!
//! ## Type System
//! Scalar types: `string`, `int32`, `int64`, `float64`, `bool`, `bytes`, `timestamp`
//! Generic types: `list<T>`, `map<K, V>`
//! Optional: `T?`
//! Streaming: `stream T` (server-streaming return only)
//! Named types: References to user-defined `type` structs

/// A complete `.lucella` schema file
#[derive(Debug, Clone, PartialEq)]
pub struct Schema {
    /// Namespace blocks defined in this schema
    pub namespaces: Vec<Namespace>,
}

/// A `namespace Name { ... }` block
#[derive(Debug, Clone, PartialEq)]
pub struct Namespace {
    /// Namespace name (e.g. "UserService")
    pub name: String,
    /// Type definitions in this namespace
    pub types: Vec<TypeDef>,
    /// Service definitions in this namespace
    pub services: Vec<ServiceDef>,
}

/// A `type Name { ... }` struct definition
#[derive(Debug, Clone, PartialEq)]
pub struct TypeDef {
    /// Type name (e.g. "User", "CreateUserInput")
    pub name: String,
    /// Fields of this struct
    pub fields: Vec<Field>,
}

/// A single field inside a type definition
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// Field name (e.g. "id", "email")
    pub name: String,
    /// Field type
    pub ty: LucellaType,
    /// Whether this field is optional (has `?` suffix)
    pub optional: bool,
}

/// All supported Lucella types
#[derive(Debug, Clone, PartialEq)]
pub enum LucellaType {
    /// UTF-8 string
    String,
    /// 32-bit signed integer
    Int32,
    /// 64-bit signed integer
    Int64,
    /// 64-bit floating point
    Float64,
    /// Boolean
    Bool,
    /// Raw byte array
    Bytes,
    /// UTC timestamp (stored as i64 ms)
    Timestamp,
    /// Variable-length list of T: `list<T>`
    List(Box<LucellaType>),
    /// Key-value map: `map<K, V>`
    Map(Box<LucellaType>, Box<LucellaType>),
    /// Reference to a user-defined type (validated by typechecker)
    Named(String),
}

impl LucellaType {
    /// Returns the Rust type equivalent
    pub fn to_rust(&self) -> String {
        match self {
            LucellaType::String => "String".to_string(),
            LucellaType::Int32 => "i32".to_string(),
            LucellaType::Int64 => "i64".to_string(),
            LucellaType::Float64 => "f64".to_string(),
            LucellaType::Bool => "bool".to_string(),
            LucellaType::Bytes => "Vec<u8>".to_string(),
            LucellaType::Timestamp => "i64".to_string(),
            LucellaType::List(inner) => format!("Vec<{}>", inner.to_rust()),
            LucellaType::Map(k, v) => {
                format!("std::collections::HashMap<{}, {}>", k.to_rust(), v.to_rust())
            }
            LucellaType::Named(name) => name.clone(),
        }
    }

    /// Returns the TypeScript type equivalent
    pub fn to_typescript(&self) -> String {
        match self {
            LucellaType::String => "string".to_string(),
            LucellaType::Int32 | LucellaType::Int64 | LucellaType::Float64 => {
                "number".to_string()
            }
            LucellaType::Bool => "boolean".to_string(),
            LucellaType::Bytes => "Uint8Array".to_string(),
            LucellaType::Timestamp => "number".to_string(),
            LucellaType::List(inner) => format!("{}[]", inner.to_typescript()),
            LucellaType::Map(k, v) => {
                format!("Record<{}, {}>", k.to_typescript(), v.to_typescript())
            }
            LucellaType::Named(name) => name.clone(),
        }
    }
}

/// A `service Name { ... }` block
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceDef {
    /// Service name
    pub name: String,
    /// Methods exposed by this service
    pub methods: Vec<MethodDef>,
}

/// A single method inside a service
#[derive(Debug, Clone, PartialEq)]
pub struct MethodDef {
    /// Method name (e.g. "getUser")
    pub name: String,
    /// Input parameters
    pub params: Vec<Param>,
    /// Return type
    pub return_type: ReturnType,
}

/// A method parameter
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    /// Parameter name
    pub name: String,
    /// Parameter type
    pub ty: LucellaType,
    /// Whether optional
    pub optional: bool,
}

/// Method return type variants
#[derive(Debug, Clone, PartialEq)]
pub enum ReturnType {
    /// Normal single response: `-> Type`
    Unary(LucellaType),
    /// Server-streaming: `-> stream Type`
    Stream(LucellaType),
    /// Optional response: `-> Type?`
    Optional(LucellaType),
    /// No return value: `-> void`
    Void,
}

impl ReturnType {
    /// Returns the Rust return type string
    pub fn to_rust(&self) -> String {
        match self {
            ReturnType::Unary(t) => format!("LucellaResult<{}>", t.to_rust()),
            ReturnType::Stream(t) => format!("LucellaResult<Vec<{}>>", t.to_rust()),
            ReturnType::Optional(t) => format!("LucellaResult<Option<{}>>", t.to_rust()),
            ReturnType::Void => "LucellaResult<()>".to_string(),
        }
    }

    /// Returns the TypeScript return type string
    pub fn to_typescript(&self) -> String {
        match self {
            ReturnType::Unary(t) => format!("Promise<{}>", t.to_typescript()),
            ReturnType::Stream(t) => format!("AsyncIterable<{}>", t.to_typescript()),
            ReturnType::Optional(t) => format!("Promise<{} | null>", t.to_typescript()),
            ReturnType::Void => "Promise<void>".to_string(),
        }
    }
}
