//! Lucella Schema Type Checker
//!
//! Validates the parsed AST for semantic correctness:
//! - No duplicate type names within a namespace
//! - No duplicate service names within a namespace
//! - No duplicate field names within a type
//! - No duplicate method names within a service
//! - No duplicate parameter names within a method
//! - All `Named(T)` type references resolve to a defined type
//! - Types used in services must be defined in the same namespace
//! - Empty type definitions are rejected
//! - Empty service definitions are rejected
//! - Type names must start with uppercase (convention enforced)
//! - Method names must start with lowercase (convention enforced)

use crate::error::{LucellaError, LucellaResult};
use crate::schema::ast::{LucellaType, Namespace, Param, ReturnType, Schema};
use std::collections::HashSet;

/// Run all type-checking passes on a parsed schema
///
/// # Errors
/// Returns a descriptive error for any semantic violation
pub fn check(schema: &Schema) -> LucellaResult<()> {
    check_namespace_names_unique(schema)?;
    for ns in &schema.namespaces {
        check_namespace(ns)?;
    }
    Ok(())
}

/// Ensure no two namespaces share the same name
fn check_namespace_names_unique(schema: &Schema) -> LucellaResult<()> {
    let mut seen = HashSet::new();
    for ns in &schema.namespaces {
        if !seen.insert(&ns.name) {
            return Err(LucellaError::InvalidSchema(format!(
                "Duplicate namespace name: '{}'",
                ns.name
            )));
        }
    }
    Ok(())
}

/// Full validation of a single namespace
fn check_namespace(ns: &Namespace) -> LucellaResult<()> {
    // Collect all type names defined in this namespace (for reference resolution)
    let defined_types: HashSet<&str> = ns.types.iter().map(|t| t.name.as_str()).collect();

    // Check type name uniqueness
    let mut type_names = HashSet::new();
    for ty in &ns.types {
        if !type_names.insert(&ty.name) {
            return Err(LucellaError::InvalidSchema(format!(
                "Duplicate type name '{}' in namespace '{}'",
                ty.name, ns.name
            )));
        }
        // Convention: type names must start with uppercase
        if ty.name.chars().next().map(|c| c.is_lowercase()).unwrap_or(false) {
            return Err(LucellaError::InvalidSchema(format!(
                "Type name '{}' must start with an uppercase letter (in namespace '{}')",
                ty.name, ns.name
            )));
        }
        // Reject empty types
        if ty.fields.is_empty() {
            return Err(LucellaError::InvalidSchema(format!(
                "Type '{}' in namespace '{}' has no fields",
                ty.name, ns.name
            )));
        }
        // Check field uniqueness
        let mut field_names = HashSet::new();
        for field in &ty.fields {
            if !field_names.insert(&field.name) {
                return Err(LucellaError::InvalidSchema(format!(
                    "Duplicate field '{}' in type '{}'",
                    field.name, ty.name
                )));
            }
            // Resolve field type references
            check_type_ref(&field.ty, &defined_types, &ns.name)?;
        }
    }

    // Check service name uniqueness
    let mut svc_names = HashSet::new();
    for svc in &ns.services {
        if !svc_names.insert(&svc.name) {
            return Err(LucellaError::InvalidSchema(format!(
                "Duplicate service name '{}' in namespace '{}'",
                svc.name, ns.name
            )));
        }
        // Reject empty services
        if svc.methods.is_empty() {
            return Err(LucellaError::InvalidSchema(format!(
                "Service '{}' in namespace '{}' has no methods",
                svc.name, ns.name
            )));
        }
        // Check method uniqueness
        let mut method_names = HashSet::new();
        for method in &svc.methods {
            if !method_names.insert(&method.name) {
                return Err(LucellaError::InvalidSchema(format!(
                    "Duplicate method '{}' in service '{}'",
                    method.name, svc.name
                )));
            }
            // Convention: method names must start with lowercase
            if method.name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false) {
                return Err(LucellaError::InvalidSchema(format!(
                    "Method name '{}' must start with lowercase (service '{}')",
                    method.name, svc.name
                )));
            }
            // Check param uniqueness
            check_params(&method.params, &method.name, &defined_types, &ns.name)?;
            // Check return type
            check_return_type(&method.return_type, &method.name, &defined_types, &ns.name)?;
        }
    }

    Ok(())
}

/// Validate method parameters
fn check_params(
    params: &[Param],
    method: &str,
    defined_types: &HashSet<&str>,
    ns: &str,
) -> LucellaResult<()> {
    let mut seen = HashSet::new();
    for p in params {
        if !seen.insert(&p.name) {
            return Err(LucellaError::InvalidSchema(format!(
                "Duplicate parameter '{}' in method '{}'",
                p.name, method
            )));
        }
        check_type_ref(&p.ty, defined_types, ns)?;
    }
    Ok(())
}

/// Validate a return type
fn check_return_type(
    ret: &ReturnType,
    method: &str,
    defined_types: &HashSet<&str>,
    ns: &str,
) -> LucellaResult<()> {
    match ret {
        ReturnType::Void => Ok(()),
        ReturnType::Unary(t) | ReturnType::Stream(t) | ReturnType::Optional(t) => {
            check_type_ref(t, defined_types, ns).map_err(|e| {
                LucellaError::InvalidSchema(format!(
                    "In return type of method '{}': {}",
                    method, e
                ))
            })
        }
    }
}

/// Recursively validate a type reference
fn check_type_ref(
    ty: &LucellaType,
    defined_types: &HashSet<&str>,
    ns: &str,
) -> LucellaResult<()> {
    match ty {
        // Scalars are always valid
        LucellaType::String
        | LucellaType::Int32
        | LucellaType::Int64
        | LucellaType::Float64
        | LucellaType::Bool
        | LucellaType::Bytes
        | LucellaType::Timestamp => Ok(()),

        // Recurse into generics
        LucellaType::List(inner) => check_type_ref(inner, defined_types, ns),
        LucellaType::Map(k, v) => {
            check_type_ref(k, defined_types, ns)?;
            check_type_ref(v, defined_types, ns)
        }

        // Named type must be defined in the namespace
        LucellaType::Named(name) => {
            if !defined_types.contains(name.as_str()) {
                Err(LucellaError::InvalidSchema(format!(
                    "Unknown type '{}' in namespace '{}' (is it defined?)",
                    name, ns
                )))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{lexer::tokenize, parser::parse};

    fn check_str(src: &str) -> LucellaResult<()> {
        let tokens = tokenize(src).unwrap();
        let schema = parse(tokens).unwrap();
        check(&schema)
    }

    fn assert_ok(src: &str) {
        assert!(check_str(src).is_ok(), "Expected OK for:\n{}", src);
    }

    fn assert_err_contains(src: &str, fragment: &str) {
        let err = check_str(src).unwrap_err().to_string();
        assert!(
            err.contains(fragment),
            "Expected error containing '{}', got: {}",
            fragment,
            err
        );
    }

    #[test]
    fn test_valid_schema() {
        assert_ok(r#"
namespace UserService {
  type User {
    id: string
    name: string
    age: int32
  }
  service UserSvc {
    getUser(id: string) -> User
    listUsers() -> stream User
  }
}
"#);
    }

    #[test]
    fn test_duplicate_type_name() {
        assert_err_contains(
            r#"namespace Ns { type Foo { id: string } type Foo { name: string } }"#,
            "Duplicate type name 'Foo'",
        );
    }

    #[test]
    fn test_duplicate_service_name() {
        assert_err_contains(
            r#"namespace Ns { 
                type T { id: string }
                service Svc { get() -> void } 
                service Svc { put() -> void } 
            }"#,
            "Duplicate service name 'Svc'",
        );
    }

    #[test]
    fn test_duplicate_field_name() {
        assert_err_contains(
            r#"namespace Ns { type T { id: string  id: int32 } }"#,
            "Duplicate field 'id'",
        );
    }

    #[test]
    fn test_duplicate_method_name() {
        assert_err_contains(
            r#"namespace Ns { 
                type T { id: string }
                service Svc { get() -> void  get() -> void } 
            }"#,
            "Duplicate method 'get'",
        );
    }

    #[test]
    fn test_duplicate_param_name() {
        assert_err_contains(
            r#"namespace Ns { service Svc { get(id: string, id: int32) -> void } }"#,
            "Duplicate parameter 'id'",
        );
    }

    #[test]
    fn test_unknown_type_reference() {
        assert_err_contains(
            r#"namespace Ns { service Svc { get() -> UnknownType } }"#,
            "Unknown type 'UnknownType'",
        );
    }

    #[test]
    fn test_unknown_type_in_field() {
        assert_err_contains(
            r#"namespace Ns { type T { ref: Ghost } }"#,
            "Unknown type 'Ghost'",
        );
    }

    #[test]
    fn test_empty_type_rejected() {
        assert_err_contains(
            r#"namespace Ns { type Empty {} }"#,
            "no fields",
        );
    }

    #[test]
    fn test_empty_service_rejected() {
        assert_err_contains(
            r#"namespace Ns { service EmptySvc {} }"#,
            "no methods",
        );
    }

    #[test]
    fn test_lowercase_type_name_rejected() {
        assert_err_contains(
            r#"namespace Ns { type user { id: string } }"#,
            "uppercase",
        );
    }

    #[test]
    fn test_uppercase_method_name_rejected() {
        assert_err_contains(
            r#"namespace Ns { service Svc { GetUser() -> void } }"#,
            "lowercase",
        );
    }

    #[test]
    fn test_duplicate_namespace_name() {
        assert_err_contains(
            r#"
namespace Ns { type T { id: string } service S { get() -> void } }
namespace Ns { type U { id: string } service S { get() -> void } }
"#,
            "Duplicate namespace name",
        );
    }

    #[test]
    fn test_named_type_in_list_resolved() {
        assert_ok(r#"
namespace Ns {
  type Tag { name: string }
  type Post { tags: list<Tag> }
  service Svc { get() -> Post }
}
"#);
    }

    #[test]
    fn test_named_type_in_map_resolved() {
        assert_ok(r#"
namespace Ns {
  type Config { key: string }
  type Settings { config: map<string, Config> }
  service Svc { get() -> Settings }
}
"#);
    }
}
