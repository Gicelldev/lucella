//! Lucella Schema Parser — converts token stream into an AST
//!
//! ## Grammar (simplified EBNF)
//! ```text
//! schema     := namespace*
//! namespace  := 'namespace' IDENT '{' (typedef | servicedef)* '}'
//! typedef    := 'type' IDENT '{' field* '}'
//! field      := IDENT ':' type '?'?
//! servicedef := 'service' IDENT '{' method* '}'
//! method     := IDENT '(' params? ')' '->' return_type
//! params     := param (',' param)*
//! param      := IDENT ':' type '?'?
//! return_type:= 'void' | 'stream' type | type '?'?
//! type       := scalar | 'list' '<' type '>' | 'map' '<' type ',' type '>' | IDENT
//! scalar     := 'string' | 'int32' | 'int64' | 'float64' | 'bool' | 'bytes' | 'timestamp'
//! ```

use crate::error::{LucellaError, LucellaResult};
use crate::schema::ast::*;
use crate::schema::lexer::{SpannedToken, Token};

/// Maximum nesting depth (prevents stack overflow on malicious input)
const MAX_NESTING: usize = 32;
/// Maximum number of namespaces in one schema
const MAX_NAMESPACES: usize = 256;
/// Maximum fields/methods per type/service
const MAX_MEMBERS: usize = 1024;
/// Maximum parameters per method
const MAX_PARAMS: usize = 64;

/// Parser state
struct Parser {
    tokens: Vec<SpannedToken>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<SpannedToken>) -> Self {
        Self { tokens, pos: 0, depth: 0 }
    }

    /// Return current token without consuming
    fn peek(&self) -> &Token {
        &self.tokens[self.pos].token
    }

    /// Return current position info for errors
    fn pos_info(&self) -> String {
        let st = &self.tokens[self.pos];
        format!("line {}, col {}", st.line, st.col)
    }

    /// Consume and return current token
    fn advance(&mut self) -> &Token {
        let tok = &self.tokens[self.pos].token;
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    /// Consume token if it matches, else error
    fn expect(&mut self, expected: &Token) -> LucellaResult<()> {
        if self.peek() == expected {
            self.advance();
            Ok(())
        } else {
            Err(LucellaError::InvalidSchema(format!(
                "Expected {:?} but got {:?} at {}",
                expected,
                self.peek(),
                self.pos_info()
            )))
        }
    }

    /// Consume an identifier token and return its name
    fn expect_ident(&mut self) -> LucellaResult<String> {
        match self.peek().clone() {
            Token::Identifier(name) => {
                self.advance();
                Ok(name)
            }
            other => Err(LucellaError::InvalidSchema(format!(
                "Expected identifier but got {:?} at {}",
                other,
                self.pos_info()
            ))),
        }
    }

    /// Enter a nested block (brace/angle) — checks depth limit
    fn enter_block(&mut self) -> LucellaResult<()> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return Err(LucellaError::InvalidSchema(format!(
                "Schema nesting too deep (max {}): at {}",
                MAX_NESTING,
                self.pos_info()
            )));
        }
        Ok(())
    }

    fn leave_block(&mut self) {
        if self.depth > 0 {
            self.depth -= 1;
        }
    }

    // ── Schema ──────────────────────────────────────────────────────────

    fn parse_schema(&mut self) -> LucellaResult<Schema> {
        let mut namespaces = Vec::new();

        while self.peek() != &Token::Eof {
            if namespaces.len() >= MAX_NAMESPACES {
                return Err(LucellaError::InvalidSchema(format!(
                    "Too many namespaces (max {})",
                    MAX_NAMESPACES
                )));
            }
            match self.peek().clone() {
                Token::Namespace => namespaces.push(self.parse_namespace()?),
                other => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Expected 'namespace' at top level, got {:?} at {}",
                        other,
                        self.pos_info()
                    )))
                }
            }
        }

        Ok(Schema { namespaces })
    }

    // ── Namespace ────────────────────────────────────────────────────────

    fn parse_namespace(&mut self) -> LucellaResult<Namespace> {
        self.expect(&Token::Namespace)?;
        let name = self.expect_ident()?;
        self.expect(&Token::LBrace)?;
        self.enter_block()?;

        let mut types = Vec::new();
        let mut services = Vec::new();

        loop {
            match self.peek().clone() {
                Token::RBrace => {
                    self.advance();
                    self.leave_block();
                    break;
                }
                Token::Type => types.push(self.parse_typedef()?),
                Token::Service => services.push(self.parse_service()?),
                Token::Eof => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Unexpected EOF inside namespace '{}' at {}",
                        name,
                        self.pos_info()
                    )))
                }
                other => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Expected 'type' or 'service' in namespace, got {:?} at {}",
                        other,
                        self.pos_info()
                    )))
                }
            }
        }

        Ok(Namespace { name, types, services })
    }

    // ── Type Definition ──────────────────────────────────────────────────

    fn parse_typedef(&mut self) -> LucellaResult<TypeDef> {
        self.expect(&Token::Type)?;
        let name = self.expect_ident()?;
        self.expect(&Token::LBrace)?;
        self.enter_block()?;

        let mut fields = Vec::new();

        loop {
            match self.peek().clone() {
                Token::RBrace => {
                    self.advance();
                    self.leave_block();
                    break;
                }
                Token::Eof => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Unexpected EOF inside type '{}' at {}",
                        name,
                        self.pos_info()
                    )))
                }
                Token::Identifier(_) => {
                    if fields.len() >= MAX_MEMBERS {
                        return Err(LucellaError::InvalidSchema(format!(
                            "Too many fields in type '{}' (max {})",
                            name, MAX_MEMBERS
                        )));
                    }
                    fields.push(self.parse_field()?);
                }
                other => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Expected field name in type '{}', got {:?} at {}",
                        name, other, self.pos_info()
                    )))
                }
            }
        }

        Ok(TypeDef { name, fields })
    }

    fn parse_field(&mut self) -> LucellaResult<Field> {
        let name = self.expect_ident()?;
        self.expect(&Token::Colon)?;
        let ty = self.parse_type()?;
        let optional = if self.peek() == &Token::Question {
            self.advance();
            true
        } else {
            false
        };
        Ok(Field { name, ty, optional })
    }

    // ── Service Definition ───────────────────────────────────────────────

    fn parse_service(&mut self) -> LucellaResult<ServiceDef> {
        self.expect(&Token::Service)?;
        let name = self.expect_ident()?;
        self.expect(&Token::LBrace)?;
        self.enter_block()?;

        let mut methods = Vec::new();

        loop {
            match self.peek().clone() {
                Token::RBrace => {
                    self.advance();
                    self.leave_block();
                    break;
                }
                Token::Eof => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Unexpected EOF inside service '{}' at {}",
                        name,
                        self.pos_info()
                    )))
                }
                Token::Identifier(_) => {
                    if methods.len() >= MAX_MEMBERS {
                        return Err(LucellaError::InvalidSchema(format!(
                            "Too many methods in service '{}' (max {})",
                            name, MAX_MEMBERS
                        )));
                    }
                    methods.push(self.parse_method()?);
                }
                other => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Expected method name in service '{}', got {:?} at {}",
                        name, other, self.pos_info()
                    )))
                }
            }
        }

        Ok(ServiceDef { name, methods })
    }

    fn parse_method(&mut self) -> LucellaResult<MethodDef> {
        let name = self.expect_ident()?;
        self.expect(&Token::LParen)?;
        self.enter_block()?;

        let mut params = Vec::new();

        loop {
            match self.peek().clone() {
                Token::RParen => {
                    self.advance();
                    self.leave_block();
                    break;
                }
                Token::Comma => {
                    self.advance();
                }
                Token::Eof => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Unexpected EOF in method params at {}",
                        self.pos_info()
                    )))
                }
                Token::Identifier(_) => {
                    if params.len() >= MAX_PARAMS {
                        return Err(LucellaError::InvalidSchema(format!(
                            "Too many params in method '{}' (max {})",
                            name, MAX_PARAMS
                        )));
                    }
                    params.push(self.parse_param()?);
                }
                other => {
                    return Err(LucellaError::InvalidSchema(format!(
                        "Expected param or ')' in method '{}', got {:?} at {}",
                        name, other, self.pos_info()
                    )))
                }
            }
        }

        self.expect(&Token::Arrow)?;
        let return_type = self.parse_return_type()?;

        Ok(MethodDef { name, params, return_type })
    }

    fn parse_param(&mut self) -> LucellaResult<Param> {
        let name = self.expect_ident()?;
        self.expect(&Token::Colon)?;
        let ty = self.parse_type()?;
        let optional = if self.peek() == &Token::Question {
            self.advance();
            true
        } else {
            false
        };
        Ok(Param { name, ty, optional })
    }

    fn parse_return_type(&mut self) -> LucellaResult<ReturnType> {
        match self.peek().clone() {
            Token::Void => {
                self.advance();
                Ok(ReturnType::Void)
            }
            Token::Stream => {
                self.advance();
                let ty = self.parse_type()?;
                Ok(ReturnType::Stream(ty))
            }
            _ => {
                let ty = self.parse_type()?;
                if self.peek() == &Token::Question {
                    self.advance();
                    Ok(ReturnType::Optional(ty))
                } else {
                    Ok(ReturnType::Unary(ty))
                }
            }
        }
    }

    // ── Type ─────────────────────────────────────────────────────────────

    fn parse_type(&mut self) -> LucellaResult<LucellaType> {
        match self.peek().clone() {
            Token::StringType    => { self.advance(); Ok(LucellaType::String) }
            Token::Int32Type     => { self.advance(); Ok(LucellaType::Int32) }
            Token::Int64Type     => { self.advance(); Ok(LucellaType::Int64) }
            Token::Float64Type   => { self.advance(); Ok(LucellaType::Float64) }
            Token::BoolType      => { self.advance(); Ok(LucellaType::Bool) }
            Token::BytesType     => { self.advance(); Ok(LucellaType::Bytes) }
            Token::TimestampType => { self.advance(); Ok(LucellaType::Timestamp) }

            Token::ListType => {
                self.advance();
                self.expect(&Token::LAngle)?;
                self.enter_block()?;
                let inner = self.parse_type()?;
                self.expect(&Token::RAngle)?;
                self.leave_block();
                Ok(LucellaType::List(Box::new(inner)))
            }

            Token::MapType => {
                self.advance();
                self.expect(&Token::LAngle)?;
                self.enter_block()?;
                let key = self.parse_type()?;
                self.expect(&Token::Comma)?;
                let val = self.parse_type()?;
                self.expect(&Token::RAngle)?;
                self.leave_block();
                Ok(LucellaType::Map(Box::new(key), Box::new(val)))
            }

            Token::Identifier(name) => {
                self.advance();
                Ok(LucellaType::Named(name))
            }

            other => Err(LucellaError::InvalidSchema(format!(
                "Expected a type, got {:?} at {}",
                other,
                self.pos_info()
            ))),
        }
    }
}

/// Parse a token stream into a `Schema` AST
pub fn parse(tokens: Vec<SpannedToken>) -> LucellaResult<Schema> {
    let mut parser = Parser::new(tokens);
    parser.parse_schema()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::lexer::tokenize;

    fn parse_str(src: &str) -> Schema {
        let tokens = tokenize(src).unwrap();
        parse(tokens).unwrap()
    }

    fn parse_err(src: &str) -> String {
        let tokens = tokenize(src).unwrap();
        parse(tokens).unwrap_err().to_string()
    }

    #[test]
    fn test_empty_schema() {
        let schema = parse_str("");
        assert!(schema.namespaces.is_empty());
    }

    #[test]
    fn test_empty_namespace() {
        let schema = parse_str("namespace Foo {}");
        assert_eq!(schema.namespaces.len(), 1);
        assert_eq!(schema.namespaces[0].name, "Foo");
    }

    #[test]
    fn test_simple_type() {
        let schema = parse_str(r#"
namespace Ns {
  type User {
    id: string
    age: int32
    active: bool
  }
}
"#);
        let ns = &schema.namespaces[0];
        let ty = &ns.types[0];
        assert_eq!(ty.name, "User");
        assert_eq!(ty.fields.len(), 3);
        assert_eq!(ty.fields[0].name, "id");
        assert_eq!(ty.fields[0].ty, LucellaType::String);
        assert_eq!(ty.fields[1].ty, LucellaType::Int32);
        assert_eq!(ty.fields[2].ty, LucellaType::Bool);
    }

    #[test]
    fn test_optional_field() {
        let schema = parse_str(r#"
namespace Ns {
  type Profile {
    bio: string?
  }
}
"#);
        let field = &schema.namespaces[0].types[0].fields[0];
        assert_eq!(field.name, "bio");
        assert!(field.optional);
    }

    #[test]
    fn test_list_field() {
        let schema = parse_str(r#"
namespace Ns {
  type Tag {
    items: list<string>
  }
}
"#);
        let field = &schema.namespaces[0].types[0].fields[0];
        assert_eq!(field.ty, LucellaType::List(Box::new(LucellaType::String)));
    }

    #[test]
    fn test_map_field() {
        let schema = parse_str(r#"
namespace Ns {
  type Config {
    values: map<string, int32>
  }
}
"#);
        let field = &schema.namespaces[0].types[0].fields[0];
        assert_eq!(
            field.ty,
            LucellaType::Map(
                Box::new(LucellaType::String),
                Box::new(LucellaType::Int32)
            )
        );
    }

    #[test]
    fn test_service_with_methods() {
        let schema = parse_str(r#"
namespace Ns {
  type User { id: string }

  service UserSvc {
    getUser(id: string) -> User
    listUsers() -> stream User
    deleteUser(id: string) -> void
    findUser(email: string) -> User?
  }
}
"#);
        let svc = &schema.namespaces[0].services[0];
        assert_eq!(svc.name, "UserSvc");
        assert_eq!(svc.methods.len(), 4);

        // getUser
        assert_eq!(svc.methods[0].name, "getUser");
        assert_eq!(svc.methods[0].params.len(), 1);
        assert!(matches!(svc.methods[0].return_type, ReturnType::Unary(_)));

        // listUsers — streaming
        assert!(matches!(svc.methods[1].return_type, ReturnType::Stream(_)));

        // deleteUser — void
        assert!(matches!(svc.methods[2].return_type, ReturnType::Void));

        // findUser — optional
        assert!(matches!(svc.methods[3].return_type, ReturnType::Optional(_)));
    }

    #[test]
    fn test_multiple_params() {
        let schema = parse_str(r#"
namespace Ns {
  service Svc {
    createUser(name: string, age: int32, active: bool) -> void
  }
}
"#);
        let method = &schema.namespaces[0].services[0].methods[0];
        assert_eq!(method.params.len(), 3);
    }

    #[test]
    fn test_named_type_reference() {
        let schema = parse_str(r#"
namespace Ns {
  type User { id: string }
  service Svc {
    get() -> User
  }
}
"#);
        let ret = &schema.namespaces[0].services[0].methods[0].return_type;
        assert_eq!(*ret, ReturnType::Unary(LucellaType::Named("User".to_string())));
    }

    #[test]
    fn test_unclosed_namespace_error() {
        let src = "namespace Foo {";
        let tokens = tokenize(src).unwrap();
        let result = parse(tokens);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("EOF"));
    }

    #[test]
    fn test_missing_arrow_error() {
        let src = "namespace Ns { service Svc { get() void } }";
        let tokens = tokenize(src).unwrap();
        let result = parse(tokens);
        assert!(result.is_err());
    }

    #[test]
    fn test_all_scalar_types_in_fields() {
        let schema = parse_str(r#"
namespace Ns {
  type AllTypes {
    a: string
    b: int32
    c: int64
    d: float64
    e: bool
    f: bytes
    g: timestamp
  }
}
"#);
        let fields = &schema.namespaces[0].types[0].fields;
        assert_eq!(fields[0].ty, LucellaType::String);
        assert_eq!(fields[1].ty, LucellaType::Int32);
        assert_eq!(fields[2].ty, LucellaType::Int64);
        assert_eq!(fields[3].ty, LucellaType::Float64);
        assert_eq!(fields[4].ty, LucellaType::Bool);
        assert_eq!(fields[5].ty, LucellaType::Bytes);
        assert_eq!(fields[6].ty, LucellaType::Timestamp);
    }
}
