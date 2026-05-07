//! Lucella Schema Lexer — tokenizes `.lucella` source into a token stream
//!
//! ## Supported tokens
//! - Keywords: `namespace`, `type`, `service`, `stream`, `void`
//! - Scalar types: `string`, `int32`, `int64`, `float64`, `bool`, `bytes`, `timestamp`
//! - Generic types: `list`, `map`
//! - Identifiers: any `[a-zA-Z][a-zA-Z0-9_]*`
//! - Punctuation: `{`, `}`, `(`, `)`, `<`, `>`, `:`, `,`, `->`, `?`
//! - Comments: `//` to end of line (skipped)
//! - Whitespace: skipped
//!
//! ## Security
//! - Input length bounded (max 1MB schema file)
//! - No recursive tokenization
//! - All characters validated before token creation

use crate::error::{LucellaError, LucellaResult};

/// Maximum schema source size: 1MB
const MAX_SOURCE_LEN: usize = 1024 * 1024;

/// A token produced by the lexer
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // ── Keywords ─────────────────────────────────────────
    /// `namespace`
    Namespace,
    /// `type`
    Type,
    /// `service`
    Service,
    /// `stream`
    Stream,
    /// `void`
    Void,

    // ── Scalar Types ─────────────────────────────────────
    StringType,
    Int32Type,
    Int64Type,
    Float64Type,
    BoolType,
    BytesType,
    TimestampType,

    // ── Generic Type Keywords ─────────────────────────────
    ListType,
    MapType,

    // ── Literals & Identifiers ────────────────────────────
    /// Any identifier not matching a keyword
    Identifier(String),

    // ── Punctuation ───────────────────────────────────────
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `<`
    LAngle,
    /// `>`
    RAngle,
    /// `:`
    Colon,
    /// `,`
    Comma,
    /// `->`
    Arrow,
    /// `?`
    Question,

    // ── Special ───────────────────────────────────────────
    /// End of file
    Eof,
}

/// A token with its source position (for error messages)
#[derive(Debug, Clone, PartialEq)]
pub struct SpannedToken {
    pub token: Token,
    pub line: usize,
    pub col: usize,
}

impl SpannedToken {
    fn new(token: Token, line: usize, col: usize) -> Self {
        Self { token, line, col }
    }
}

/// Tokenize a `.lucella` source string into a list of tokens
///
/// # Errors
/// - `InvalidSchema` if source is too large
/// - `InvalidSchema` if unexpected character is encountered
pub fn tokenize(source: &str) -> LucellaResult<Vec<SpannedToken>> {
    // Security: bound input size
    if source.len() > MAX_SOURCE_LEN {
        return Err(LucellaError::InvalidSchema(format!(
            "Schema too large: {} bytes (max {} bytes)",
            source.len(),
            MAX_SOURCE_LEN
        )));
    }

    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    let mut col = 1usize;

    while i < chars.len() {
        let c = chars[i];

        // Track position
        let tok_line = line;
        let tok_col = col;

        match c {
            // Skip whitespace
            ' ' | '\t' | '\r' => {
                i += 1;
                col += 1;
            }
            '\n' => {
                i += 1;
                line += 1;
                col = 1;
            }

            // Line comments: skip to end of line
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }

            // Punctuation
            '{' => { tokens.push(SpannedToken::new(Token::LBrace, tok_line, tok_col)); i += 1; col += 1; }
            '}' => { tokens.push(SpannedToken::new(Token::RBrace, tok_line, tok_col)); i += 1; col += 1; }
            '(' => { tokens.push(SpannedToken::new(Token::LParen, tok_line, tok_col)); i += 1; col += 1; }
            ')' => { tokens.push(SpannedToken::new(Token::RParen, tok_line, tok_col)); i += 1; col += 1; }
            '<' => { tokens.push(SpannedToken::new(Token::LAngle, tok_line, tok_col)); i += 1; col += 1; }
            '>' => { tokens.push(SpannedToken::new(Token::RAngle, tok_line, tok_col)); i += 1; col += 1; }
            ':' => { tokens.push(SpannedToken::new(Token::Colon, tok_line, tok_col)); i += 1; col += 1; }
            ',' => { tokens.push(SpannedToken::new(Token::Comma, tok_line, tok_col)); i += 1; col += 1; }
            '?' => { tokens.push(SpannedToken::new(Token::Question, tok_line, tok_col)); i += 1; col += 1; }

            // Arrow: `->`
            '-' if chars.get(i + 1) == Some(&'>') => {
                tokens.push(SpannedToken::new(Token::Arrow, tok_line, tok_col));
                i += 2;
                col += 2;
            }

            // Identifiers and keywords
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                    col += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let token = keyword_or_ident(word);
                tokens.push(SpannedToken::new(token, tok_line, tok_col));
            }

            // Unknown character
            other => {
                return Err(LucellaError::InvalidSchema(format!(
                    "Unexpected character '{}' at line {}, col {}",
                    other, line, col
                )));
            }
        }
    }

    tokens.push(SpannedToken::new(Token::Eof, line, col));
    Ok(tokens)
}

/// Map a word to a keyword token, or Identifier if not a keyword
fn keyword_or_ident(word: String) -> Token {
    match word.as_str() {
        "namespace"  => Token::Namespace,
        "type"       => Token::Type,
        "service"    => Token::Service,
        "stream"     => Token::Stream,
        "void"       => Token::Void,
        "string"     => Token::StringType,
        "int32"      => Token::Int32Type,
        "int64"      => Token::Int64Type,
        "float64"    => Token::Float64Type,
        "bool"       => Token::BoolType,
        "bytes"      => Token::BytesType,
        "timestamp"  => Token::TimestampType,
        "list"       => Token::ListType,
        "map"        => Token::MapType,
        _            => Token::Identifier(word),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(src: &str) -> Vec<Token> {
        tokenize(src)
            .unwrap()
            .into_iter()
            .map(|st| st.token)
            .collect()
    }

    #[test]
    fn test_empty_source() {
        let toks = tokens("");
        assert_eq!(toks, vec![Token::Eof]);
    }

    #[test]
    fn test_keywords() {
        let toks = tokens("namespace type service stream void");
        assert_eq!(
            toks,
            vec![
                Token::Namespace,
                Token::Type,
                Token::Service,
                Token::Stream,
                Token::Void,
                Token::Eof,
            ]
        );
    }

    #[test]
    fn test_scalar_types() {
        let toks = tokens("string int32 int64 float64 bool bytes timestamp");
        assert_eq!(
            toks,
            vec![
                Token::StringType,
                Token::Int32Type,
                Token::Int64Type,
                Token::Float64Type,
                Token::BoolType,
                Token::BytesType,
                Token::TimestampType,
                Token::Eof,
            ]
        );
    }

    #[test]
    fn test_generic_type_keywords() {
        let toks = tokens("list map");
        assert_eq!(toks, vec![Token::ListType, Token::MapType, Token::Eof]);
    }

    #[test]
    fn test_punctuation() {
        let toks = tokens("{ } ( ) < > : , -> ?");
        assert_eq!(
            toks,
            vec![
                Token::LBrace, Token::RBrace,
                Token::LParen, Token::RParen,
                Token::LAngle, Token::RAngle,
                Token::Colon,  Token::Comma,
                Token::Arrow,  Token::Question,
                Token::Eof,
            ]
        );
    }

    #[test]
    fn test_identifier() {
        let toks = tokens("MyType getUserById");
        assert_eq!(
            toks,
            vec![
                Token::Identifier("MyType".to_string()),
                Token::Identifier("getUserById".to_string()),
                Token::Eof,
            ]
        );
    }

    #[test]
    fn test_comment_skipped() {
        let toks = tokens("// this is a comment\nstring");
        assert_eq!(toks, vec![Token::StringType, Token::Eof]);
    }

    #[test]
    fn test_multiline_comments_skipped() {
        let toks = tokens("string // comment\nint32 // another\nbool");
        assert_eq!(
            toks,
            vec![Token::StringType, Token::Int32Type, Token::BoolType, Token::Eof]
        );
    }

    #[test]
    fn test_unknown_character_error() {
        let result = tokenize("@invalid");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("Unexpected character"));
        assert!(msg.contains("@"));
    }

    #[test]
    fn test_source_too_large_rejected() {
        let huge = "a".repeat(MAX_SOURCE_LEN + 1);
        let result = tokenize(&huge);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("too large"));
    }

    #[test]
    fn test_line_tracking() {
        let toks = tokenize("string\nint32\nbool").unwrap();
        assert_eq!(toks[0].line, 1);
        assert_eq!(toks[1].line, 2);
        assert_eq!(toks[2].line, 3);
    }

    #[test]
    fn test_full_schema_snippet() {
        let src = r#"
namespace UserService {
  type User {
    id: string
    age: int32
  }
}
"#;
        let toks = tokens(src);
        // Should not error and should end with Eof
        assert_eq!(toks.last(), Some(&Token::Eof));
        assert!(toks.contains(&Token::Namespace));
        assert!(toks.contains(&Token::Type));
        assert!(toks.contains(&Token::LBrace));
        assert!(toks.contains(&Token::Colon));
    }
}
