#ifndef LEXER_H
#define LEXER_H

#include <stddef.h>

/* ================= TOKEN TYPES ================= */

typedef enum {
    TOKEN_POLICY,
    TOKEN_ALLOW,
    TOKEN_DENY,
    TOKEN_ROLE,
    TOKEN_USER,
    TOKEN_RESOURCE,
    TOKEN_ACTION,
    TOKEN_ON,
    TOKEN_WITH,
    TOKEN_IF,
    TOKEN_FIREWALL,
    TOKEN_RULE,
    TOKEN_FROM,
    TOKEN_TO,
    TOKEN_PORT,
    TOKEN_PROTOCOL,
    TOKEN_VALIDATE,
    TOKEN_SANITIZE,
    TOKEN_INPUT,
    TOKEN_TYPE,
    TOKEN_RANGE,
    TOKEN_PATTERN,
    TOKEN_AUTH,
    TOKEN_REQUIRE,
    TOKEN_CHAIN,
    TOKEN_ACCEPT,
    TOKEN_DROP,
    TOKEN_AND,
    TOKEN_OR,
    TOKEN_NOT,

    TOKEN_IDENTIFIER,
    TOKEN_STRING,
    TOKEN_NUMBER,
    TOKEN_IP_ADDRESS,

    TOKEN_COLON,
    TOKEN_COMMA,
    TOKEN_SEMICOLON,
    TOKEN_LBRACE,
    TOKEN_RBRACE,
    TOKEN_LPAREN,
    TOKEN_RPAREN,
    TOKEN_DOT,
    TOKEN_STAR,
    TOKEN_DASH,

    TOKEN_EOF,
    TOKEN_ERROR
} TokenType;

/* ================= TOKEN STRUCT ================= */

typedef struct {
    TokenType type;
    char *value;
    int line;
    int column;
} Token;

/* ================= LEXER STRUCT ================= */

typedef struct {
    const char *input;
    size_t position;
    size_t length;
    int line;
    int column;
} Lexer;

/* ================= PUBLIC API ================= */

Lexer* lexer_create(const char *input);
void lexer_destroy(Lexer *lexer);

Token* lexer_next_token(Lexer *lexer);
void token_destroy(Token *token);

const char* token_type_to_string(TokenType type);

#endif /* LEXER_H */
