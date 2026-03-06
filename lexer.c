#define _XOPEN_SOURCE 700

#include "lexer.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static const struct {
    const char *keyword;
    TokenType type;
} keywords[] = {
    {"policy", TOKEN_POLICY},
    {"allow", TOKEN_ALLOW},
    {"deny", TOKEN_DENY},
    {"role", TOKEN_ROLE},
    {"user", TOKEN_USER},
    {"resource", TOKEN_RESOURCE},
    {"action", TOKEN_ACTION},
    {"on", TOKEN_ON},
    {"with", TOKEN_WITH},
    {"if", TOKEN_IF},
    {"firewall", TOKEN_FIREWALL},
    {"rule", TOKEN_RULE},
    {"from", TOKEN_FROM},
    {"to", TOKEN_TO},
    {"port", TOKEN_PORT},
    {"protocol", TOKEN_PROTOCOL},
    {"validate", TOKEN_VALIDATE},
    {"sanitize", TOKEN_SANITIZE},
    {"input", TOKEN_INPUT},
    {"type", TOKEN_TYPE},
    {"range", TOKEN_RANGE},
    {"pattern", TOKEN_PATTERN},
    {"auth", TOKEN_AUTH},
    {"require", TOKEN_REQUIRE},
    {"chain", TOKEN_CHAIN},
    {"accept", TOKEN_ACCEPT},
    {"drop", TOKEN_DROP},
    {"and", TOKEN_AND},
    {"or", TOKEN_OR},
    {"not", TOKEN_NOT},
    {NULL, TOKEN_ERROR}
};

Lexer* lexer_create(const char *input) {
    Lexer *lexer = malloc(sizeof(Lexer));
    lexer->input = input;
    lexer->position = 0;
    lexer->length = strlen(input);
    lexer->line = 1;
    lexer->column = 1;
    return lexer;
}

void lexer_destroy(Lexer *lexer) {
    free(lexer);
}

void token_destroy(Token *token) {
    if (token) {
        free(token->value);
        free(token);
    }
}

static char lexer_peek(Lexer *lexer) {
    if (lexer->position >= lexer->length) return '\0';
    return lexer->input[lexer->position];
}

static char lexer_advance(Lexer *lexer) {
    if (lexer->position >= lexer->length) return '\0';
    char c = lexer->input[lexer->position++];
    if (c == '\n') {
        lexer->line++;
        lexer->column = 1;
    } else {
        lexer->column++;
    }
    return c;
}

static void lexer_skip_whitespace(Lexer *lexer) {
    while (isspace(lexer_peek(lexer))) {
        lexer_advance(lexer);
    }
}

static void lexer_skip_comment(Lexer *lexer) {
    if (lexer->position < lexer->length && lexer->input[lexer->position] == '#') {
        while (lexer_peek(lexer) != '\n' && lexer_peek(lexer) != '\0') {
            lexer_advance(lexer);
        }
    }
}

static Token* token_create(TokenType type, const char *value, int line, int column) {
    Token *token = malloc(sizeof(Token));
    token->type = type;
    token->value = value ? strdup(value) : NULL;
    token->line = line;
    token->column = column;
    return token;
}

static int is_ip_char(char c) {
    return isdigit(c) || c == '.' || c == ':';
}

static Token* lexer_read_string(Lexer *lexer, int line, int column) {
    char buffer[1024];
    int i = 0;
    
    lexer_advance(lexer); // skip opening quote
    
    while (lexer_peek(lexer) != '"' && lexer_peek(lexer) != '\0' && i < 1023) {
        buffer[i++] = lexer_advance(lexer);
    }
    
    if (lexer_peek(lexer) == '"') {
        lexer_advance(lexer);
    }
    
    buffer[i] = '\0';
    return token_create(TOKEN_STRING, buffer, line, column);
}

static Token* lexer_read_number_or_ip(Lexer *lexer, int line, int column) {
    char buffer[256];
    int i = 0;
    int dots = 0;
    int colons = 0;
    
    while ((isdigit(lexer_peek(lexer)) || lexer_peek(lexer) == '.' || 
            lexer_peek(lexer) == ':') && i < 255) {
        char c = lexer_peek(lexer);
        if (c == '.') dots++;
        if (c == ':') colons++;
        buffer[i++] = lexer_advance(lexer);
    }
    
    buffer[i] = '\0';
    
    // Simple heuristic: if it has dots or colons, it's likely an IP
    if (dots > 0 || colons > 0) {
        return token_create(TOKEN_IP_ADDRESS, buffer, line, column);
    }
    
    return token_create(TOKEN_NUMBER, buffer, line, column);
}

static Token* lexer_read_identifier(Lexer *lexer, int line, int column) {
    char buffer[256];
    int i = 0;
    
    // Allow paths: alphanumeric, underscore, dash, slash, star, dot
    while ((isalnum(lexer_peek(lexer)) || lexer_peek(lexer) == '_' || 
            lexer_peek(lexer) == '-' || lexer_peek(lexer) == '/' ||
            lexer_peek(lexer) == '*' || lexer_peek(lexer) == '.') && i < 255) {
        buffer[i++] = lexer_advance(lexer);
    }
    
    buffer[i] = '\0';
    
    // Check if it's a keyword
    for (int j = 0; keywords[j].keyword != NULL; j++) {
        if (strcmp(buffer, keywords[j].keyword) == 0) {
            return token_create(keywords[j].type, buffer, line, column);
        }
    }
    
    return token_create(TOKEN_IDENTIFIER, buffer, line, column);
}

Token* lexer_next_token(Lexer *lexer) {
    lexer_skip_whitespace(lexer);
    lexer_skip_comment(lexer);
    lexer_skip_whitespace(lexer);
    
    if (lexer->position >= lexer->length) {
        return token_create(TOKEN_EOF, NULL, lexer->line, lexer->column);
    }
    
    int line = lexer->line;
    int column = lexer->column;
    char c = lexer_peek(lexer);
    
    // String literals
    if (c == '"') {
        return lexer_read_string(lexer, line, column);
    }
    
    // Numbers and IP addresses
    if (isdigit(c)) {
        return lexer_read_number_or_ip(lexer, line, column);
    }
    
    // Paths starting with /
    if (c == '/') {
        return lexer_read_identifier(lexer, line, column);
    }
    
    // Identifiers and keywords
    if (isalpha(c) || c == '_') {
        return lexer_read_identifier(lexer, line, column);
    }
    
    // Single character tokens
    lexer_advance(lexer);
    switch (c) {
        case ':': return token_create(TOKEN_COLON, ":", line, column);
        case ',': return token_create(TOKEN_COMMA, ",", line, column);
        case ';': return token_create(TOKEN_SEMICOLON, ";", line, column);
        case '{': return token_create(TOKEN_LBRACE, "{", line, column);
        case '}': return token_create(TOKEN_RBRACE, "}", line, column);
        case '(': return token_create(TOKEN_LPAREN, "(", line, column);
        case ')': return token_create(TOKEN_RPAREN, ")", line, column);
        case '.': return token_create(TOKEN_DOT, ".", line, column);
        case '*': return token_create(TOKEN_STAR, "*", line, column);
        case '-': return token_create(TOKEN_DASH, "-", line, column);
        default:
            return token_create(TOKEN_ERROR, NULL, line, column);
    }
}

const char* token_type_to_string(TokenType type) {
    switch (type) {
        case TOKEN_POLICY: return "POLICY";
        case TOKEN_ALLOW: return "ALLOW";
        case TOKEN_DENY: return "DENY";
        case TOKEN_IDENTIFIER: return "IDENTIFIER";
        case TOKEN_STRING: return "STRING";
        case TOKEN_NUMBER: return "NUMBER";
        case TOKEN_IP_ADDRESS: return "IP_ADDRESS";
        case TOKEN_EOF: return "EOF";
        default: return "UNKNOWN";
    }
}
