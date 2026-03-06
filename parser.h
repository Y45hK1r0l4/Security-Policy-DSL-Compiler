#ifndef PARSER_H
#define PARSER_H

#include <stdlib.h>
#include "lexer.h"
#include "ast.h"

/* Forward declaration */
typedef struct ASTNode ASTNode;

/* Parser structure */
typedef struct Parser {
    Lexer *lexer;
    Token *current_token;
    int error_count;
} Parser;

/* ==== Parser lifecycle ==== */
Parser* parser_create(Lexer *lexer);
void parser_destroy(Parser *parser);

/* ==== Parsing ==== */
ASTNode* parser_parse(Parser *parser);

/* ==== Error handling ==== */
void parser_error(Parser *parser, const char *message);

#endif