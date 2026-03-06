#define _XOPEN_SOURCE 700

#include "parser.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

Parser* parser_create(Lexer *lexer) {
    Parser* parser = malloc(sizeof(Parser));
    parser->lexer = lexer;
    parser->current_token = lexer_next_token(lexer);
    parser->error_count = 0;
    return parser;
}

void parser_destroy(Parser* parser) {
    token_destroy(parser->current_token);
    free(parser);
}

void parser_error(Parser* parser, const char *message) {
    if (!parser || !parser->current_token) {
        fprintf(stderr, "Parse error: %s\n", message);
        return;
    }
    fprintf(stderr, "Parse error at line %d, column %d: %s\n",
            parser->current_token->line,
            parser->current_token->column,
            message);
    parser->error_count++;
}

static void parser_advance(Parser *parser) {
    if (!parser || !parser->current_token) return;
    token_destroy(parser->current_token);
    parser->current_token = lexer_next_token(parser->lexer);
}

static int parser_expect(Parser *parser, TokenType type) {
    if (parser->current_token->type == type) {
        parser_advance(parser);
        return 1;
    }
    char error_msg[256];
    snprintf(error_msg, sizeof(error_msg), "Expected token type %d, got %d",
             type, parser->current_token->type);
    parser_error(parser, error_msg);
    return 0;
}

static char** parse_string_list(Parser *parser, int *count) {
    char **list = malloc(sizeof(char*) * 32);
    int i = 0;
    
    if (parser->current_token->type == TOKEN_IDENTIFIER ||
        parser->current_token->type == TOKEN_STRING) {
        list[i++] = strdup(parser->current_token->value);
        parser_advance(parser);
        
        while (parser->current_token->type == TOKEN_COMMA) {
            parser_advance(parser);
            if (parser->current_token->type == TOKEN_IDENTIFIER ||
                parser->current_token->type == TOKEN_STRING) {
                list[i++] = strdup(parser->current_token->value);
                parser_advance(parser);
            }
        }
    }
    
    *count = i;
    return list;
}

// Parse access control rule: allow/deny user:X on resource:Y with action:Z
static ASTNode* parse_access_rule(Parser *parser) {
    RuleAction action = (parser->current_token->type == TOKEN_ALLOW) ? 
                        RULE_ALLOW : RULE_DENY;
    parser_advance(parser);
    
    AccessRule *rule = access_rule_create(action);
    
    // Parse user or role
    while (parser->current_token->type != TOKEN_ON && 
           parser->current_token->type != TOKEN_EOF) {
        
        if (parser->current_token->type == TOKEN_USER) {
            parser_advance(parser);
            parser_expect(parser, TOKEN_COLON);
            if (parser->current_token->type == TOKEN_IDENTIFIER) {
                rule->user = strdup(parser->current_token->value);
                parser_advance(parser);
            }
        } else if (parser->current_token->type == TOKEN_ROLE) {
            parser_advance(parser);
            parser_expect(parser, TOKEN_COLON);
            if (parser->current_token->type == TOKEN_IDENTIFIER) {
                rule->role = strdup(parser->current_token->value);
                parser_advance(parser);
            }
        } else {
            parser_advance(parser);
        }
    }
    
    
    // Parse resource
    if (parser->current_token->type == TOKEN_ON) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_RESOURCE) {
            parser_advance(parser);
            parser_expect(parser, TOKEN_COLON);
            if (parser->current_token->type == TOKEN_IDENTIFIER ||
                parser->current_token->type == TOKEN_STRING) {
                rule->resource = strdup(parser->current_token->value);
                parser_advance(parser);
            }
        }
    }
    
    
    // Parse actions
    if (parser->current_token->type == TOKEN_WITH) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_ACTION) {
            parser_advance(parser);
            parser_expect(parser, TOKEN_COLON);
            rule->actions = parse_string_list(parser, &rule->action_count);
        }
    }
    
    return ast_create_node(AST_ACCESS_RULE, rule);
}

// Parse firewall rule: accept/drop from IP to IP port X protocol Y
static ASTNode* parse_firewall_rule(Parser *parser) {
    RuleAction action = (parser->current_token->type == TOKEN_ACCEPT) ?
                        RULE_ACCEPT : RULE_DROP;
    parser_advance(parser);
    
    FirewallRule *rule = firewall_rule_create(action);
    
    // Parse source
    if (parser->current_token->type == TOKEN_FROM) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_IP_ADDRESS ||
            parser->current_token->type == TOKEN_IDENTIFIER) {
            rule->source_ip = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    // Parse destination
    if (parser->current_token->type == TOKEN_TO) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_IP_ADDRESS ||
            parser->current_token->type == TOKEN_IDENTIFIER) {
            rule->dest_ip = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    // Parse port
    if (parser->current_token->type == TOKEN_PORT) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_NUMBER) {
            rule->dest_port = atoi(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    // Parse protocol
    if (parser->current_token->type == TOKEN_PROTOCOL) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_IDENTIFIER) {
            rule->protocol = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    return ast_create_node(AST_FIREWALL_RULE, rule);
}

// Parse validation rule: validate input X type Y range [min,max] pattern "regex"
static ASTNode* parse_validation_rule(Parser *parser) {
    parser_advance(parser); // consume 'validate'
    
    ValidationRule *rule = validation_rule_create();
    
    if (parser->current_token->type == TOKEN_INPUT) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_IDENTIFIER) {
            rule->input_name = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    if (parser->current_token->type == TOKEN_TYPE) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_IDENTIFIER) {
            rule->data_type = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    if (parser->current_token->type == TOKEN_RANGE) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_NUMBER) {
            rule->min_value = atoi(parser->current_token->value);
            parser_advance(parser);
        }
        if (parser->current_token->type == TOKEN_COMMA) {
            parser_advance(parser);
            if (parser->current_token->type == TOKEN_NUMBER) {
                rule->max_value = atoi(parser->current_token->value);
                parser_advance(parser);
            }
        }
    }
    
    if (parser->current_token->type == TOKEN_PATTERN) {
        parser_advance(parser);
        if (parser->current_token->type == TOKEN_STRING) {
            rule->pattern = strdup(parser->current_token->value);
            parser_advance(parser);
        }
    }
    
    if (parser->current_token->type == TOKEN_SANITIZE) {
        rule->sanitize = 1;
        parser_advance(parser);
    }
    
    return ast_create_node(AST_VALIDATION_RULE, rule);
}

// Parse auth rule: auth require X,Y chain Z
static ASTNode* parse_auth_rule(Parser *parser) {
    parser_advance(parser); // consume 'auth'
    
    AuthRule *rule = auth_rule_create();
    
    if (parser->current_token->type == TOKEN_IDENTIFIER) {
        rule->method = strdup(parser->current_token->value);
        parser_advance(parser);
    }
    
    if (parser->current_token->type == TOKEN_REQUIRE) {
        parser_advance(parser);
        rule->requirements = parse_string_list(parser, &rule->requirement_count);
    }
    
    if (parser->current_token->type == TOKEN_CHAIN) {
        parser_advance(parser);
        rule->chain = parse_string_list(parser, &rule->chain_count);
    }
    
    return ast_create_node(AST_AUTH_RULE, rule);
}

// Parse policy block
static ASTNode* parse_policy(Parser *parser) {
    parser_expect(parser, TOKEN_POLICY);
    
    char *policy_name = NULL;
    if (parser->current_token->type == TOKEN_IDENTIFIER) {
        policy_name = strdup(parser->current_token->value);
        parser_advance(parser);
    } else {
        policy_name = strdup("unnamed");
    }
    
    Policy *policy = policy_create(policy_name);
    free(policy_name);
    
    parser_expect(parser, TOKEN_LBRACE);
    
    // Parse rules
    while (parser->current_token->type != TOKEN_RBRACE &&
           parser->current_token->type != TOKEN_EOF) {
        
        ASTNode *rule = NULL;
        
        switch (parser->current_token->type) {
            case TOKEN_ALLOW:
            case TOKEN_DENY:
                rule = parse_access_rule(parser);
                break;
            case TOKEN_ACCEPT:
            case TOKEN_DROP:
                rule = parse_firewall_rule(parser);
                break;
            case TOKEN_VALIDATE:
                rule = parse_validation_rule(parser);
                break;
            case TOKEN_AUTH:
                rule = parse_auth_rule(parser);
                break;
            default:
                parser_error(parser, "Unexpected token in policy");
                parser_advance(parser);
                continue;
        }
        
        if (rule) {
            if (!policy->rules) {
                policy->rules = rule;
            } else {
                ASTNode *last = policy->rules;
                while (last->next) last = last->next;
                last->next = rule;
            }
        }
    }
    
    parser_expect(parser, TOKEN_RBRACE);
    
    return ast_create_node(AST_POLICY, policy);
}

ASTNode* parser_parse(Parser *parser) {
    if (!parser || !parser->current_token) {
        fprintf(stderr, "Parser error: invalid parser state\n");
        return NULL;
    }
    
    ASTNode *root = NULL;
    ASTNode *last = NULL;
    
    while (parser->current_token && parser->current_token->type != TOKEN_EOF) {
        ASTNode *policy = parse_policy(parser);
        
        if (!policy) break;
        
        if (!root) {
            root = policy;
            last = policy;
        } else {
            last->next = policy;
            last = policy;
        }
        
        if (parser->error_count > 0) break;
    }
    
    return root;
}
