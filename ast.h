#ifndef AST_H
#define AST_H

#include <stdlib.h>

/* =========================
 * Forward declarations
 * ========================= */

typedef struct ASTNode ASTNode;

/* =========================
 * Enums
 * ========================= */

typedef enum {
    AST_POLICY,
    AST_ACCESS_RULE,
    AST_FIREWALL_RULE,
    AST_VALIDATION_RULE,
    AST_AUTH_RULE
} ASTNodeType;

typedef enum {
    RULE_ALLOW,
    RULE_DENY,
    RULE_ACCEPT,
    RULE_DROP
} RuleAction;

/* =========================
 * Rule structures
 * ========================= */

typedef struct {
    char *user;
    char *role;
    char *resource;
    char **actions;
    int action_count;
    char *condition;
    RuleAction action;
} AccessRule;

typedef struct {
    char *source_ip;
    char *dest_ip;
    int dest_port;
    char *protocol;
    RuleAction action;
} FirewallRule;

typedef struct {
    char *input_name;
    char *data_type;
    int min_value;
    int max_value;
    char *pattern;
    int sanitize;
} ValidationRule;

typedef struct {
    char *method;
    char **requirements;
    int requirement_count;
    char **chain;
    int chain_count;
} AuthRule;

typedef struct {
    char *name;
    ASTNode *rules;   /* linked list of rule ASTNodes */
} Policy;

/* =========================
 * AST Node
 * ========================= */

struct ASTNode {
    ASTNodeType type;
    void *data;
    ASTNode *children;  /* first child */
    ASTNode *next;      /* next sibling */
};

/* =========================
 * AST API
 * ========================= */

ASTNode* ast_create_node(ASTNodeType type, void *data);
void ast_destroy_node(ASTNode *node);
void ast_add_child(ASTNode *parent, ASTNode *child);
void ast_print(ASTNode *node, int indent);

/* =========================
 * Rule / Policy constructors
 * ========================= */

AccessRule* access_rule_create(RuleAction action);
FirewallRule* firewall_rule_create(RuleAction action);
ValidationRule* validation_rule_create(void);
AuthRule* auth_rule_create(void);
Policy* policy_create(const char *name);

#endif /* AST_H */
