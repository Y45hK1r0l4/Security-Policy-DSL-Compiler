#define _XOPEN_SOURCE 700

#include "ast.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

ASTNode* ast_create_node(ASTNodeType type, void *data) {
    ASTNode *node = malloc(sizeof(ASTNode));
    node->type = type;
    node->data = data;
    node->next = NULL;
    node->children = NULL;
    return node;
}

void ast_destroy_node(ASTNode *node) {
    if (!node) return;
    
    // Free children
    ASTNode *child = node->children;
    while (child) {
        ASTNode *next = child->next;
        ast_destroy_node(child);
        child = next;
    }
    
    // Free data based on type
    if (node->data) {
        switch (node->type) {
            case AST_POLICY: {
                Policy *p = (Policy*)node->data;
                free(p->name);
                ast_destroy_node(p->rules);
                free(p);
                break;
            }
            case AST_ACCESS_RULE: {
                AccessRule *r = (AccessRule*)node->data;
                free(r->user);
                free(r->role);
                free(r->resource);
                for (int i = 0; i < r->action_count; i++) {
                    free(r->actions[i]);
                }
                free(r->actions);
                free(r->condition);
                free(r);
                break;
            }
            case AST_FIREWALL_RULE: {
                FirewallRule *r = (FirewallRule*)node->data;
                free(r->source_ip);
                free(r->dest_ip);
                free(r->protocol);
                free(r);
                break;
            }
            case AST_VALIDATION_RULE: {
                ValidationRule *r = (ValidationRule*)node->data;
                free(r->input_name);
                free(r->data_type);
                free(r->pattern);
                free(r);
                break;
            }
            case AST_AUTH_RULE: {
                AuthRule *r = (AuthRule*)node->data;
                free(r->method);
                for (int i = 0; i < r->requirement_count; i++) {
                    free(r->requirements[i]);
                }
                free(r->requirements);
                for (int i = 0; i < r->chain_count; i++) {
                    free(r->chain[i]);
                }
                free(r->chain);
                free(r);
                break;
            }
            default:
                free(node->data);
                break;
        }
    }
    
    free(node);
}

void ast_add_child(ASTNode *parent, ASTNode *child) {
    if (!parent || !child) return;
    
    if (!parent->children) {
        parent->children = child;
    } else {
        ASTNode *last = parent->children;
        while (last->next) {
            last = last->next;
        }
        last->next = child;
    }
}

void ast_print(ASTNode *node, int indent) {
    if (!node) {
        for (int i = 0; i < indent; i++) printf("  ");
        printf("(NULL)\n");
        return;
    }
    
    for (int i = 0; i < indent; i++) printf("  ");
    
    switch (node->type) {
        case AST_POLICY: {
            Policy *p = (Policy*)node->data;
            printf("Policy: %s\n", p ? p->name : "NULL");
            if (p && p->rules) {
                ASTNode *r = p->rules;
                while (r) {
                    ast_print(r, indent + 1);
                    r = r->next;
                }
            } else {
                for (int i = 0; i < indent + 1; i++) printf("  ");
                printf("(no rules)\n");
            }
            break;
        }
        case AST_ACCESS_RULE: {
            AccessRule *ar = (AccessRule*)node->data;
            printf("AccessRule: %s", ar->action == RULE_ALLOW ? "ALLOW" : "DENY");
            if (ar->user) printf(" user=%s", ar->user);
            if (ar->resource) printf(" resource=%s", ar->resource);
            printf("\n");
            break;
        }
        case AST_FIREWALL_RULE:
            printf("FirewallRule: %s\n",
                   ((FirewallRule*)node->data)->action == RULE_ACCEPT ? "ACCEPT" : "DROP");
            break;
        case AST_VALIDATION_RULE:
            printf("ValidationRule: %s\n", ((ValidationRule*)node->data)->input_name);
            break;
        case AST_AUTH_RULE:
            printf("AuthRule: %s\n", ((AuthRule*)node->data)->method);
            break;
        default:
            printf("Node type: %d\n", node->type);
    }
    
    // Print children
    ASTNode *child = node->children;
    while (child) {
        ast_print(child, indent + 1);
        child = child->next;
    }
}

AccessRule* access_rule_create(RuleAction action) {
    AccessRule *rule = calloc(1, sizeof(AccessRule));
    rule->action = action;
    return rule;
}

FirewallRule* firewall_rule_create(RuleAction action) {
    FirewallRule *rule = calloc(1, sizeof(FirewallRule));
    rule->action = action;
    return rule;
}

ValidationRule* validation_rule_create(void) {
    ValidationRule *rule = calloc(1, sizeof(ValidationRule));
    return rule;
}

AuthRule* auth_rule_create(void) {
    AuthRule *rule = calloc(1, sizeof(AuthRule));
    return rule;
}

Policy* policy_create(const char *name) {
    Policy *policy = malloc(sizeof(Policy));
    policy->name = strdup(name);
    policy->rules = NULL;
    return policy;
}
