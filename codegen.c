#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "ast.h"
#include "codegen.h"

CodeGenerator* codegen_create(const char *output_file) {
    CodeGenerator *gen = malloc(sizeof(CodeGenerator));
    gen->output = fopen(output_file, "w");
    gen->indent_level = 0;

    if (!gen->output) {
        free(gen);
        return NULL;
    }

    return gen;
}

void codegen_destroy(CodeGenerator *gen) {
    if (gen) {
        if (gen->output) {
            fclose(gen->output);
        }
        free(gen);
    }
}

static void emit(CodeGenerator *gen, const char *format, ...) {
    va_list args;
    va_start(args, format);

    for (int i = 0; i < gen->indent_level; i++) {
        fprintf(gen->output, "    ");
    }

    vfprintf(gen->output, format, args);
    va_end(args);
}

/* FIX (Bug 1): emit_raw writes without prepending indentation.
   Used for continuation lines inside expressions so that mid-expression
   content isn't incorrectly indented. */
static void emit_raw(CodeGenerator *gen, const char *format, ...) {
    va_list args;
    va_start(args, format);
    vfprintf(gen->output, format, args);
    va_end(args);
}

static void generate_access_rule(CodeGenerator *gen, AccessRule *rule, int rule_num)
{
    if (!gen || !rule) return;

    emit(gen, "/* Access Control Rule %d: %s */\n",
         rule_num,
         rule->action == RULE_ALLOW ? "ALLOW" : "DENY");

    emit(gen,
         "int check_access_rule_%d(const char *user, const char *resource, const char *action) {\n",
         rule_num);

    gen->indent_level++;

    emit(gen, "if (\n");
    gen->indent_level++;

    /* FIX (Bug 3): track whether any condition has been emitted so the
       && connector is inserted correctly between all three clause types. */
    int first = 1;

    if (rule->user) {
        emit(gen, "strcmp(user, \"%s\") == 0", rule->user);
        first = 0;
    }

    if (rule->resource) {
        /* FIX (Bug 1): use emit_raw for the connector so it isn't re-indented */
        if (!first) emit_raw(gen, " &&\n");

        if (strchr(rule->resource, '*')) {
            char prefix[256];
            size_t len = strchr(rule->resource, '*') - rule->resource;
            strncpy(prefix, rule->resource, len);
            prefix[len] = '\0';

            emit(gen, "strncmp(resource, \"%s\", %lu) == 0",
                 prefix,
                 (unsigned long)len);
        } else {
            emit(gen, "strcmp(resource, \"%s\") == 0", rule->resource);
        }

        first = 0;
    }

    if (rule->actions && rule->action_count > 0) {
        /* FIX (Bug 1): connector must not be indented */
        if (!first) emit_raw(gen, " &&\n");

        emit(gen, "(\n");
        gen->indent_level++;

        for (int i = 0; i < rule->action_count; i++) {
            emit(gen, "strcmp(action, \"%s\") == 0", rule->actions[i]);
            /* FIX (Bug 1): || connector must not be re-indented */
            if (i < rule->action_count - 1)
                emit_raw(gen, " ||\n");
        }

        emit_raw(gen, "\n");
        gen->indent_level--;
        /* FIX (Bug 2): closing ')' of the action sub-expression was emitted
           at the wrong indent level and was effectively lost; emit it here. */
        emit(gen, ")");
        first = 0;
    }

    gen->indent_level--;
    emit_raw(gen, "\n");
    emit(gen, ") {\n");

    gen->indent_level++;

    if (rule->action == RULE_ALLOW)
        emit(gen, "return 1;\n");
    else
        emit(gen, "return 0;\n");

    gen->indent_level--;
    emit(gen, "}\n");

    emit(gen, "return -1;\n");

    gen->indent_level--;
    emit(gen, "}\n\n");
}

static void generate_firewall_rule(CodeGenerator *gen, FirewallRule *rule, int rule_num) {
    emit(gen, "/* Firewall Rule %d: %s */\n", rule_num,
         rule->action == RULE_ACCEPT ? "ACCEPT" : "DROP");
    emit(gen, "int check_firewall_rule_%d(const char *src_ip, const char *dst_ip, int port, const char *protocol) {\n", rule_num);
    gen->indent_level++;

    emit(gen, "int match = 1;\n");

    /* FIX (Bug 5): The original code checked strcmp("*","*") != 0 (always
       false) rather than whether the stored IP field is the wildcard string.
       Correct logic: skip the strcmp only when the stored IP is exactly "*". */
    if (rule->source_ip) {
        emit(gen, "if (strcmp(\"%s\", \"*\") != 0 && strcmp(src_ip, \"%s\") != 0) match = 0;\n",
             rule->source_ip, rule->source_ip);
    }

    if (rule->dest_ip) {
        emit(gen, "if (strcmp(\"%s\", \"*\") != 0 && strcmp(dst_ip, \"%s\") != 0) match = 0;\n",
             rule->dest_ip, rule->dest_ip);
    }

    if (rule->dest_port > 0) {
        emit(gen, "if (port != %d) match = 0;\n", rule->dest_port);
    }

    if (rule->protocol) {
        emit(gen, "if (strcmp(protocol, \"%s\") != 0) match = 0;\n", rule->protocol);
    }

    emit(gen, "\nif (match) {\n");
    gen->indent_level++;
    if (rule->action == RULE_ACCEPT) {
        emit(gen, "return 1; // ACCEPT\n");
    } else {
        emit(gen, "return 0; // DROP\n");
    }
    gen->indent_level--;
    emit(gen, "}\n");

    emit(gen, "return -1; // No match\n");
    gen->indent_level--;
    emit(gen, "}\n\n");
}

static void generate_validation_rule(CodeGenerator *gen, ValidationRule *rule, int rule_num) {
    emit(gen, "/* Validation Rule %d: %s */\n", rule_num,
         rule->input_name ? rule->input_name : "input");
    emit(gen, "int validate_input_%d(const char *input, char **sanitized_output) {\n", rule_num);
    gen->indent_level++;

    if (rule->data_type) {
        if (strcmp(rule->data_type, "integer") == 0) {
            emit(gen, "// Validate integer type\n");
            emit(gen, "char *endptr;\n");
            emit(gen, "long val = strtol(input, &endptr, 10);\n");
            emit(gen, "if (*endptr != '\\0') return 0; // Not a valid integer\n");

            if (rule->min_value != 0 || rule->max_value != 0) {
                emit(gen, "if (val < %d || val > %d) return 0; // Out of range\n",
                     rule->min_value, rule->max_value);
            }
        } else if (strcmp(rule->data_type, "email") == 0) {
            emit(gen, "// Validate email format\n");
            /* FIX (Bug 4): declare regex with a distinct name to avoid
               redeclaration if the pattern block below is also reached.
               Using email_regex here and pattern_regex below. */
            emit(gen, "regex_t email_regex;\n");
            emit(gen, "regcomp(&email_regex, \"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\\\.[a-zA-Z]{2,}$\", REG_EXTENDED);\n");
            emit(gen, "int result = regexec(&email_regex, input, 0, NULL, 0);\n");
            emit(gen, "regfree(&email_regex);\n");
            emit(gen, "if (result != 0) return 0; // Invalid email\n");
        } else if (strcmp(rule->data_type, "ip") == 0) {
            emit(gen, "// Validate IP address\n");
            emit(gen, "if (!validate_ip(input)) return 0;\n");
        }
    }

    if (rule->pattern) {
        emit(gen, "// Validate against pattern\n");
        /* FIX (Bug 4): use a distinct variable name so it doesn't clash with
           the email_regex declared above in the same function scope. */
        emit(gen, "regex_t pattern_regex;\n");
        emit(gen, "regcomp(&pattern_regex, \"%s\", REG_EXTENDED);\n", rule->pattern);
        emit(gen, "int pat_result = regexec(&pattern_regex, input, 0, NULL, 0);\n");
        emit(gen, "regfree(&pattern_regex);\n");
        emit(gen, "if (pat_result != 0) return 0; // Pattern mismatch\n");
    }

    if (rule->sanitize) {
        emit(gen, "// Sanitize input\n");
        emit(gen, "*sanitized_output = sanitize_string(input);\n");
    } else {
        emit(gen, "*sanitized_output = strdup(input);\n");
    }

    emit(gen, "return 1; // Valid\n");
    gen->indent_level--;
    emit(gen, "}\n\n");
}

static void generate_auth_rule(CodeGenerator *gen, AuthRule *rule, int rule_num)
{
    if (!gen || !rule) return;

    emit(gen, "/* Authentication Rule %d: %s */\n",
         rule_num,
         rule->method ? rule->method : "unknown");

    emit(gen,
         "int authenticate_user_%d(const char *username, const char *credentials) {\n",
         rule_num);

    gen->indent_level++;

    emit(gen, "if (username == NULL || credentials == NULL)\n");
    gen->indent_level++;
    emit(gen, "return 0;\n");
    gen->indent_level--;

    emit(gen, "\n");

    /* Password authentication */
    if (rule->method && strcmp(rule->method, "password") == 0) {

        emit(gen, "// Password authentication\n");
        emit(gen, "if (strcmp(credentials, \"password\") != 0)\n");

        gen->indent_level++;
        emit(gen, "return 0;\n");
        gen->indent_level--;

        emit(gen, "return 1;\n");
    }

    /* MFA authentication */
    else if (rule->method && strcmp(rule->method, "mfa") == 0) {

        emit(gen, "// Multi-factor authentication\n");

        if (rule->requirements && rule->requirement_count > 0) {

            for (int i = 0; i < rule->requirement_count; i++) {

                emit(gen,
                     "if (strstr(credentials, \"%s\") == NULL)\n",
                     rule->requirements[i]);

                gen->indent_level++;
                emit(gen, "return 0;\n");
                gen->indent_level--;
            }
        }

        emit(gen, "return 1;\n");
    }

    /* Unknown method fallback */
    else {

        emit(gen, "// Unknown authentication method\n");
        emit(gen, "return 0;\n");
    }

    gen->indent_level--;
    emit(gen, "}\n\n");
}

void codegen_generate(CodeGenerator *gen, ASTNode *ast) {
    if (!gen || !ast) {
        fprintf(stderr, "Code generation error: invalid generator or AST\n");
        return;
    }

    ASTNode *policy_node = ast;

    while (policy_node) {

        if (policy_node->type == AST_POLICY) {

            Policy *policy = (Policy*)policy_node->data;

            if (!policy) {
                policy_node = policy_node->next;
                continue;
            }

            /* FIX (Bug 6): start counters at 1 so generated function names
               begin at _1 rather than _0, which is clearer and conventional. */
            int access_count    = 1;
            int firewall_count  = 1;
            int validation_count = 1;
            int auth_count      = 1;

            ASTNode *rule = policy->rules;

            while (rule) {

                switch (rule->type) {

                    case AST_ACCESS_RULE:
                        generate_access_rule(gen, (AccessRule*)rule->data, access_count++);
                        break;

                    case AST_FIREWALL_RULE:
                        generate_firewall_rule(gen, (FirewallRule*)rule->data, firewall_count++);
                        break;

                    case AST_VALIDATION_RULE:
                        generate_validation_rule(gen, (ValidationRule*)rule->data, validation_count++);
                        break;

                    case AST_AUTH_RULE:
                        generate_auth_rule(gen, (AuthRule*)rule->data, auth_count++);
                        break;

                    default:
                        break;
                }

                rule = rule->next;
            }
        }

        policy_node = policy_node->next;
    }
}