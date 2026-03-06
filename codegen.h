#ifndef CODEGEN_H
#define CODEGEN_H

#include <stdio.h>
#include "ast.h"

typedef struct CodeGenerator {
    FILE *output;
    int indent_level;
} CodeGenerator;

CodeGenerator* codegen_create(const char *output_file);
void codegen_generate(CodeGenerator *gen, ASTNode *ast);
void codegen_destroy(CodeGenerator *gen);

#endif