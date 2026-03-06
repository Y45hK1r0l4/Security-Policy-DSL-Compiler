#include <stdio.h>
#include <stdlib.h>
#include "lexer.h"
#include "parser.h"
#include "ast.h"
#include "codegen.h"

void print_usage(const char *program_name) {
    printf("Security Policy DSL Compiler\n");
    printf("Usage: %s <input.policy> [output.c]\n", program_name);
    printf("\nConverts security policy DSL to C enforcement code\n");
    printf("If output file is not specified, uses 'output.c'\n");
}

char* read_file(const char *filename) {
    FILE *file = fopen(filename, "r");
    if (!file) {
        fprintf(stderr, "Error: Could not open file '%s'\n", filename);
        return NULL;
    }
    
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    
    char *content = malloc(size + 1);
    fread(content, 1, size, file);
    content[size] = '\0';
    
    fclose(file);
    return content;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    const char *input_file = argv[1];
    const char *output_file = argc > 2 ? argv[2] : "output.c";
    
    printf("Security Policy DSL Compiler\n");
    printf("=============================\n");
    printf("Input:  %s\n", input_file);
    printf("Output: %s\n\n", output_file);
    
    // Read input file
    printf("Reading input file...\n");
    char *source = read_file(input_file);
    if (!source) {
        return 1;
    }
    printf("File read successfully\n");
    
    // Lexical analysis
    printf("Phase 1: Lexical Analysis...\n");
    Lexer *lexer = lexer_create(source);
    printf("Lexer created\n");
    
    // Parsing
    printf("Phase 2: Parsing...\n");
    Parser *parser = parser_create(lexer);
    printf("Parser created\n");
    
    ASTNode *ast = parser_parse(parser);
    printf("Parsing complete\n");
    
    if (parser->error_count > 0) {
        fprintf(stderr, "\nCompilation failed with %d error(s)\n", parser->error_count);
        parser_destroy(parser);
        lexer_destroy(lexer);
        free(source);
        return 1;
    }
    
    printf("Phase 3: AST Construction...\n");
    if (ast) {
        printf("\nAbstract Syntax Tree:\n");
        printf("---------------------\n");
        ast_print(ast, 0);
    }
    
    // Code generation
    printf("\nPhase 4: Code Generation...\n");
    CodeGenerator *codegen = codegen_create(output_file);
    if (!codegen) {
        fprintf(stderr, "Error: Could not create output file '%s'\n", output_file);
        ast_destroy_node(ast);
        parser_destroy(parser);
        lexer_destroy(lexer);
        free(source);
        return 1;
    }
    printf("Code generator created\n");
    
    codegen_generate(codegen, ast);
    printf("Code generation complete\n");
    
    printf("\nCompilation successful!\n");
    printf("Generated C code: %s\n", output_file);
    printf("\nTo compile the generated code:\n");
    printf("  gcc %s -o policy_enforcer\n", output_file);
    printf("\nTo run:\n");
    printf("  ./policy_enforcer\n");
    
    // Cleanup
    codegen_destroy(codegen);
    ast_destroy_node(ast);
    parser_destroy(parser);
    lexer_destroy(lexer);
    free(source);
    
    return 0;
}
