# Security Policy DSL Compiler

A Domain-Specific Language (DSL) compiler that converts high-level security policies into executable C code for runtime enforcement.

## Features

This compiler supports four major security policy domains:

1. **Access Control** - User/role-based permissions on resources
2. **Network Security** - Firewall rules and packet filtering
3. **Data Validation** - Input validation and sanitization
4. **Authentication** - Multi-factor authentication flows

## Architecture

```
Input (.policy) → Lexer → Parser → AST → Code Generator → Output (.c)
```

### Components

- **Lexer** (`lexer.c/h`) - Tokenizes the DSL input
- **Parser** (`parser.c/h`) - Builds Abstract Syntax Tree from tokens
- **AST** (`ast.c/h`) - Represents the parsed policy structure
- **Code Generator** (`codegen.c/h`) - Converts AST to C code
- **Main** (`main.c`) - Compiler driver

## DSL Syntax

### Access Control Rules

```
allow/deny user:USERNAME role:ROLE on resource:PATH with action:ACTION1,ACTION2
```

Examples:
```
allow user:admin on resource:/etc/* with action:read,write
deny user:guest on resource:/etc/shadow with action:read
allow role:developer on resource:/home/dev/* with action:read,write
```

### Firewall Rules

```
accept/drop from SOURCE_IP to DEST_IP port PORT protocol PROTOCOL
```

Examples:
```
accept from 192.168.1.0 to * port 80 protocol tcp
drop from * to 192.168.1.100 port 22 protocol tcp
accept from * to 10.0.0.5 port 443 protocol tcp
```

### Validation Rules

```
validate input NAME type TYPE [range MIN,MAX] [pattern "REGEX"] [sanitize]
```

Examples:
```
validate input username type string pattern "^[a-zA-Z0-9_]+$" sanitize
validate input email type email sanitize
validate input age type integer range 0,150
validate input ip_address type ip
```

Supported types:
- `string` - Text validation with optional regex pattern
- `integer` - Numeric validation with optional range
- `email` - Email format validation
- `ip` - IP address validation

### Authentication Rules

```
auth METHOD require FACTOR1,FACTOR2 [chain STEP1,STEP2]
```

Examples:
```
auth password require strong-password
auth multifactor require password,totp chain verify-password,verify-totp
auth certificate require valid-cert,trusted-ca
```

### Policy Structure

```
policy PolicyName {
    # Access control rules
    allow user:admin on resource:/etc/* with action:read,write
    
    # Firewall rules
    accept from 192.168.1.0 to * port 80 protocol tcp
    
    # Validation rules
    validate input username type string pattern "^[a-zA-Z0-9_]+$"
    
    # Auth rules
    auth multifactor require password,totp
}
```

## Building the Compiler

```bash
make
```

This creates the `policy_compiler` executable.

## Usage

### Compile a policy file:

```bash
./policy_compiler input.policy output.c
```

### Compile and test with example:

```bash
make test
```

This will:
1. Compile the DSL compiler
2. Run it on `example.policy`
3. Compile the generated C code
4. Execute the test program

### Manual compilation of generated code:

```bash
./policy_compiler example.policy output.c
gcc output.c -o policy_enforcer
./policy_enforcer
```

## Generated C Code

The compiler generates:

1. **Utility Functions**
   - `match_pattern()` - Wildcard pattern matching
   - `sanitize_string()` - String sanitization
   - `validate_ip()` - IP address validation

2. **Rule Check Functions**
   - `check_access_rule_N()` - Individual access control checks
   - `check_firewall_rule_N()` - Individual firewall rule checks
   - `validate_input_N()` - Input validation functions
   - `authenticate_user_N()` - Authentication functions

3. **Policy Enforcement Functions**
   - `enforce_policy_NAME()` - Master enforcement function per policy

4. **Main Function**
   - Example usage and test harness

## Example

Input (`example.policy`):
```
policy SystemSecurity {
    allow user:admin on resource:/etc/* with action:read,write
    deny user:guest on resource:/etc/shadow with action:read
    accept from 192.168.1.0 to * port 80 protocol tcp
    validate input username type string pattern "^[a-zA-Z0-9_]+$" sanitize
}
```

Output (simplified):
```c
int check_access_rule_0(const char *user, const char *resource, const char *action) {
    int match = 1;
    if (!match_pattern("admin", user)) match = 0;
    if (!match_pattern("/etc/*", resource)) match = 0;
    // ... action checking
    if (match) return 1; // ALLOW
    return -1; // No match
}

int enforce_policy_SystemSecurity(const char *user, const char *resource, const char *action) {
    int result_0 = check_access_rule_0(user, resource, action);
    if (result_0 == 1) return 1; // Explicitly allowed
    if (result_0 == 0) return 0; // Explicitly denied
    return 0; // Default deny
}
```

## Customization

### Adding New Rule Types

1. Add token types in `lexer.h`
2. Add AST node type in `ast.h`
3. Create data structure for the rule in `ast.h`
4. Add parsing logic in `parser.c`
5. Add code generation in `codegen.c`

### Extending the DSL

To add new keywords:
1. Add to `keywords` array in `lexer.c`
2. Add corresponding `TOKEN_*` enum in `lexer.h`
3. Update parser to handle new syntax

## Integration

The generated C code can be integrated into your application:

```c
#include "generated_policy.h"

// In your application
if (enforce_policy_SystemSecurity(username, resource_path, "read")) {
    // Access granted
    perform_operation();
} else {
    // Access denied
    log_security_violation();
}
```

## Security Considerations

1. **Default Deny** - All policies use default-deny semantics
2. **Rule Ordering** - Rules are evaluated in order; first match wins
3. **Input Sanitization** - Use sanitize flag for untrusted input
4. **Authentication** - Auth rules generate templates; customize for your system

## Limitations & Future Enhancements

Current limitations:
- No policy composition or inheritance
- Limited condition expressions
- Authentication is template-based (needs customization)

Potential enhancements:
- Complex boolean expressions in conditions
- Policy includes and imports
- Runtime policy reloading
- Audit logging generation
- Performance optimizations (rule indexing)
- More data type validators

## License

MIT License - Feel free to use and modify for your projects.

## Contributing

To contribute:
1. Add test cases in new `.policy` files
2. Document DSL extensions
3. Add code generation templates
4. Submit examples and use cases

## Contact

For questions or issues, please open a GitHub issue.
