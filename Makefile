CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -g
TARGET = policy_compiler
SOURCES = main.c lexer.c parser.c ast.c codegen.c
OBJECTS = $(SOURCES:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $<

clean:
	rm -f $(OBJECTS) $(TARGET) output.c policy_enforcer

test: $(TARGET)
	./$(TARGET) example.policy output.c
	$(CC) output.c -o policy_enforcer
	./policy_enforcer

.PHONY: all clean test
