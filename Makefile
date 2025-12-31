# C-Shark Packet Sniffer Makefile for Fedora
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g -D_DEFAULT_SOURCE -D_GNU_SOURCE -O2 -D_POSIX_C_SOURCE=200809L
LDFLAGS = -lpcap
TARGET = cshark
SRCDIR = src
INCDIR = include

# Find all source files and headers
SOURCES = $(wildcard $(SRCDIR)/*.c)
OBJECTS = $(SOURCES:.c=.o)
HEADERS = $(wildcard $(INCDIR)/*.h)

# Default target
all: $(TARGET)

# Build the executable
$(TARGET): $(OBJECTS)
	@echo "Linking $(TARGET)..."
	$(CC) $(OBJECTS) -o $(TARGET) $(LDFLAGS)
	@echo "Build complete. Run with: sudo ./$(TARGET)"

# Compile source files
$(SRCDIR)/%.o: $(SRCDIR)/%.c $(HEADERS)
	@echo "Compiling $<..."
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

# Debug build
debug: CFLAGS += -DDEBUG -g3 -O0
debug: clean $(TARGET)
	@echo "Debug build complete."

# Release build
release: CFLAGS += -O3 -DNDEBUG
release: clean $(TARGET)
	@echo "Release build complete."

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -f $(OBJECTS) $(TARGET)
	@echo "Clean complete."

# Install Fedora dependencies
install-deps:
	@echo "Installing dependencies for Fedora..."
	sudo dnf update -y
	sudo dnf install -y libpcap-devel gcc make

# Auto-detect system and install dependencies
deps:
	@echo "Detecting system..."
	@if command -v dnf >/dev/null 2>&1; then \
		echo "Fedora detected, installing with dnf..."; \
		sudo dnf update -y && sudo dnf install -y libpcap-devel gcc make; \
	elif command -v apt-get >/dev/null 2>&1; then \
		echo "Debian/Ubuntu detected, installing with apt..."; \
		sudo apt-get update && sudo apt-get install -y libpcap-dev gcc make; \
	else \
		echo "Please install libpcap development libraries manually"; \
	fi

# Help
help:
	@echo "C-Shark Packet Sniffer Build System"
	@echo "Available targets:"
	@echo "  all         - Build cshark (default)"
	@echo "  debug       - Build with debug symbols"
	@echo "  release     - Build optimized version"
	@echo "  clean       - Remove build files"
	@echo "  deps        - Install dependencies (auto-detect)"
	@echo "  install-deps- Install Fedora dependencies"
	@echo "  help        - Show this help"
	@echo ""
	@echo "Usage: make [target]"
	@echo "Run with: sudo ./cshark"

.PHONY: all debug release clean deps install-deps help
