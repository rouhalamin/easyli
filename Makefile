# easyli Multi-Language Build System (GNU GPLv3)
PREFIX      ?= /usr/local
BINDIR      := $(PREFIX)/bin
LIBDIR      := $(PREFIX)/lib/easyli
BUILD_DIR   := build

RUST_DIR    := rust
GO_DIR      := go
ASM_DIR     := asm
PY_DIR      := python

.PHONY: all build install uninstall clean test

all: build

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

# 1. Assemble x86_64 Linux syscall helper (with safe fallback if non-x86_64)
build-asm: $(BUILD_DIR)
	@echo "[asm] Building x86_64 sysprobe..."
	@if [ "$$(uname -m)" = "x86_64" ] && command -v as >/dev/null 2>&1 && command -v ld >/dev/null 2>&1; then \
		as --64 $(ASM_DIR)/sysprobe.s -o $(BUILD_DIR)/sysprobe.o && \
		ld $(BUILD_DIR)/sysprobe.o -o $(BUILD_DIR)/easyli-sysprobe; \
	else \
		echo "[asm] Skipping native x86_64 assembly (Python/procfs fallback active)."; \
	fi

# 2. Build Rust core engine (PQC backup, Argon2id lock, GRUB security)
build-rust: $(BUILD_DIR)
	@echo "[rust] Building easyli-core..."
	@cd $(RUST_DIR) && cargo build --release
	@cp $(RUST_DIR)/target/release/easyli-core $(BUILD_DIR)/easyli-core

# 3. Build Go networking & GitHub updater binary
build-go: $(BUILD_DIR)
	@echo "[go] Building easyli-net..."
	@cd $(GO_DIR) && go build -ldflags="-s -w" -o ../$(BUILD_DIR)/easyli-net .

build: build-asm build-rust build-go
	@echo "[build] All native modules built into $(BUILD_DIR)/"

install: build
	@echo "[install] Installing easyli to $(BINDIR) and $(LIBDIR)..."
	@install -d -m 755 $(LIBDIR) $(BINDIR)
	@cp -r $(PY_DIR)/* $(LIBDIR)/
	@if [ -f $(BUILD_DIR)/easyli-core ]; then install -m 755 $(BUILD_DIR)/easyli-core $(LIBDIR)/easyli-core; fi
	@if [ -f $(BUILD_DIR)/easyli-net ]; then install -m 755 $(BUILD_DIR)/easyli-net $(LIBDIR)/easyli-net; fi
	@if [ -f $(BUILD_DIR)/easyli-sysprobe ]; then install -m 755 $(BUILD_DIR)/easyli-sysprobe $(LIBDIR)/easyli-sysprobe; fi
	@printf '#!/usr/bin/env bash\nexec python3 -B "$(LIBDIR)/easyli.py" "$$@"\n' > $(BINDIR)/easyli
	@chmod 755 $(BINDIR)/easyli
	@if [ -d assets ]; then \
		install -d -m 755 $(LIBDIR)/assets /usr/share/applications /usr/share/icons/hicolor/512x512/apps /usr/share/pixmaps; \
		if [ -f assets/easyli.png ]; then \
			install -m 644 assets/easyli.png $(LIBDIR)/assets/easyli.png; \
			install -m 644 assets/easyli.png /usr/share/icons/hicolor/512x512/apps/easyli.png; \
			install -m 644 assets/easyli.png /usr/share/pixmaps/easyli.png; \
		fi; \
		if [ -f assets/easyli.desktop ]; then \
			sed 's|^Exec=.*|Exec=$(BINDIR)/easyli|' assets/easyli.desktop > /usr/share/applications/easyli.desktop; \
			chmod 644 /usr/share/applications/easyli.desktop; \
		fi; \
		if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database /usr/share/applications >/dev/null 2>&1 || true; fi; \
		if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true; fi; \
	fi
	@echo "[ok] Installed. Run 'easyli' in terminal or launch from your Applications menu."

uninstall:
	@rm -rf $(BINDIR)/easyli $(LIBDIR) /usr/share/applications/easyli.desktop /usr/share/icons/hicolor/512x512/apps/easyli.png /usr/share/pixmaps/easyli.png
	@if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database /usr/share/applications >/dev/null 2>&1 || true; fi
	@echo "[ok] Uninstalled easyli."

release: build
	@echo "[release] Packaging easyli-v26.1.1-linux-amd64.tar.gz..."
	@rm -rf $(BUILD_DIR)/release_pkg && mkdir -p $(BUILD_DIR)/release_pkg/python
	@cp -r $(PY_DIR)/* $(BUILD_DIR)/release_pkg/python/
	@rm -rf $(BUILD_DIR)/release_pkg/python/__pycache__ $(BUILD_DIR)/release_pkg/python/*/__pycache__
	@if [ -f $(BUILD_DIR)/easyli-core ]; then cp $(BUILD_DIR)/easyli-core $(BUILD_DIR)/release_pkg/easyli-core; fi
	@if [ -f $(BUILD_DIR)/easyli-net ]; then cp $(BUILD_DIR)/easyli-net $(BUILD_DIR)/release_pkg/easyli-net; fi
	@if [ -f $(BUILD_DIR)/easyli-sysprobe ]; then cp $(BUILD_DIR)/easyli-sysprobe $(BUILD_DIR)/release_pkg/easyli-sysprobe; fi
	@cp Makefile install.sh LICENSE $(BUILD_DIR)/release_pkg/
	@if [ -d assets ]; then cp -r assets $(BUILD_DIR)/release_pkg/; fi
	@tar -czf $(BUILD_DIR)/easyli-v26.1.1-linux-amd64.tar.gz -C $(BUILD_DIR)/release_pkg .
	@rm -rf $(BUILD_DIR)/release_pkg
	@echo "[ok] Ready for GitHub Releases: $(BUILD_DIR)/easyli-v26.1.1-linux-amd64.tar.gz"

test:
	@python3 -m py_compile $(PY_DIR)/easyli.py $(PY_DIR)/core/*.py $(PY_DIR)/modules/*.py
	@echo "[test] Python syntax checks passed."

clean:
	@rm -rf $(BUILD_DIR) $(RUST_DIR)/target
