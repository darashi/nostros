# Builds the bootable kernel: lwIP and its glue in C, the relay and kernel in Rust, linked at
# 1 MiB and converted to the 32-bit ELF that Multiboot loaders accept.
#   make LWIPDIR=/path/to/lwip/src
LWIPDIR ?= $(error set LWIPDIR to lwIP's src directory)
O ?= build
RUST_TARGET := x86_64-unknown-none
RUST_LIB := $(O)/cargo/$(RUST_TARGET)/release/libnostros.a

include $(LWIPDIR)/Filelists.mk
C_SRCS := src/lwip.c $(COREFILES) $(CORE4FILES) $(CORE6FILES) $(LWIPDIR)/netif/ethernet.c
C_OBJS := $(patsubst %.c,$(O)/c/%.o,$(notdir $(C_SRCS)))
vpath %.c $(sort $(dir $(C_SRCS)))

CFLAGS := -std=gnu17 -O2 -Wall -ffreestanding -nostdinc -isystem $(shell $(CC) -print-file-name=include) \
	-Isrc/libc -Isrc -I$(LWIPDIR)/include -fno-pic -fno-stack-protector -mno-red-zone \
	-mgeneral-regs-only -mcmodel=kernel -ffunction-sections -fdata-sections

$(O)/nostros: $(O)/nostros.elf
	objcopy -O elf32-i386 --strip-all $< $@

$(O)/nostros.elf: src/kernel.ld $(C_OBJS) $(RUST_LIB)
	ld -static -nostdlib -z max-page-size=4096 --gc-sections -T src/kernel.ld -u _start \
		-o $@ $(C_OBJS) $(RUST_LIB)

$(O)/c/%.o: %.c src/lwipopts.h src/arch/cc.h src/nostros_hooks.h | $(O)/c
	$(CC) $(CFLAGS) -c $< -o $@

$(O)/c:
	mkdir -p $@

$(RUST_LIB): Cargo.toml Cargo.lock $(wildcard src/*.rs src/*/*.rs)
	cargo build --locked --release --target $(RUST_TARGET) --target-dir $(O)/cargo

.PHONY: clean
clean:
	rm -rf $(O)
