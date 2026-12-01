CC := gcc
AS := as
LD := ld
CFLAGS := -m32 -march=i686 -std=c11 -ffreestanding -fno-pie -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-builtin -mno-sse -mno-mmx -msoft-float -Wall -Wextra -Werror -O2

.PHONY: all test clean
all: build/kernel.elf
build:
	mkdir -p build
build/boot.o: boot.S | build
	$(AS) --32 -o $@ $<
build/kernel.o: kernel.c | build
	$(CC) $(CFLAGS) -c -o $@ $<
build/kernel.elf: build/boot.o build/kernel.o linker.ld
	$(LD) -m elf_i386 -T linker.ld -o $@ build/boot.o build/kernel.o
test: all
	python3 test_boot.py
clean:
	rm -rf build
