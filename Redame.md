# Sentinel-RE v10 (`sentinel_sre`)

A low-level, hardware-sticky scripting VM and assembler written in C, featuring **32 parallel cores**, a **16 TB address space**, **64 MB pages**, bus routing, hardware watchpoints, checkpoint/recovery, and DMA/bridge operations.

## Build & Run

Compile the C engine and assembler with `pthread` support:

```bash
clang -O2 -pthread sentinel_sre.c -o sentinel_sre
```

Run any `.sre` script file:

```bash
./sentinel_sre script.sre
```

## Script Syntax (`.sre`)

* **Comments:** Lines starting with `#` are ignored.
* **Labels:** Define jump targets with `@label_name:` (for example, `@start:` or `@loop:`).
* **Immediate values:** Use `imm(value)` for decimal or hex values (such as `imm(32)` or `imm(0x12345678)`).

## Core Registers & Operations

| Token | Purpose |
| :--- | :--- |
| `acc`, `mar`, `mdr` | Core accumulator, memory address register, and memory data register |
| `hw_wp_addr`, `arm_wp` | Set watchpoint address and arm the hardware watchpoint |
| `bus src -> dst` | Move values or `imm(...)` across internal buses/registers |
| `shl <bits>` | Shift `acc` left by a given bit count |
| `mem_we`, `mem_re` | Write/read memory using `mar` and `mdr` |
| `scan <pages>` | Scan memory pages |
| `raw src=... dst=... ctrl=...` | Low-level transfer/bridge control operation |
| `ckpt` | Save a checkpoint state |
| `barrier32` | Synchronize all 32 cores |
| `halt` | Stop execution |

## Example Script (`test.sre`)

```text
# Sample Sentinel-RE v10 script
@start:
  ckpt
  bus imm(32) -> acc
  shl 32
  bus acc -> mar
  bus imm(0) -> hw_wp_addr
  arm_wp
  bus imm(0x12345678) -> mdr
  mem_we
  mem_re
  scan 64
  raw src=in_port dst=ram0 ctrl=bridge_sync
  barrier32
  halt
```
