#!/usr/bin/env python3
"""Prints the hash constants and encrypted strings of obfuscated.c.

Run it after changing a hash, the key, or a hidden string, and copy its
output into obfuscated.c.
"""

KEY = 0x5A

MODULES = ["kernel32.dll"]
FUNCTIONS = ["VirtualAlloc", "IsDebuggerPresent", "CreateProcessA", "LoadLibraryA"]
STRINGS = {
    "run_key": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "library_name": "advapi32.dll",
    "reg_open_key": "RegOpenKeyExA",
    "reg_set_value": "RegSetValueExA",
    "mutex_name": "capibara-test-mutex",
    "payload_path": "C:\\ProgramData\\capibara.exe",
}


def module_hash(name):
    """ROR13 of the lowercase name, as module_hash in obfuscated.c."""
    value = 0
    for character in name.lower():
        value = ((value >> 13) | (value << 19)) & 0xFFFFFFFF
        value = (value + ord(character)) & 0xFFFFFFFF
    return value


def export_hash(name):
    """Rotate left by 7 and exclusive or, as export_hash in obfuscated.c."""
    value = 0x9E3779B9
    for character in name:
        value = ((value << 7) | (value >> 25)) & 0xFFFFFFFF
        value ^= ord(character)
    return value


def encrypt(text):
    """Exclusive or with KEY plus the index, as decrypt in obfuscated.c."""
    data = (text + "\0").encode("ascii")
    return [byte ^ ((KEY + index) & 0xFF) for index, byte in enumerate(data)]


def main():
    for name in MODULES:
        print(f"#define HASH_{name.split('.')[0].upper()} 0x{module_hash(name):08x}u")
    for name in FUNCTIONS:
        print(f"#define HASH_{name.upper()} 0x{export_hash(name):08x}u")
    for variable, text in STRINGS.items():
        values = ", ".join(f"0x{byte:02x}" for byte in encrypt(text))
        print(f"static const uint8_t {variable}[] = {{{values}}};")


if __name__ == "__main__":
    main()
