#!/bin/bash
cd "$(dirname "$0")" || exit 1
F=drivers/kernelsu/supercall/dispatch.c
for c in SET_SUS_PATH_UID_FILTER SET_PRIORITY_UID_FILTER; do
  grep -q "CMD_SUSFS_$c" include/linux/susfs_def.h || perl -0pi -e "s/[ \t]*case CMD_SUSFS_$c:\s*\{.*?\n[ \t]*\}\n//s" "$F"
done
if grep -q "UID_FILTER: {" "$F"; then echo "available case UID_FILTER, cek manually"; else echo "dispatch.c OK"; fi
