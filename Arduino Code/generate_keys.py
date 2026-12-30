# generate_keys.py
# Creates a new random 32-byte secret for one BLE tracker tag.
# Every tag needs its own secret, and the app needs a copy of it.
#
# Usage:
#   python generate_keys.py
#       Prints the secret:
#         line 1 = hex     (for the app)
#         line 2 = C array (for the firmware's SECRET[32])
#         line 3 = base64  (only if the app stores keys in base64)
#
#   python generate_keys.py path\to\BLE_Tracker.ino tag2
#       Also writes a ready-to-upload copy of the sketch with the new secret
#       in a new folder next to the original: BLE_Tracker_tag2\BLE_Tracker_tag2.ino
#
# Keep the output private: anyone with a tag's secret can follow its rotating IDs.

import base64
import os
import re
import secrets
import sys

SECRET_BLOCK = re.compile(r"static const uint8_t SECRET\[32\]\s*=\s*\{.*?\};", re.S)

# Check the sketch first, so a secret is never printed without being used
code = out_dir = out_file = tag = None
if len(sys.argv) >= 2:
    sketch = os.path.abspath(sys.argv[1])
    tag = sys.argv[2] if len(sys.argv) >= 3 else "tag2"

    with open(sketch, encoding="utf-8") as f:
        code = f.read()
    if len(SECRET_BLOCK.findall(code)) != 1:
        sys.exit("Could not find the SECRET[32] block in " + sketch)

    # Arduino needs the .ino inside a folder with the same name
    name = os.path.splitext(os.path.basename(sketch))[0] + "_" + tag
    out_dir = os.path.join(os.path.dirname(os.path.dirname(sketch)), name)
    out_file = os.path.join(out_dir, name + ".ino")
    if os.path.exists(out_dir):
        sys.exit(out_dir + " already exists - pick another tag name")

key = secrets.token_bytes(32)

print(key.hex())                                # line 1: hex, for the app
print(", ".join(f"0x{b:02X}" for b in key))     # line 2: for the firmware
print(base64.b64encode(key).decode())           # line 3: base64

if code is not None:
    # Same layout as the original sketch: 8 bytes per row
    rows = ["  " + ", ".join(f"0x{b:02X}" for b in key[i:i + 8]) for i in range(0, 32, 8)]
    new_block = "static const uint8_t SECRET[32] = {\n" + ",\n".join(rows) + "\n};"
    code = SECRET_BLOCK.sub(lambda m: new_block, code)

    os.makedirs(out_dir)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(code)

    print()
    print("Sketch for " + tag + " written to: " + out_file)