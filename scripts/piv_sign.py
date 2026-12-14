"""Sign a Cosign payload with the P-384 key in YubiKey PIV slot 9C."""

import argparse
import base64
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from ykman.device import list_all_devices
from yubikit.core.smartcard import SmartCardConnection
from yubikit.piv import KEY_TYPE, PivSession, SLOT


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("serial", type=int)
parser.add_argument("payload", type=Path)
args = parser.parse_args()

devices = [device for device, info in list_all_devices() if info.serial == args.serial]
if len(devices) != 1:
    parser.exit(1, f"YubiKey {args.serial} not found\n")

payload = args.payload.read_bytes()
with devices[0].open_connection(SmartCardConnection) as conn:
    piv = PivSession(conn)
    piv.verify_pin(getpass("PIV PIN: "))
    print("Touch your YubiKey...", flush=True)
    der = piv.sign(SLOT.SIGNATURE, KEY_TYPE.ECCP384, payload, hashes.SHA384())

args.payload.with_suffix(".cosig").write_text(base64.b64encode(der).decode("ascii"))
