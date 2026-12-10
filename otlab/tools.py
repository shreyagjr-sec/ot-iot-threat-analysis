"""Find the Wireshark command-line tools (tshark, dumpcap) on any computer.

Order: an environment variable (TSHARK or DUMPCAP), then the system PATH,
then the usual Windows install folder. The path is returned even if the file
does not exist, so callers can show a clear "not found" message.
"""
import os
import shutil
from pathlib import Path

WINDOWS_DEFAULT = Path(r'C:\Program Files\Wireshark')


def find_tool(name):
    """Return the path of a Wireshark tool such as 'tshark' or 'dumpcap'."""
    configured = os.environ.get(name.upper())
    if configured:
        return Path(configured)
    on_path = shutil.which(name)
    if on_path:
        return Path(on_path)
    return WINDOWS_DEFAULT / (name + '.exe')


TSHARK = find_tool('tshark')
DUMPCAP = find_tool('dumpcap')
