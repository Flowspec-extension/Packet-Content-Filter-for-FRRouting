# SPDX-License-Identifier: GPL-2.0-or-later
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize("scenario", range(1, 10))
def test_zebra_flowspec_queue(scenario):
    binary = Path.cwd() / "zebra/test_zebra_flowspec_queue"
    if not binary.is_file():
        pytest.skip("Zebra was not built")
    subprocess.run([str(binary), str(scenario)], check=True, timeout=12)
