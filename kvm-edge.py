#!/usr/bin/python3 -I
"""The `kvm-edge` command: installed as /usr/local/sbin/kvm-edge, a link to /opt/kvm-edge/kvm-edge.py."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from kvmedge.updater import main  # noqa: E402

sys.exit(main())
