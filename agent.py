#!/usr/bin/env python3
"""Entry point for the KVM Edge apply agent. Run as root by kvm-edge-agent.service."""

from kvmedge.agent import main


if __name__ == "__main__":
    main()
