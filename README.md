# Networking-Ex3
Implementation of Path MTU Discovery in Python as part of a Computer Networks course assignment.
Path MTU Discovery

A Computer Networks course assignment focused on implementing a discover_mtu function to determine the Maximum Transmission Unit (MTU) along a network path to a given destination.

Overview

• Core Functionality: Implemented the discover_mtu logic to probe network packet size limits while preserving the required function signature and return types for automated testing.
• Network Etiquette & Rate Limiting: Incorporated short sleep intervals between outgoing probe packets to prevent network flooding and avoid triggering rate-limiting mechanisms at the destination.
• Modular Design: Structured with clean helper functions to handle packet crafting, response parsing, and search logic.
