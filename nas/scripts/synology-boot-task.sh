#!/bin/sh
# DSM Task Scheduler -> Create -> Triggered Task -> User-defined script
#   User: root    Event: Boot-up
# Paste the line below as the task's script (or point it at this file).
sysctl -w vm.max_map_count=262144
