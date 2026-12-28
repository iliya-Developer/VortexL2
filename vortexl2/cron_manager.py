#!/usr/bin/env python3
"""
VortexL2 Cron Manager
Manages automatic restart of port forwarding daemon and EasyTier tunnels via cron jobs.
"""

import subprocess
from typing import Tuple


def _build_cron_schedule(interval_minutes: int) -> Tuple[str, str]:
    """Convert interval in minutes (1-1440) into a valid Vixie cron schedule."""
    if not isinstance(interval_minutes, int) or interval_minutes < 1 or interval_minutes > 1440:
        raise ValueError("Interval must be between 1 and 1440 minutes")

    if interval_minutes == 1440:
        return "0 0 * * *", "every 24 hours"
    if interval_minutes >= 60:
        hours = max(1, min(23, round(interval_minutes / 60)))
        if hours == 1:
            return "0 * * * *", "every hour"
        return f"0 */{hours} * * *", f"every {hours} hours"
    return f"*/{interval_minutes} * * * *", f"every {interval_minutes} minutes"


def get_cron_jobs() -> str:
    """Get current cron jobs for root user."""
    try:
        result = subprocess.run(
            ["crontab", "-l"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            return result.stdout
        return ""
    except Exception:
        return ""


def _write_crontab(content: str) -> Tuple[bool, str]:
    process = subprocess.Popen(
        ["crontab", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    _, stderr = process.communicate(input=content, timeout=5)
    if process.returncode == 0:
        return True, ""
    return False, stderr.strip()


def has_vortexl2_cron() -> bool:
    """Check if VortexL2 auto-restart cron job exists."""
    return "vortexl2-forward-daemon" in get_cron_jobs()


def add_auto_restart_cron(interval_minutes: int = 60) -> Tuple[bool, str]:
    """Add cron job to restart port forwarding daemon periodically."""
    try:
        schedule, description = _build_cron_schedule(interval_minutes)
        existing_cron = get_cron_jobs()
        lines = [
            line for line in existing_cron.split("\n")
            if "vortexl2-forward-daemon" not in line and line.strip()
        ]
        lines.append(f"{schedule} systemctl restart vortexl2-forward-daemon >/dev/null 2>&1")
        ok, err = _write_crontab("\n".join(lines) + "\n")
        if ok:
            return True, f"Auto-restart configured to run {description}"
        return False, f"Failed to update crontab: {err}"
    except Exception as e:
        return False, f"Error setting up cron job: {e}"


def remove_auto_restart_cron() -> Tuple[bool, str]:
    """Remove VortexL2 auto-restart cron job."""
    try:
        existing_cron = get_cron_jobs()
        if "vortexl2-forward-daemon" not in existing_cron:
            return True, "No auto-restart cron job found (already disabled)"

        lines = [
            line for line in existing_cron.split("\n")
            if "vortexl2-forward-daemon" not in line and line.strip()
        ]
        new_cron = "\n".join(lines) + "\n" if lines else ""
        ok, err = _write_crontab(new_cron)
        if ok:
            return True, "Auto-restart cron job removed"
        return False, f"Failed to update crontab: {err}"
    except Exception as e:
        return False, f"Error removing cron job: {e}"


def _describe_cron_line(line: str) -> str:
    parts = line.split()
    if len(parts) >= 5:
        minute, hour = parts[0], parts[1]
        if minute == "0" and hour == "0":
            return "Every 24 hours"
        if minute == "0" and hour == "*":
            return "Every hour"
        if minute == "0" and hour.startswith("*/"):
            return f"Every {hour[2:]} hours"
        if minute.startswith("*/"):
            return f"Every {minute[2:]} minutes"
        return f"Custom schedule: {' '.join(parts[:5])}"
    return "Enabled"


def get_auto_restart_status() -> Tuple[bool, str]:
    """Get status of auto-restart cron job."""
    for line in get_cron_jobs().split("\n"):
        if "vortexl2-forward-daemon" in line:
            return True, _describe_cron_line(line)
    return False, "Disabled"


# ============================================
# EasyTier Tunnel Auto-Restart Cron
# ============================================

def has_easytier_cron() -> bool:
    """Check if EasyTier tunnel auto-restart cron job exists."""
    return "vortexl2-easytier" in get_cron_jobs()


def add_easytier_cron(interval_minutes: int = 60) -> Tuple[bool, str]:
    """Add cron job to restart all EasyTier tunnel services periodically."""
    try:
        schedule, description = _build_cron_schedule(interval_minutes)
        existing_cron = get_cron_jobs()
        lines = [
            line for line in existing_cron.split("\n")
            if "vortexl2-easytier" not in line and line.strip()
        ]
        cmd = 'for svc in /etc/systemd/system/vortexl2-easytier-*.service; do [ -f "$svc" ] && systemctl restart "$(basename "$svc")"; done'
        lines.append(f"{schedule} {cmd} >/dev/null 2>&1")
        ok, err = _write_crontab("\n".join(lines) + "\n")
        if ok:
            return True, f"EasyTier auto-restart configured to run {description}"
        return False, f"Failed to update crontab: {err}"
    except Exception as e:
        return False, f"Error setting up cron job: {e}"


def remove_easytier_cron() -> Tuple[bool, str]:
    """Remove EasyTier tunnel auto-restart cron job."""
    try:
        existing_cron = get_cron_jobs()
        if "vortexl2-easytier" not in existing_cron:
            return True, "No EasyTier auto-restart cron job found (already disabled)"

        lines = [
            line for line in existing_cron.split("\n")
            if "vortexl2-easytier" not in line and line.strip()
        ]
        new_cron = "\n".join(lines) + "\n" if lines else ""
        ok, err = _write_crontab(new_cron)
        if ok:
            return True, "EasyTier auto-restart cron job removed"
        return False, f"Failed to update crontab: {err}"
    except Exception as e:
        return False, f"Error removing cron job: {e}"


def get_easytier_cron_status() -> Tuple[bool, str]:
    """Get status of EasyTier tunnel auto-restart cron job."""
    for line in get_cron_jobs().split("\n"):
        if "vortexl2-easytier" in line:
            return True, _describe_cron_line(line)
    return False, "Disabled"
