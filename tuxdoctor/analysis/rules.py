"""Known Linux error patterns, each with a plain-language explanation.

Each Rule turns one recognisable log line into an incident:
  title       short headline shown in lists
  explanation what happened and what it means for the user
  origin      which part of the system produced it
  suggestions "Description: command" — the command part gets a Copy button

Text fields are format strings filled from the regex's named groups plus
{proc} (process name), {pid}, {unit} and {program} (plain name of the logger).
Rules are tried in order; put specific patterns before general ones.
"""
from __future__ import annotations

import re
from functools import lru_cache
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..models import Category, Severity
from .knowledge import NVIDIA_XID, describe_module, describe_signal

C, S = Category, Severity


@dataclass
class Rule:
    id: str
    pattern: re.Pattern
    category: Optional[Category]          # None = known noise, never shown
    severity: Optional[Severity]          # None = use the log priority
    title: str = ""
    explanation: str = ""
    origin: str = ""
    suggestions: tuple[str, ...] = ()
    kernel_only: bool = False
    refine: Optional[Callable[[dict], None]] = field(default=None, repr=False)


def R(id, pattern, category, severity, title="", explanation="", origin="", suggestions=(),
      kernel_only=False, refine=None) -> Rule:
    return Rule(id, re.compile(pattern, re.IGNORECASE), category, severity, title, explanation,
                origin, tuple(suggestions), kernel_only, refine)


# ── refine hooks: compute extra fields from the match ────────────────────────

def _gpu_vendor(ctx: dict) -> None:
    text = ctx["_message"].lower()
    for key in ("amdgpu", "radeon", "i915", "xe ", "nouveau", "nvidia", "nvrm"):
        if key in text:
            ctx["driver"] = describe_module("nvidia" if key == "nvrm" else key.strip())
            return
    ctx["driver"] = "the graphics driver"


def _nvidia_xid(ctx: dict) -> None:
    ctx["xid_meaning"] = NVIDIA_XID.get(ctx.get("xid", ""), "the NVIDIA driver reported a GPU error")
    if ctx.get("xid") in ("48", "79", "32"):
        ctx["_severity"] = S.CRITICAL


def _service_exit(ctx: dict) -> None:
    sig = "SIG" + ctx.get("sig", "").upper()
    if sig in ("SIGTERM", "SIGINT", "SIGHUP", "SIGPIPE"):
        ctx["_ignore"] = True  # normal stop request, not a failure
        return
    name, meaning = describe_signal(sig)
    ctx["signal_name"], ctx["signal_meaning"] = name, meaning
    if ctx.get("code") == "dumped":
        ctx["_category"] = C.APPLICATION_CRASH


_RESULTS = {
    "exit-code": "the program quit and reported an error",
    "signal": "the program was stopped by a signal (crash or forced stop)",
    "core-dump": "the program crashed",
    "timeout": "the program took too long to start or stop, so systemd gave up on it",
    "watchdog": "the program stopped responding to systemd's health check",
    "start-limit-hit": "the program kept failing, so systemd stopped retrying",
    "resources": "systemd could not prepare what the program needs (a missing file, folder, user or device)",
    "oom-kill": "the program was killed because the system ran out of memory",
    "protocol": "the program did not tell systemd it had started correctly",
    "exec-condition": "a start condition of the program was not met",
}


def _failed_result(ctx: dict) -> None:
    ctx["result_meaning"] = _RESULTS.get(ctx.get("result", ""), f"it ended with result '{ctx.get('result')}'")
    if ctx.get("result") == "oom-kill":
        ctx["_category"] = C.MEMORY_OOM


def _warn_location(ctx: dict) -> None:
    path = ctx.get("file", "")
    module = re.search(r"\[(\w+)\]", ctx["_message"])
    for prefix, cat in (("drivers/gpu", C.GPU_GRAPHICS), ("fs/", C.STORAGE_FILESYSTEM),
                        ("drivers/nvme", C.STORAGE_FILESYSTEM), ("drivers/ata", C.STORAGE_FILESYSTEM),
                        ("net/", C.NETWORK), ("drivers/net", C.NETWORK), ("mm/", C.MEMORY_OOM)):
        if path.startswith(prefix):
            ctx["_category"] = cat
            break
    ctx["where"] = describe_module(module.group(1)) if module else f"kernel source file {path}"


def _edac(ctx: dict) -> None:
    if ctx.get("kind", "").upper() == "UE":
        ctx["_severity"] = S.CRITICAL
        ctx["kind_text"] = "an uncorrectable memory error — data in RAM was damaged"
    else:
        ctx["kind_text"] = "a corrected memory error — ECC fixed it, but repeated ones mean a RAM stick is failing"


def _aer(ctx: dict) -> None:
    if ctx.get("kind", "").lower().startswith("corrected"):
        ctx["_severity"] = S.INFO
        ctx["kind_text"] = ("a corrected error: the hardware fixed it automatically. Common and mostly "
                            "harmless, but floods of these can slow the system")
    else:
        ctx["kind_text"] = "an uncorrected error: data on the bus was lost and the device may stop working"


def _wifi_driver(ctx: dict) -> None:
    m = re.match(r"(\w+)", ctx["_message"])  # kernel lines start with the driver name
    ctx["driver"] = describe_module(m.group(1)) if m else "the Wi-Fi driver"


def _short_scope(ctx: dict) -> None:
    ctx["scope"] = ctx.get("scope", "").rstrip("/").rsplit("/", 1)[-1]


def _segfault(ctx: dict) -> None:
    lib = ctx.get("lib") or ""
    ctx["where"] = f"inside {lib}" if lib and lib != ctx.get("proc") else f"inside {ctx.get('proc')} itself"


@lru_cache(maxsize=1)
def _cpu_vendor() -> str:
    """'amd', 'intel' or '' (unknown)."""
    try:
        text = open("/proc/cpuinfo", encoding="utf-8", errors="replace").read(4096)
    except OSError:
        return ""
    return "amd" if "AuthenticAMD" in text else "intel" if "GenuineIntel" in text else ""


def _kvm(ctx: dict) -> None:
    module, cpu = ctx.get("vendor", "").lower(), _cpu_vendor()
    if cpu and cpu != module:
        ctx["_ignore"] = True  # kvm_intel on an AMD CPU (or the reverse) always prints this
        return
    ctx["tech"] = "AMD-V / SVM" if module == "amd" else "Intel VT-x"


# ── the rules ────────────────────────────────────────────────────────────────

SUGGEST_PREV_BOOT = "Read the end of the previous boot's log: journalctl -b -1 -e"
SUGGEST_KERNEL_LOG = "Show kernel errors from this boot: journalctl -k -b -p warning"

RULES: list[Rule] = [
    # Noise: parts of bigger reports, or harmless chatter. Never shown on their own.
    R("noise_oom_detail", r"invoked oom-killer|oom-kill:constraint|^Mem-Info:|oom_reaper|"
      r"Tasks state \(memory values|^\[\s*pid\s*\]", None, None),
    R("noise_taint", r"taints kernel|module verification failed|Disabling lock debugging", None, None),
    R("noise_amdgpu_procinfo", r"amdgpu.*Process information: process", None, None),
    R("noise_harmless", r"VM memory stats for proc .* is non-zero when fini|virt/tdx: TDX not supported|"
      r"nl80211: kernel reports: multicast RX registrations are not supported|"
      r"gkr-pam: unable to locate daemon control file", None, None),

    # ── kernel crashes ──
    R("kernel_panic", r"Kernel panic - not syncing:?\s*(?P<reason>.*)", C.KERNEL_HARDWARE, S.CRITICAL,
      "Kernel panic: {reason}",
      "The Linux kernel hit an error it could not recover from and stopped the whole computer "
      "(reason given: \"{reason}\"). Everything that was running was lost, and the PC froze or rebooted.",
      "{program} — the lines just before the panic name the driver involved",
      [SUGGEST_PREV_BOOT,
       "List kernels installed (try an LTS kernel if this repeats): ls /boot",
       "Test your RAM if panics repeat: memtester or MemTest86+ from a USB stick"],
      kernel_only=True),
    R("soft_lockup", r"soft lockup - CPU#(?P<cpu>\d+) stuck for (?P<secs>\d+)s!\s*\[(?P<task>[^\]]+)\]",
      C.TIMEOUTS_HANGS, S.CRITICAL,
      "CPU {cpu} stuck for {secs}s ({task})",
      "A processor core was stuck running '{task}' inside the kernel for {secs} seconds without a break. "
      "While this happens the desktop freezes or stutters. It is almost always a driver bug.",
      "{program} — the task '{task}'; the call trace below names the driver",
      [SUGGEST_KERNEL_LOG, "Check CPU temperatures: sensors"], kernel_only=True),
    R("hard_lockup", r"(?:Watchdog detected )?hard LOCKUP on cpu (?P<cpu>\d+)", C.TIMEOUTS_HANGS, S.CRITICAL,
      "CPU {cpu} completely locked up",
      "A processor core stopped responding entirely, even to interrupts. The system usually freezes "
      "hard. Causes: driver bugs, unstable overclocks or undervolts, or failing hardware.",
      "{program} (CPU {cpu})",
      [SUGGEST_PREV_BOOT, "Reset BIOS overclock/undervolt/XMP settings to default and test again: "],
      kernel_only=True),
    R("rcu_stall", r"rcu: INFO: rcu_\w+ (?:self-)?detected (?:expedited )?stalls?", C.TIMEOUTS_HANGS, S.ERROR,
      "Kernel stall detected (RCU)",
      "Part of the kernel waited far too long for a CPU to respond. You may notice freezes or "
      "stutter. It usually comes from a driver busy-looping, or from very heavy load.",
      "{program}", [SUGGEST_KERNEL_LOG], kernel_only=True),
    R("hung_task", r"task (?P<task>[^\s:]+):(?P<tpid>\d+) blocked for more than (?P<secs>\d+) seconds",
      C.TIMEOUTS_HANGS, S.ERROR,
      "'{task}' hung for over {secs}s",
      "The program '{task}' waited more than {secs} seconds for the kernel (usually a disk, USB drive, "
      "network share or a driver) and could not continue. Programs depending on it appear frozen.",
      "the program '{task}', waiting on a kernel driver or a storage device",
      ["Check disks for errors: journalctl -k -b | grep -iE 'i/o error|ata|nvme|usb'",
       "List mounted network shares: findmnt -t nfs,nfs4,cifs,smb3,fuse.sshfs"],
      kernel_only=True),
    R("kernel_bug", r"\bBUG: (?P<what>(?!soft lockup).+)", C.KERNEL_HARDWARE, S.CRITICAL,
      "Kernel bug: {what}",
      "Code inside the kernel did something it never should ({what}). The kernel stopped the affected "
      "task. The system may be unstable until you reboot.",
      "{program} — see the call trace for the driver involved",
      [SUGGEST_KERNEL_LOG, "Check which kernel you run (and update it): uname -r"], kernel_only=True),
    R("kernel_oops", r"\bOops\b|general protection fault(?!.*traps)|Unable to handle (?:kernel )?"
      r"(?:NULL pointer dereference|paging request)", C.KERNEL_HARDWARE, S.CRITICAL,
      "Kernel crash (Oops)",
      "A part of the kernel — usually a driver — crashed. The kernel killed the task that was running "
      "it. Things using that driver (screen, Wi-Fi, a USB device…) may stop working until reboot.",
      "{program} — see the call trace for the driver involved",
      [SUGGEST_KERNEL_LOG, "Check which kernel you run (and update it): uname -r"], kernel_only=True),
    R("kernel_warn", r"WARNING: CPU: \d+ PID: \d+ at (?P<file>\S+)", C.KERNEL_HARDWARE, S.WARNING,
      "Kernel warning in {file}",
      "The kernel noticed a situation that should never happen and printed a warning with a call "
      "trace. The system kept running, but it points to a bug in {where}.",
      "{where}", [SUGGEST_KERNEL_LOG], kernel_only=True, refine=_warn_location),

    # ── memory ──
    R("memcg_oom", r"Memory cgroup out of memory: Killed process (?P<vpid>\d+) \((?P<victim>[^)]+)\)",
      C.MEMORY_OOM, S.ERROR, "Memory limit reached: '{victim}' was killed",
      "'{victim}' hit the memory limit set for its group (a container, a systemd service limit or a "
      "sandbox) and was killed. The rest of the system still had memory.",
      "a memory limit (cgroup) on that program's container or service",
      ["Show memory limits of services: systemctl show -p MemoryMax --all | grep -v infinity"],
      kernel_only=True),
    R("oom_kill", r"Out of memory(?: \(oom_kill_allocating_task\))?: Kill(?:ed)? process (?P<vpid>\d+) "
      r"\((?P<victim>[^)]+)\)", C.MEMORY_OOM, S.ERROR,
      "Out of memory: '{victim}' was killed",
      "Your computer ran out of RAM (and swap). To keep the system alive, the kernel force-closed "
      "'{victim}' (PID {vpid}), which was using the most memory. Unsaved work in it was lost.",
      "the kernel's out-of-memory killer, which picked '{victim}'",
      ["See memory and swap right now: free -h",
       "Find the biggest memory users: ps aux --sort=-%mem | head -n 15",
       "Check if you have swap or zram: swapon --show"], kernel_only=True),
    R("oomd", r"Killed (?P<scope>\S+) due to (?P<why>memory pressure|memory used|swap used).*", C.MEMORY_OOM,
      S.ERROR, "Memory pressure: {scope} was stopped",
      "Memory was running so low that the system was about to freeze, so systemd-oomd stopped "
      "{scope} ({why}). This protects the desktop, but that app or service lost its state.",
      "systemd-oomd (stops programs when memory runs low)",
      ["See memory and swap right now: free -h", "See what oomd watches: oomctl"], refine=_short_scope),
    R("earlyoom", r"sending SIG\w+ to process (?P<vpid>\d+) (?:uid \d+ )?\"?(?P<victim>[^\":]+)",
      C.MEMORY_OOM, S.ERROR, "Low memory: earlyoom stopped '{victim}'",
      "Memory was almost full, so earlyoom stopped '{victim}' before the whole system froze. "
      "Unsaved work in it was lost.", "earlyoom (stops programs when memory runs low)",
      ["See memory and swap right now: free -h"]),

    R("page_alloc_fail", r"(?P<task>[^\s:]+): page allocation failure: order:(?P<order>\d+)", C.MEMORY_OOM,
      S.WARNING, "Memory almost full: kernel could not get RAM for '{task}'",
      "The kernel needed a piece of RAM for '{task}' and none was free at that moment, so RAM was "
      "nearly full. The kernel usually recovers by itself; this message alone did not close any "
      "program. If it repeats, a program uses most of your RAM, or swap/zram cannot keep up. The "
      "memory report below shows how full each memory zone was.",
      "the kernel's memory manager, while running '{task}'",
      ["See memory and swap right now: free -h",
       "Find the biggest memory users: ps aux --sort=-%mem | head -n 15",
       "Check your swap and zram: swapon --show"], kernel_only=True),

    # ── programs crashing (kernel side) ──
    R("segfault", r"(?P<proc>[^\s\[]+)\[(?P<spid>\d+)\]: segfault at \w+ ip \w+ sp \w+ error \w+"
      r"(?: in (?P<lib>[^\[\s]+))?", C.APPLICATION_CRASH, S.ERROR,
      "'{proc}' crashed (segmentation fault)",
      "The program '{proc}' tried to use memory it was not allowed to touch, so the kernel stopped it. "
      "The faulty code was {where}. This is a bug in that software, not something you did.",
      "the program '{proc}', crashing {where}",
      ["Show recorded crashes: coredumpctl list --since=-7d"], kernel_only=True, refine=_segfault),
    R("trap", r"traps: (?P<proc>[^\s\[]+)\[(?P<spid>\d+)\] (?P<kind>general protection fault|"
      r"trap invalid opcode|trap divide error|trap int3)", C.APPLICATION_CRASH, S.ERROR,
      "'{proc}' crashed ({kind})",
      "The program '{proc}' did something the processor refused ({kind}) and was stopped. This is "
      "a bug in that program or a library it uses (or, for 'invalid opcode', software built for a newer CPU).",
      "the program '{proc}'", ["Show recorded crashes: coredumpctl list --since=-7d"], kernel_only=True),

    # ── graphics ──
    R("gpu_ring_timeout", r"(?:amdgpu|radeon).*ring (?P<ring>\S+) timeout", C.GPU_GRAPHICS, S.CRITICAL,
      "GPU stopped responding ({ring})",
      "The graphics card was given work on its '{ring}' queue and never finished it. The screen "
      "usually freezes; the driver then resets the GPU, and games or the desktop may crash or go black.",
      "{driver} and the graphics card",
      ["Show GPU errors from this boot: journalctl -k -b | grep -iE 'amdgpu|drm'",
       "Show GPU errors from the previous boot: journalctl -k -b -1 | grep -iE 'amdgpu|drm'",
       "Check which kernel and Mesa versions you run: uname -r"], kernel_only=True, refine=_gpu_vendor),
    R("gpu_reset", r"(?:amdgpu|radeon|i915|xe).*(?:GPU reset|GPU recovery|resetting chip|Resetting rcs|"
      r"GT\d+: reset)", C.GPU_GRAPHICS, S.ERROR,
      "GPU was reset",
      "The graphics driver had to restart the GPU after it hung. Running games or apps using the GPU "
      "often crash, and the desktop may flicker or restart.",
      "{driver}", ["Show GPU errors from this boot: journalctl -k -b | grep -iE 'gpu|drm'"],
      kernel_only=True, refine=_gpu_vendor),
    R("i915_hang", r"GPU HANG: ecode \S+, in (?P<proc>[^\s\[]+) \[(?P<hpid>\d+)\]", C.GPU_GRAPHICS, S.ERROR,
      "Intel GPU hang caused by '{proc}'",
      "The Intel graphics chip stopped responding while running work from '{proc}'. The screen may "
      "freeze for a moment and that program may crash.",
      "the Intel graphics driver, triggered by '{proc}'",
      ["Show GPU errors from this boot: journalctl -k -b | grep -iE 'i915|xe|drm'"], kernel_only=True),
    R("nvidia_xid", r"NVRM: Xid \(PCI:(?P<pci>[^)]+)\): (?P<xid>\d+)", C.GPU_GRAPHICS, S.ERROR,
      "NVIDIA GPU error (Xid {xid})",
      "The NVIDIA driver reported error code {xid}: {xid_meaning}.",
      "the NVIDIA proprietary graphics driver / the GPU at PCI {pci}",
      ["Show NVIDIA errors: journalctl -k -b | grep -i nvrm",
       "Check driver version and GPU status: nvidia-smi"], kernel_only=True, refine=_nvidia_xid),
    R("nouveau_fault", r"nouveau .*(?:fifo|gr|mmu).*(?:fault|timeout|error)", C.GPU_GRAPHICS, S.ERROR,
      "NVIDIA GPU error (nouveau)",
      "The open-source NVIDIA driver (nouveau) lost track of the GPU. Nouveau has limited support "
      "for many cards; freezes and glitches are common.",
      "the open-source NVIDIA driver (nouveau)",
      ["Check which driver your GPU uses: lspci -k | grep -A3 -i vga"], kernel_only=True),
    R("display_timeout", r"(?:flip_done timed out|commit wait timed out|hw_done or flip_done timed out|"
      r"\*ERROR\* \[CRTC:\d+:[^\]]+\] .*timed out)", C.GPU_GRAPHICS, S.ERROR,
      "Display update timed out",
      "The graphics driver asked the screen to show a new frame and it did not happen in time. "
      "You may see a frozen picture, flicker, or a monitor that goes black for a moment.",
      "{driver} (display output)", ["Show display errors: journalctl -k -b | grep -i drm"],
      kernel_only=True, refine=_gpu_vendor),
    R("xorg_fatal", r"Fatal server error|\(EE\) Backtrace", C.GPU_GRAPHICS, S.ERROR,
      "X server crashed",
      "The Xorg display server crashed, which ends the graphical session and every open window.",
      "the Xorg display server",
      ["Read the X server log: less ~/.local/share/xorg/Xorg.0.log"]),

    # ── hardware ──
    R("kvm_unsupported", r"kvm_(?P<vendor>intel|amd): (?:VMX|SVM) (?:not supported|disabled)",
      C.KERNEL_HARDWARE, S.INFO, "Hardware virtualization is off",
      "The virtual machine module (KVM) found that hardware virtualization ({tech}) is not available. "
      "Usually it is switched off in the BIOS/UEFI. This only matters if you want to run virtual "
      "machines (virt-manager, GNOME Boxes, VirtualBox).",
      "the KVM virtualization module",
      ["Count CPU threads that offer it (0 = off or unsupported): grep -cE 'vmx|svm' /proc/cpuinfo",
       "Turn it on in BIOS/UEFI: look for 'SVM Mode' (AMD) or 'Intel Virtualization Technology' (Intel): "],
      kernel_only=True, refine=_kvm),
    R("amdgpu_overdrive", r"amdgpu: Overdrive is enabled", C.GPU_GRAPHICS, S.INFO,
      "GPU overclocking (Overdrive) is enabled",
      "The AMD graphics driver allows changing GPU clocks and voltages, because the kernel option "
      "amdgpu.ppfeaturemask turns on Overdrive (tools like LACT or CoreCtrl ask for this). This is a "
      "notice, not an error. If you get GPU crashes or freezes, reset any GPU overclock or undervolt first.",
      "the AMD graphics driver (amdgpu)",
      ["See whether the option is set: cat /proc/cmdline"], kernel_only=True),
    R("mce_logged", r"Machine check events logged", C.KERNEL_HARDWARE, S.WARNING,
      "CPU logged machine check events",
      "The processor recorded corrected hardware errors. One-offs can happen; repeats point to heat, "
      "instability or failing hardware.", "the CPU / memory hardware",
      ["Decode them (needs rasdaemon): ras-mc-ctl --errors"], kernel_only=True),
    R("mce", r"mce: \[Hardware Error\]:?\s*(?P<detail>.*)", C.KERNEL_HARDWARE, S.CRITICAL,
      "CPU reported a hardware error",
      "Your processor reported a hardware error (Machine Check). Common causes: overheating, an "
      "unstable overclock/undervolt or memory profile (XMP/EXPO), failing RAM, or a CPU/motherboard fault.",
      "the CPU / memory hardware",
      ["Decode it (needs rasdaemon): ras-mc-ctl --errors", "Check CPU temperatures: sensors",
       "Reset BIOS overclock and memory profile (XMP/EXPO) to default, then test again: "],
      kernel_only=True),
    R("edac", r"EDAC \S+: (?P<n>\d+) (?P<kind>CE|UE)\b", C.KERNEL_HARDWARE, S.WARNING,
      "Memory (RAM) error",
      "The memory controller found {kind_text}.", "a RAM module (EDAC memory error reporting)",
      ["Show memory error counts: grep . /sys/devices/system/edac/mc/mc*/*_count"],
      kernel_only=True, refine=_edac),
    R("pcie_aer", r"AER: (?:Multiple )?(?P<kind>Corrected|Uncorrected \((?:Non-)?Fatal\)) error", C.KERNEL_HARDWARE,
      S.ERROR, "PCIe bus error ({kind})",
      "A device on the PCIe bus (graphics card, SSD, Wi-Fi card…) reported {kind_text}.",
      "a PCIe device — the line after this one names it",
      ["Identify PCIe devices: lspci -nn"], kernel_only=True, refine=_aer),
    R("thermal_throttle", r"temperature (?:is )?above threshold|cpu clock throttled", C.KERNEL_HARDWARE,
      S.WARNING, "CPU overheated and slowed down",
      "The processor got too hot and lowered its speed to protect itself. Expect lag during heavy work. "
      "Usually dust, a dried-out cooler paste, a failing fan, or a laptop on a soft surface.",
      "the CPU temperature sensor", ["Check temperatures and fans: sensors"], kernel_only=True),
    R("thermal_critical", r"critical temperature reached|Critical temperature reached", C.KERNEL_HARDWARE,
      S.CRITICAL, "Critical temperature — emergency shutdown",
      "A component reached a dangerous temperature, so the system shut down to prevent damage.",
      "a temperature sensor (CPU, GPU or chipset)", ["Check temperatures and fans: sensors"]),
    R("acpi_bug", r"ACPI (?:BIOS )?(?:Error|Warning)|ACPI: \S+ .*AE_\w+", C.KERNEL_HARDWARE, S.INFO,
      "Firmware (ACPI) table warning",
      "Your BIOS/UEFI firmware contains a small mistake that Linux works around. This is extremely "
      "common and almost always harmless — you can usually ignore it.",
      "your computer's BIOS/UEFI firmware",
      ["Check for a BIOS update from your PC or motherboard maker: cat /sys/class/dmi/id/bios_version"],
      kernel_only=True),
    R("firmware_missing", r"(?:Direct firmware load for (?P<fw>\S+) failed|failed to load firmware"
      r"(?: file)? ?(?P<fw2>\S*))", C.KERNEL_HARDWARE, S.WARNING,
      "Missing firmware file {fw}{fw2}",
      "A driver needed a firmware file that is not installed. The device it belongs to may work "
      "partly or not at all (often Wi-Fi, Bluetooth, GPU or webcam). If everything works, ignore it.",
      "a device driver looking for firmware",
      ["Install your distro's 'linux-firmware' package (name may vary): "], kernel_only=True),
    R("usb_enum", r"usb (?P<port>\S+): (?:device descriptor read/\w+, error -?\d+|device not accepting "
      r"address \d+, error -?\d+|unable to enumerate USB device|device not responding to setup address)",
      C.KERNEL_HARDWARE, S.WARNING, "USB device on port {port} failed to connect",
      "A USB device was plugged in (or woke up) but did not answer correctly, so it was not set up. "
      "Usually a bad cable, a loose port, a hub without enough power, or a failing device.",
      "the USB device on port {port}", ["List USB devices: lsusb -t"], kernel_only=True),

    # ── storage ──
    R("io_error", r"(?:blk_update_request: )?(?:critical )?(?:medium |I/O |)error, dev (?P<dev>\w+), sector "
      r"(?P<sector>\d+)", C.STORAGE_FILESYSTEM, S.ERROR,
      "Disk read/write error on {dev}",
      "The kernel could not read or write sector {sector} on disk {dev}. Data stored there may be "
      "unreadable. Repeats usually mean a failing disk, a loose cable, or a bad USB stick or SD card.",
      "the disk {dev}",
      ["Check disk health (needs root): sudo smartctl -a /dev/{dev}", "List disks: lsblk -o NAME,MODEL,SIZE"],
      kernel_only=True),
    R("buffer_io", r"Buffer I/O error on (?:dev|device) (?P<dev>\w+)", C.STORAGE_FILESYSTEM, S.ERROR,
      "Disk read/write error on {dev}",
      "A read or write on {dev} failed. If this is a USB stick that was pulled out, ignore it; "
      "otherwise the disk or its cable may be failing.", "the disk {dev}",
      ["Check disk health (needs root): sudo smartctl -a /dev/{dev}"], kernel_only=True),
    R("ata_error", r"ata(?P<port>\d+(?:\.\d+)?): (?:exception Emask|failed command|hard resetting link|"
      r"COMRESET failed|SError|link is slow to respond)", C.STORAGE_FILESYSTEM, S.ERROR,
      "SATA connection problem (port ata{port})",
      "The connection to a SATA drive had errors and had to be reset. Usually a loose or bad SATA "
      "cable, a power connector, or a failing drive.", "the SATA drive on port ata{port}",
      ["See which disk is on that port: ls -l /sys/block/*/device | grep ata{port}",
       "Check disk health (needs root): sudo smartctl -a /dev/sda"], kernel_only=True),
    R("nvme_fail", r"nvme.*(?:I/O \d+ QID \d+ timeout|controller is down|Device not ready|"
      r"Removing after probe failure|Does your device have a faulty power saving mode)",
      C.STORAGE_FILESYSTEM, S.CRITICAL, "NVMe SSD stopped responding",
      "Your NVMe SSD stopped answering the system. Programs freeze and the system may become read-only "
      "or crash. Often caused by buggy SSD power saving (APST); sometimes by a failing SSD.",
      "the NVMe SSD",
      ["Check SSD health (needs root): sudo smartctl -a /dev/nvme0",
       "Common fix: add this kernel parameter, then reboot: nvme_core.default_ps_max_latency_us=0"],
      kernel_only=True),
    R("fs_readonly", r"Remounting filesystem read-only|remounted? (?:filesystem )?read-only|"
      r"forced shutdown|Filesystem has been shut down", C.STORAGE_FILESYSTEM, S.CRITICAL,
      "File system switched to read-only",
      "The file system found damage and switched to read-only to protect your data. Saving files "
      "fails until it is repaired and the PC is rebooted.", "{program} (file system driver)",
      ["Show file system errors: journalctl -k -b | grep -iE 'ext4|btrfs|xfs'",
       "Repair from a live USB (unmounted disk): fsck /dev/<partition>"], kernel_only=True),
    R("ext4_error", r"EXT4-fs (?:error|warning) \(device (?P<dev>\w+)\): (?P<detail>.*)", C.STORAGE_FILESYSTEM,
      S.ERROR, "ext4 file system problem on {dev}",
      "The ext4 file system on {dev} found something inconsistent ({detail}). Files may be damaged.",
      "the ext4 file system on {dev}",
      ["Repair from a live USB (unmounted disk): fsck -f /dev/{dev}",
       "Check disk health (needs root): sudo smartctl -a /dev/{dev}"], kernel_only=True),
    R("btrfs_csum", r"BTRFS .*(?:csum failed|checksum error|csum mismatch)", C.STORAGE_FILESYSTEM, S.ERROR,
      "Btrfs found corrupted data",
      "Btrfs checks every block it reads, and a block did not match its checksum — the data on disk "
      "is damaged. Common causes: failing disk, bad RAM, or a bad cable.", "the Btrfs file system",
      ["Show Btrfs error counters: sudo btrfs device stats /",
       "Check the whole file system: sudo btrfs scrub start -B /"], kernel_only=True),
    R("btrfs_error", r"BTRFS (?:error|critical|warning) \(device (?P<dev>[\w-]+)[^)]*\):? (?P<detail>.*)",
      C.STORAGE_FILESYSTEM, S.ERROR, "Btrfs problem on {dev}",
      "The Btrfs file system on {dev} reported a problem: {detail}.", "the Btrfs file system on {dev}",
      ["Show Btrfs error counters: sudo btrfs device stats /"], kernel_only=True),
    R("xfs_error", r"XFS \((?P<dev>[\w-]+)\): (?:Corruption|metadata I/O error|Metadata corruption)",
      C.STORAGE_FILESYSTEM, S.ERROR, "XFS file system damage on {dev}",
      "The XFS file system on {dev} found damaged data.", "the XFS file system on {dev}",
      ["Repair from a live USB (unmounted disk): xfs_repair /dev/{dev}"], kernel_only=True),
    R("smart_fail", r"Device: (?P<dev>\S+).*(?:FAILED|Prefailure|Currently unreadable|Offline uncorrectable)",
      C.STORAGE_FILESYSTEM, S.CRITICAL, "Disk health warning for {dev}",
      "The disk's own health monitor (SMART) reports problems. Back up important files now — "
      "the disk may be failing.", "smartd (disk health monitor) for {dev}",
      ["Check disk health (needs root): sudo smartctl -a {dev}"]),
    R("disk_full", r"No space left on device", C.STORAGE_FILESYSTEM, S.ERROR,
      "Disk full",
      "A program could not write a file because the disk or partition is full. Programs may "
      "misbehave and settings may not save.", "{program}",
      ["See free space: df -h", "Find big folders in your home: du -h -d1 ~ | sort -h | tail"]),
    R("fsck_unclean", r"(?:was not cleanly unmounted|contains a file system with errors|recovering journal)",
      C.BOOT_SHUTDOWN, S.WARNING, "Disk check after an unclean shutdown",
      "A disk was not closed properly last time (crash, freeze or power loss), so it was checked "
      "and repaired at boot.", "{program}", [SUGGEST_PREV_BOOT]),

    # ── systemd / services ──
    R("svc_dumped", r"(?P<unit>\S+?\.(?:service|scope)): Main process exited, code=(?P<code>dumped|killed), "
      r"status=\d+/(?P<sig>\w+)", C.SERVICES, S.ERROR,
      "{unit} crashed ({signal_name})",
      "The background service {unit} stopped unexpectedly: {signal_meaning}",
      "the service {unit}",
      ["Show its log: journalctl -b -u {unit}", "Show recorded crashes: coredumpctl list --since=-7d"],
      refine=_service_exit),
    R("svc_start_limit", r"(?P<unit>\S+?\.\w+): (?:Start request repeated too quickly|Failed with result "
      r"'start-limit-hit')", C.SERVICES, S.ERROR,
      "{unit} kept failing and was given up",
      "systemd tried to start {unit} several times in a row, it failed each time, so systemd stopped "
      "trying. The feature it provides is not running.", "the service {unit}",
      ["Show why it failed: journalctl -b -u {unit}", "See its status: systemctl status {unit}"]),
    R("svc_failed_result", r"(?P<unit>\S+?\.(?:service|socket|mount|timer|scope|swap)): Failed with result "
      r"'(?P<result>[^']+)'", C.SERVICES, S.ERROR,
      "{unit} failed",
      "{unit} stopped working because {result_meaning}.", "the service {unit}",
      ["Show why it failed: journalctl -b -u {unit}", "See its status: systemctl status {unit}"],
      refine=_failed_result),
    R("svc_timeout", r"(?P<unit>\S+?\.\w+): (?:Start|Stop|start|stop) operation timed out",
      C.TIMEOUTS_HANGS, S.ERROR, "{unit} timed out",
      "{unit} took too long to start or stop, so systemd gave up waiting. This often makes boot or "
      "shutdown slow (the '90 seconds' wait).", "the service {unit}",
      ["Show its log: journalctl -b -u {unit}", "Find slow boot steps: systemd-analyze blame"]),
    R("device_timeout", r"Timed out waiting for device (?P<dev>.+?)\.?$", C.BOOT_SHUTDOWN, S.ERROR,
      "Boot waited for a missing disk: {dev}",
      "During boot, the system waited for {dev}, but it never showed up. Usually /etc/fstab or "
      "/etc/crypttab lists a drive that was removed, reformatted or renamed. Boot is slowed or stops "
      "in emergency mode.", "systemd (boot), reading /etc/fstab",
      ["Compare fstab with your real disks: cat /etc/fstab; lsblk -f"]),
    R("dependency_failed", r"Dependency failed for (?P<what>.+?)\.?$", C.BOOT_SHUTDOWN, S.WARNING,
      "Could not start: {what}",
      "'{what}' was not started because something it needs failed first. Look for another failure "
      "at the same time — that is the real cause.", "systemd (service dependencies)",
      ["Show failures from this boot: journalctl -b -p err"]),
    R("emergency_mode", r"(?:Started|Reached target) Emergency (?:Shell|Mode)|You are in emergency mode",
      C.BOOT_SHUTDOWN, S.CRITICAL, "System booted into emergency mode",
      "Boot could not finish (often a disk listed in /etc/fstab is missing, or a file system is "
      "damaged), so Linux started a minimal repair shell instead of the desktop.", "systemd (boot)",
      [SUGGEST_PREV_BOOT, "Compare fstab with your real disks: cat /etc/fstab; lsblk -f"]),
    R("mount_failed", r"Failed to mount (?P<what>.+?)\.?$", C.STORAGE_FILESYSTEM, S.ERROR,
      "Failed to mount {what}",
      "The system could not attach {what}. Files on it are not available. Usually a missing or "
      "renamed disk, a damaged file system, or a wrong /etc/fstab entry.", "systemd (mounting disks)",
      ["Compare fstab with your real disks: cat /etc/fstab; lsblk -f"]),
    R("failed_to_start", r"Failed to start (?P<what>.+?)\.?$", C.SERVICES, S.ERROR,
      "Failed to start {what}",
      "systemd could not start '{what}'. The feature it provides is not running.",
      "systemd (service manager)", ["Show failures from this boot: journalctl -b -p err"]),
    R("coredump_msg", r"Process (?P<cpid>\d+) \((?P<proc>[^)]+)\) of user \d+ (?:dumped core|terminated abnormally)",
      C.APPLICATION_CRASH, S.ERROR, "'{proc}' crashed",
      "The program '{proc}' crashed and systemd recorded a crash dump.", "the program '{proc}'",
      ["Show crash details: coredumpctl info {cpid}"]),

    # ── network ──
    R("wifi_fw_crash", r"(?:iwlwifi|ath1\dk|ath12k|mt79\w*|rtw8\d\w*|brcmfmac).*(?:Microcode SW error|FW error|"
      r"firmware crashed|firmware error|fw crash|timed out waiting for|failed to send)",
      C.NETWORK, S.ERROR, "Wi-Fi card firmware crashed",
      "The small program running on the Wi-Fi card crashed or stopped answering. The connection drops "
      "and usually reconnects. Frequent repeats are a driver/firmware bug; updating linux-firmware and the "
      "kernel often helps.", "{driver}",
      ["Show Wi-Fi driver messages: journalctl -k -b | grep -iE 'iwlwifi|ath|mt7|rtw|brcm'"],
      kernel_only=True, refine=_wifi_driver),
    R("netdev_watchdog", r"NETDEV WATCHDOG: (?P<iface>\S+) .*transmit queue \d+ timed out", C.NETWORK, S.ERROR,
      "Network card {iface} stopped sending",
      "The network card {iface} stopped sending data and had to be reset. The connection dropped "
      "briefly. Usually a driver bug or power-saving problem.", "the network driver for {iface}",
      ["Show the driver in use: ethtool -i {iface}"], kernel_only=True),
    R("dhcp_timeout", r"dhcp\S*.*(?:timeout|timed out|failed)|DHCP.*no lease", C.NETWORK, S.WARNING,
      "Could not get a network address (DHCP)",
      "The computer asked the router for an IP address and got no answer. Internet does not work "
      "on that connection until it succeeds.", "{program}",
      ["Show connection status: nmcli device status"]),

    # ── security ──
    R("apparmor", r'apparmor="DENIED" operation="(?P<op>[^"]+)".*profile="(?P<profile>[^"]+)"',
      C.SECURITY, S.WARNING, "AppArmor blocked {profile}",
      "The AppArmor security policy stopped '{profile}' from doing '{op}'. Usually harmless, but if "
      "that program misbehaves, this is why.", "AppArmor (security policy)",
      ["Show recent AppArmor blocks: journalctl -b | grep DENIED"]),
    R("selinux", r'avc:\s+denied\s+\{ (?P<perm>[^}]+) \} for .*comm="(?P<comm>[^"]+)"', C.SECURITY, S.WARNING,
      "SELinux blocked '{comm}'",
      "The SELinux security policy stopped '{comm}' from '{perm}'. If that program misbehaves, this is why.",
      "SELinux (security policy)", ["Explain recent blocks (needs root): sudo ausearch -m avc -ts recent"]),
    R("auth_fail", r"(?:Failed password for (?:invalid user )?(?P<user>\S+)|authentication failure;.*user=(?P<user2>\S+))",
      C.SECURITY, S.WARNING, "Failed login for {user}{user2}",
      "Someone entered a wrong password for '{user}{user2}' (often just you mistyping). Many of these "
      "in a row from the network can mean someone is guessing passwords.", "{program}",
      ["Show recent failed logins: journalctl -b | grep -iE 'failed password|authentication failure'"]),
]


# journalctl --grep pattern: catches rule-worthy lines logged at notice/info level.
# Must stay valid in both PCRE2 (journalctl) and Python re (syslog fallback).
GREP_PATTERN = "|".join([
    "Kernel panic", "BUG: ", "Oops", "general protection", "segfault at", "traps: ", "lockup",
    "blocked for more than", "detected stall", "Out of memory", "out of memory", "due to memory",
    "sending SIG", "ring .* timeout", "GPU reset", "GPU HANG", "NVRM: Xid", "timed out",
    "Hardware Error", "EDAC", "AER: ", "temperature", "firmware", "I/O error", "EXT4-fs",
    "BTRFS", "XFS \\(", "read-only", "ata[0-9]", "nvme", "Main process exited", "Failed with result",
    "Start request repeated", "Dependency failed", "Emergency", "Failed to start", "Failed to mount",
    "No space left", "DENIED", "avc: ", "authentication failure", "Failed password",
    "Microcode SW error", "NETDEV WATCHDOG", "dumped core", "descriptor read", "not accepting address",
    "WARNING: CPU", "Fatal server error", "ACPI .*(Error|Warning)", "nouveau .*(fault|timeout)",
    "unreadable|uncorrectable|Prefailure", "page allocation failure", "Overdrive is enabled",
    "(VMX|SVM) (not supported|disabled)", "recovering journal|not cleanly unmounted|file system with errors",
])
