"""Plain-language knowledge about Linux components, signals and drivers.

Used to answer "where did this come from?" and "what does it mean?".
"""
from __future__ import annotations

import re

# Log identifier / process name → what it is, in plain words.
PROGRAMS = {
    "kernel": "the Linux kernel (core of the operating system)",
    "pstore": "the Linux kernel (crash log saved from a previous boot)",
    "systemd": "systemd (starts and supervises all services)",
    "systemd-logind": "systemd-logind (logins, sessions, sleep and power buttons)",
    "systemd-udevd": "udev (detects hardware and loads drivers)",
    "systemd-coredump": "systemd-coredump (records program crashes)",
    "systemd-oomd": "systemd-oomd (stops programs when memory runs low)",
    "systemd-resolved": "systemd-resolved (DNS / name lookups)",
    "systemd-networkd": "systemd-networkd (network setup)",
    "systemd-fsck": "fsck (file system check at boot)",
    "systemd-journald": "journald (the system log)",
    "systemd-timesyncd": "timesyncd (clock synchronisation)",
    "NetworkManager": "NetworkManager (Wi-Fi, Ethernet and VPN connections)",
    "wpa_supplicant": "wpa_supplicant (Wi-Fi login and encryption)",
    "iwd": "iwd (Wi-Fi connection service)",
    "bluetoothd": "BlueZ (Bluetooth service)",
    "pipewire": "PipeWire (sound and screen sharing)",
    "pipewire-pulse": "PipeWire's PulseAudio layer (sound for apps)",
    "wireplumber": "WirePlumber (routes sound between apps and devices)",
    "pulseaudio": "PulseAudio (sound server)",
    "kwin_wayland": "KWin (KDE window manager and compositor — draws the screen)",
    "kwin_x11": "KWin (KDE window manager on X11)",
    "plasmashell": "Plasma shell (KDE panels, desktop and widgets)",
    "gnome-shell": "GNOME Shell (GNOME desktop and compositor — draws the screen)",
    "mutter": "Mutter (GNOME compositor)",
    "Xorg": "the Xorg display server",
    "Xwayland": "Xwayland (runs older X11 apps on Wayland)",
    "sway": "Sway (Wayland compositor)",
    "Hyprland": "Hyprland (Wayland compositor)",
    "cosmic-comp": "COSMIC compositor",
    "sddm": "SDDM (login screen)",
    "gdm": "GDM (login screen)",
    "gdm-x-session": "GDM (login screen session)",
    "lightdm": "LightDM (login screen)",
    "dbus-daemon": "D-Bus (lets programs talk to each other)",
    "dbus-broker": "D-Bus (lets programs talk to each other)",
    "polkitd": "polkit (asks for admin permission)",
    "udisksd": "UDisks (mounts USB drives and disks)",
    "upowerd": "UPower (battery and power info)",
    "packagekitd": "PackageKit (software updates in the app store)",
    "snapd": "snapd (Snap packages)",
    "flatpak": "Flatpak (sandboxed apps)",
    "cupsd": "CUPS (printing)",
    "sshd": "OpenSSH server (remote logins)",
    "sudo": "sudo (running commands as admin)",
    "su": "su (switching user)",
    "avahi-daemon": "Avahi (finds printers and devices on the network)",
    "thermald": "thermald (CPU temperature control)",
    "firewalld": "firewalld (firewall)",
    "ufw": "UFW (firewall)",
    "dockerd": "Docker (containers)",
    "containerd": "containerd (containers)",
    "libvirtd": "libvirt (virtual machines)",
    "smartd": "smartd (disk health monitor)",
    "earlyoom": "earlyoom (stops programs when memory runs low)",
    "gnome-session-binary": "GNOME session manager",
    "ksmserver": "KDE session manager",
    "kded6": "KDE background services",
    "baloo_file": "Baloo (KDE file search indexer)",
    "tracker-miner-fs-3": "Tracker (GNOME file search indexer)",
    "steam": "Steam",
    "firefox": "Firefox web browser",
    "chromium": "Chromium web browser",
}

# Kernel module → plain name (from "[module]" in RIP lines or driver prefixes).
MODULES = {
    "amdgpu": "the AMD graphics driver (amdgpu)",
    "radeon": "the older AMD/ATI graphics driver (radeon)",
    "i915": "the Intel graphics driver (i915)",
    "xe": "the Intel graphics driver (xe)",
    "nouveau": "the open-source NVIDIA driver (nouveau)",
    "nvidia": "the NVIDIA proprietary graphics driver",
    "nvidia_drm": "the NVIDIA proprietary graphics driver",
    "nvidia_modeset": "the NVIDIA proprietary graphics driver",
    "nvidia_uvm": "the NVIDIA proprietary driver (CUDA memory)",
    "drm": "the kernel display/graphics core (DRM)",
    "drm_kms_helper": "the kernel display/graphics core (DRM)",
    "iwlwifi": "the Intel Wi-Fi driver (iwlwifi)",
    "iwlmvm": "the Intel Wi-Fi driver (iwlwifi)",
    "ath10k_pci": "the Qualcomm Atheros Wi-Fi driver (ath10k)",
    "ath11k_pci": "the Qualcomm Atheros Wi-Fi driver (ath11k)",
    "ath12k": "the Qualcomm Wi-Fi driver (ath12k)",
    "mt7921e": "the MediaTek Wi-Fi driver (mt7921)",
    "mt7925e": "the MediaTek Wi-Fi driver (mt7925)",
    "rtw89_pci": "the Realtek Wi-Fi driver (rtw89)",
    "rtw88_pci": "the Realtek Wi-Fi driver (rtw88)",
    "r8169": "the Realtek Ethernet driver (r8169)",
    "e1000e": "the Intel Ethernet driver (e1000e)",
    "igc": "the Intel 2.5G Ethernet driver (igc)",
    "btusb": "the Bluetooth USB driver (btusb)",
    "snd_hda_intel": "the sound card driver (snd_hda_intel)",
    "snd_sof": "the Intel sound driver (SOF)",
    "xhci_hcd": "the USB 3 controller driver (xhci)",
    "nvme": "the NVMe SSD driver",
    "nvme_core": "the NVMe SSD driver",
    "ahci": "the SATA disk controller driver (ahci)",
    "btrfs": "the Btrfs file system",
    "ext4": "the ext4 file system",
    "xfs": "the XFS file system",
    "zfs": "the ZFS file system (out-of-tree module)",
    "vboxdrv": "the VirtualBox kernel driver",
    "kvm": "KVM (virtual machine support)",
    "kvm_amd": "KVM (virtual machine support, AMD)",
    "kvm_intel": "KVM (virtual machine support, Intel)",
    "v4l2loopback": "v4l2loopback (virtual webcam)",
    "uvcvideo": "the USB webcam driver (uvcvideo)",
    "hid_logitech_dj": "the Logitech receiver driver",
    "thinkpad_acpi": "the ThinkPad extras driver",
    "asus_wmi": "the ASUS laptop extras driver",
}

# Shared library in a crash stack trace → which component it belongs to.
_LIBS = [
    (r"libnvidia|libGLX_nvidia|libEGL_nvidia|nvidia_", "the NVIDIA graphics driver"),
    (r"radeonsi|libgallium|iris_dri|libvulkan_radeon|libvulkan_intel|libvulkan_lvp|"
     r"libdri|_dri\.so|libLLVM|swrast|zink|nouveau_dri|crocus|libvulkan_nouveau", "the Mesa graphics driver"),
    (r"libvulkan\.so", "the Vulkan loader"),
    (r"libQt\d", "the Qt toolkit"),
    (r"libKF\d|libkwin|libplasma", "KDE libraries"),
    (r"libgtk|libgdk", "the GTK toolkit"),
    (r"libglib|libgio|libgobject", "GLib"),
    (r"libmutter|libgnome-shell", "GNOME Shell libraries"),
    (r"libpipewire|libspa", "PipeWire"),
    (r"libpulse", "PulseAudio"),
    (r"libwayland", "the Wayland library"),
    (r"libX11|libxcb", "the X11 libraries"),
    (r"libxul|libmozjs", "the Firefox/Gecko engine"),
    (r"libcef|libelectron|libchrome|libv8|libnode", "the Chromium/Electron engine"),
    (r"libpython", "the Python interpreter"),
    (r"libjvm", "the Java virtual machine"),
    (r"ntdll|wine|\.dll", "Wine/Proton (Windows compatibility layer)"),
    (r"libSDL", "the SDL library (games)"),
    (r"libav|libsw|libmpv|libvlc|libgst", "a multimedia library (FFmpeg/GStreamer/VLC)"),
    (r"libssl|libcrypto|libgnutls", "a TLS/encryption library"),
    (r"libdrm", "libdrm (talks to the graphics driver)"),
    (r"libsystemd", "libsystemd"),
]
_LIBS = [(re.compile(p, re.I), name) for p, name in _LIBS]
# Frames from these are just "how the crash was reported", not its cause.
_GENERIC_FRAMES = re.compile(
    r"libc\.so|libc-|ld-linux|libpthread|libstdc\+\+|libgcc_s|abort|raise|__pthread_kill|"
    r"g_assertion|g_log|qt_message|qFatal|qt_assert|KCrash|_start|__libc_start", re.I)


def describe_program(name: str) -> str:
    if not name:
        return ""
    base = name.rsplit("/", 1)[-1]
    return PROGRAMS.get(base, f"the program '{base}'")


def describe_module(module: str) -> str:
    return MODULES.get(module, f"the kernel module '{module}'")


def stack_origin(stack: list[str], executable: str) -> str:
    """First meaningful frame in a crash stack → which component crashed."""
    exe = executable.rsplit("/", 1)[-1]
    for frame in stack:
        if _GENERIC_FRAMES.search(frame):
            continue
        for pattern, name in _LIBS:
            if pattern.search(frame):
                lib = re.search(r"\(([^)]+)\)|from (\S+)", frame)
                libname = (lib.group(1) or lib.group(2)).split("/")[-1] if lib else ""
                return f"{name}{f' ({libname})' if libname else ''}"
        if exe and exe in frame:
            return f"the program's own code ({exe})"
        return f"the code in {frame}"
    return ""


SIGNALS = {
    "SIGSEGV": ("Segmentation fault",
                "it tried to use memory it was not allowed to touch. This is a bug in the program "
                "or in one of the libraries/drivers it uses — not something you did wrong."),
    "SIGABRT": ("Aborted",
                "it stopped itself on purpose because it detected an internal error it could not "
                "handle (a failed safety check or an unhandled exception)."),
    "SIGBUS": ("Bus error",
               "it accessed memory that does not really exist — e.g. a file it had open was "
               "shrunk or deleted, a disk failed, or (rarely) faulty RAM."),
    "SIGILL": ("Illegal instruction",
               "it tried to run a CPU instruction your processor does not support. Usually the "
               "program was built for a newer CPU, or its memory was corrupted."),
    "SIGFPE": ("Arithmetic error", "it did an impossible calculation, such as dividing by zero."),
    "SIGTRAP": ("Trace/breakpoint trap",
                "it hit an internal check (very common in Chromium/Electron apps and with debuggers)."),
    "SIGSYS": ("Bad system call", "it made a system call that a security sandbox blocks."),
    "SIGKILL": ("Killed",
                "it was force-stopped from outside, usually by the out-of-memory killer or a watchdog."),
    "SIGQUIT": ("Quit", "it was asked to quit and write a crash dump (e.g. Ctrl+\\)."),
    "SIGXCPU": ("CPU time limit exceeded", "it used more CPU time than its configured limit."),
    "SIGXFSZ": ("File size limit exceeded", "it tried to write a file larger than allowed."),
}


def describe_signal(sig: str) -> tuple[str, str]:
    return SIGNALS.get(sig, (sig or "Unknown signal", "it stopped unexpectedly."))


# NVIDIA Xid codes (https://docs.nvidia.com/deploy/xid-errors/) → plain meaning.
NVIDIA_XID = {
    "8": "the GPU stopped responding to a job (usually an app or driver bug)",
    "13": "a graphics program sent the GPU an invalid command (app or driver bug)",
    "31": "a program made the GPU access memory it shouldn't (app or driver bug)",
    "32": "corrupted data travelled over the PCIe bus (cable/riser, slot or power problem)",
    "43": "the GPU stopped a program that hung it (app bug; the desktop usually recovers)",
    "45": "the driver cleaned up after an earlier error (look at the error before this one)",
    "48": "the GPU found an uncorrectable memory error (hardware fault)",
    "61": "the GPU's internal controller hit an error (driver/firmware bug)",
    "62": "the GPU's internal controller stopped (driver/firmware bug or overheating)",
    "69": "the graphics engine rejected a command (app or driver bug)",
    "79": "the GPU disappeared from the PCIe bus (power supply, overheating, overclock, riser or slot)",
    "109": "the GPU took too long to switch between programs (driver bug or overload)",
    "119": "the GPU firmware (GSP) stopped answering (driver/firmware bug)",
    "120": "the GPU firmware (GSP) reported an error (driver/firmware bug)",
}
