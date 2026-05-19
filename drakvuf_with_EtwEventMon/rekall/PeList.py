#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from typing import List



class PeFile:
    
    name        : str
    origin_path : str
    suffix      : str

    def __init__(self, name: str, origin_path: str, suffix: str) -> None:
        self.name        = name
        self.origin_path = origin_path
        self.suffix      = suffix
    



pe_list : List[PeFile] = [


    # ----------------------------------------------------------------------------------------------------------------

    
    # Windows Kernel

    # NT Kernel
    PeFile("Krnl_NtOsKrnl",             "Windows/System32/ntoskrnl.exe",         "exe"),       # --json-kernel        -r

    # Win32 Kernel
    PeFile("Krnl_Win32K",               "Windows/System32/win32k.sys",           "sys"),       # --json-win32k        -W
    
    # Hardware Abstraction Layer (HAL)
    PeFile("Krnl_Hal",                  "Windows/System32/hal.dll",              "dll"),       # --json-hal

    # Code Integrity (CI)       (used for Driver Signature Enforcement)
    PeFile("Krnl_Ci",                   "Windows/System32/ci.dll",               "dll"),       # --json-ci


    # Kernel Driver

    # Network Stack
    PeFile("KrnlDrv_TcpIp",             "Windows/System32/drivers/tcpip.sys",    "sys"),       # --json-tcpip         -T

    # NetIO Driver
    PeFile("KrnlDrv_NetIo",             "Windows/System32/drivers/netio.sys",    "sys"),       # --json-netio

    # NDIS Layer                (NDIS: Network Driver Interface Specification)
    PeFile("KrnlDrv_Ndis",              "Windows/System32/drivers/netio.sys",    "sys"),       # --json-ndis

    # Filter Manager
    PeFile("KrnlDrv_FltMgr",            "Windows/System32/drivers/fltmgr.sys",   "sys"),       # --json-fltmgr

    # FWP Kernel Client         (FWP: Filter for Windows Platform)
    PeFile("KrnlDrv_FwpKClnt",          "Windows/System32/drivers/fwpkclnt.sys", "sys"),       # --json-fwpkclnt

    
    # ----------------------------------------------------------------------------------------------------------------

    
    # Windows API (User Mode)

    # NTDLL
    PeFile("UserLib_NtDll",             "Windows/System32/ntdll.dll",            "dll"),       # --json-ntdll
    PeFile("UserLib_NtDll_WOW",         "Windows/SysWOW64/ntdll.dll",            "dll"),       # --json-wow            -W

    # Kernel 32
    PeFile("UserLib_Kernel32",          "Windows/System32/kernel32.dll",         "dll"),       # --json-kernel32
    PeFile("UserLib_Kernel32_WOW",      "Windows/SysWOW64/kernel32.dll",         "dll"),       # --json-wow-kernel32

    # Kernel Base
    PeFile("UserLib_KernelBase",        "Windows/System32/KernelBase.dll",       "dll"),       # --json-kernelbase

    # Advanced API 32
    PeFile("UserLib_AdvApi32",          "Windows/System32/advapi32.dll",         "dll"),            
    PeFile("UserLib_AdvApi32_WOW",      "Windows/SysWOW64/advapi32.dll",         "dll"),

    # Shell 32
    PeFile("UserLib_Shell32",           "Windows/System32/shell32.dll",          "dll"), 
    PeFile("UserLib_Shell32_WOW",       "Windows/SysWOW64/shell32.dll",          "dll"),

    # User 32
    PeFile("UserLib_User32",            "Windows/System32/user32.dll",           "dll"),
    PeFile("UserLib_User32_WOW",        "Windows/SysWOW64/user32.dll",           "dll"),

    # GDI 32                    (GDI: Graphics Device Interface)
    PeFile("UserLib_Gdi32",             "Windows/System32/gdi32.dll",            "dll"),              
    PeFile("UserLib_Gdi32_WOW",         "Windows/SysWOW64/gdi32.dll",            "dll"),

    # OLE 32                    (OLE: Object Linking and Embedding)
    PeFile("UserLib_Ole32",             "Windows/System32/ole32.dll",            "dll"),       # --json-ole32
    PeFile("UserLib_Ole32_WOW",         "Windows/SysWOW64/ole32.dll",            "dll"),       # --json-wow-ole32

    # OLE Authentication 32     (OLE: Object Linking and Embedding)
    PeFile("UserLib_OleAut32",          "Windows/System32/oleaut32.dll",         "dll"),
    PeFile("UserLib_OleAut32_WOW",      "Windows/SysWOW64/oleaut32.dll",         "dll"),

    # Windows Socket 32
    PeFile("UserLib_WSock32",           "Windows/System32/wsock32.dll",          "dll"),
    PeFile("UserLib_WSock32_WOW",       "Windows/SysWOW64/wsock32.dll",          "dll"),

    # Windows Socket v2 32
    PeFile("UserLib_WS2_32",            "Windows/System32/ws2_32.dll",           "dll"),
    PeFile("UserLib_WS2_32_WOW",        "Windows/SysWOW64/ws2_32.dll",           "dll"),

    # Cryptography 32
    PeFile("UserLib_Crypt32",           "Windows/System32/crypt32.dll",          "dll"),
    PeFile("UserLib_Crypt32_WOW",       "Windows/SysWOW64/crypt32.dll",          "dll"),

    # COM Control 32            (COM: Component Object Model)
    PeFile("UserLib_ComCtl32",          "Windows/System32/comctl32.dll",         "dll"),
    PeFile("UserLib_ComCtl32_WOW",      "Windows/SysWOW64/comctl32.dll",         "dll"),

    # COM Base                  (COM: Component Object Model)
    PeFile("UserLib_ComBase",           "Windows/System32/combase.dll",          "dll"),       # --json-combase

    # RPC Runtime v4            (RPC: Remote Procedure Call)
    PeFile("UserLib_RpcRt4",            "Windows/System32/rpcrt4.dll",           "dll"),
    PeFile("UserLib_RpcRt4_WOW",        "Windows/SysWOW64/rpcrt4.dll",           "dll"),

    # Shell Lighweight API
    PeFile("UserLib_ShLwApi",           "Windows/System32/shlwapi.dll",          "dll"),
    PeFile("UserLib_ShLwApi_WOW",       "Windows/SysWOW64/shlwapi.dll",          "dll"),

    # User Environment
    PeFile("UserLib_UserEnv",           "Windows/System32/userenv.dll",          "dll"),
    PeFile("UserLib_UserEnv_WOW",       "Windows/SysWOW64/userenv.dll",          "dll"),

    # Imput Method Module 32
    PeFile("UserLib_Imm32",             "Windows/System32/imm32.dll",            "dll"),
    PeFile("UserLib_Imm32_WOW",         "Windows/SysWOW64/imm32.dll",            "dll"),

    # Power Profiles
    PeFile("UserLib_PowrProf",          "Windows/System32/powrprof.dll",         "dll"),
    PeFile("UserLib_PowrProf_WOW",      "Windows/SysWOW64/powrprof.dll",         "dll"),

    # SENS API                  (SENS: System Event Notification Service)
    PeFile("UserLib_SensApi",           "Windows/System32/SensApi.dll",          "dll"),
    PeFile("UserLib_SensApi_WOW",       "Windows/SysWOW64/SensApi.dll",          "dll"),
    
    # Version
    PeFile("UserLib_Version",           "Windows/System32/version.dll",          "dll"),
    PeFile("UserLib_Version_WOW",       "Windows/SysWOW64/version.dll",          "dll"),


    # Security

    # Security 32
    PeFile("UserLib_Secur32",           "Windows/System32/secur32.dll",          "dll"),
    PeFile("UserLib_Secur32_WOW",       "Windows/SysWOW64/secur32.dll",          "dll"),

    # SSPI CLI                  (SSPI: Security Support Provider Interface)
    PeFile("UserLib_SspiCli",           "Windows/System32/sspicli.dll",          "dll"),       # --json-sspicli


    # Networking, Internet and Web 

    # Network API
    PeFile("UserLib_NetApi",            "Windows/System32/netapi32.dll",         "dll"),
    PeFile("UserLib_NetApi_WOW",        "Windows/SysWOW64/netapi32.dll",         "dll"),

    # Windows HTTP
    PeFile("UserLib_WinHttp",           "Windows/System32/winhttp.dll",          "dll"),
    PeFile("UserLib_WinHttp_WOW",       "Windows/SysWOW64/winhttp.dll",          "dll"),

    # Windows Internet
    PeFile("UserLib_WinInet",           "Windows/System32/wininet.dll",          "dll"),
    PeFile("UserLib_WinInet_WOW",       "Windows/SysWOW64/wininet.dll",          "dll"),

    # DNS API
    PeFile("UserLib_DnsApi",            "Windows/System32/dnsapi.dll",           "dll"),
    PeFile("UserLib_DnsApi_WOW",        "Windows/SysWOW64/dnsapi.dll",           "dll"),

    # IP Helper API
    PeFile("UserLib_IpHlpApi",          "Windows/System32/IPHLPAPI.DLL",         "dll"),       # --json-iphlpapi
    PeFile("UserLib_IpHlpApi_WOW",      "Windows/SysWOW64/IPHLPAPI.DLL",         "dll"),

    # URL Monitor
    PeFile("UserLib_UrlMon",            "Windows/System32/urlmon.dll",           "dll"),
    PeFile("UserLib_UrlMon_WOW",        "Windows/SysWOW64/urlmon.dll",           "dll"),

    # Multiple Provider Router (MPR)
    PeFile("UserLib_MPR",               "Windows/System32/mpr.dll",              "dll"),       # --json-mpr
    PeFile("UserLib_MPR_WOW",           "Windows/SysWOW64/mpr.dll",              "dll"),


    # Server Management

    # Windows LDAP 32
    PeFile("UserLib_WLdap32",           "Windows/System32/Wldap32.dll",          "dll"),
    PeFile("UserLib_WLdap32_WOW",       "Windows/SysWOW64/Wldap32.dll",          "dll"),

    # Windows Terminal Server API 32
    PeFile("UserLib_WTsApi32",          "Windows/System32/wtsapi32.dll",         "dll"),
    PeFile("UserLib_WTsApi32_WOW",      "Windows/SysWOW64/wtsapi32.dll",         "dll"),


    # Media    
    
    # PS API                    (PS: Post Script)
    PeFile("UserLib_PsApi",             "Windows/System32/psapi.dll",            "dll"),
    PeFile("UserLib_PsApi_WOW",         "Windows/SysWOW64/psapi.dll",            "dll"),

    # Image Helper
    PeFile("UserLib_ImageHlp",          "Windows/System32/imagehlp.dll",         "dll"),
    PeFile("UserLib_ImageHlp_WOW",      "Windows/SysWOW64/imagehlp.dll",         "dll"),

    # Windows Multimedia
    PeFile("UserLib_WinMm",             "Windows/System32/winmm.dll",            "dll"),
    PeFile("UserLib_WinMm_WOW",         "Windows/SysWOW64/winmm.dll",            "dll"),

    # Microsoft ACM 32          (ACM: Audio Compression Manager)
    PeFile("UserLib_MsAcm32",           "Windows/System32/msacm32.dll",          "dll"),
    PeFile("UserLib_MsAcm32_WOW",       "Windows/SysWOW64/msacm32.dll",          "dll"),


    # ----------------------------------------------------------------------------------------------------------------


    # Microsoft Visual C

    # Microsoft Visual C Runtime
    PeFile("UserLib_MsVcRt",            "Windows/System32/msvcrt.dll",           "dll"),            
    PeFile("UserLib_MsVcRt_WOW",        "Windows/SysWOW64/msvcrt.dll",           "dll"),


    # Microsoft .NET
    
    # Common Language Runtime
    PeFile("UserLib_Clr_NET",           "Windows/Microsoft.NET/Framework/v4.0.30319/clr.dll",      "dll"),     # --json-clr

    # Microsoft Core WKS
    PeFile("UserLib_MsCoreWks_NET",     "Windows/Microsoft.NET/Framework/v2.0.50727/mscorwks.dll", "dll"),     # --json-mscorwks


    # ----------------------------------------------------------------------------------------------------------------


    # Side-by-side (SxS) assembly DLLs
    
    # GDI Plus                  (GDI: Graphics Device Interface)
    PeFile("UserLib_GdiPlus_SxS_64",    "Windows/winsxs/amd64_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.7601.17514_none_2b24536c71ed437a/GdiPlus.dll", "dll"),
    PeFile("UserLib_GdiPlus_SxS_32",    "Windows/winsxs/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.7601.17514_none_72d18a4386696c80/GdiPlus.dll",   "dll"),


    # ----------------------------------------------------------------------------------------------------------------


    # User Mode Driver

    # Windows Printer Spooler Driver
    PeFile("UserDrv_WinSpool",          "Windows/System32/winspool.drv",    "drv"),
    PeFile("UserDrv_WinSpool",          "Windows/SysWOW64/winspool.drv",    "drv"),


    # ----------------------------------------------------------------------------------------------------------------


    # System Applications

    # Services
    PeFile("UserApp_Services", "Windows/System32/services.exe", "exe")                                         # --json-services


    # ----------------------------------------------------------------------------------------------------------------


]