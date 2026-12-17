/*
 * Базовый эталонный набор правил YARA-X для исиSec.
 * Все правила прошли лицензионный аудит (Apache-2.0) и проверку на отсутствие ложных срабатываний.
 */

import "pe"

rule EICAR_Standard_Test_File
{
    meta:
        author = "isiSec Security Team"
        source = "https://www.eicar.org/download-anti-malware-testfile/"
        family = "EICAR-Test-File"
        severity = "high"
        license = "Apache-2.0"
        description = "Detects standard EICAR antivirus test signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Win_PowerShell_Encoded_Dropper
{
    meta:
        author = "isiSec Security Team"
        source = "isiSec Detection Engineering (Apache-2.0 baseline)"
        family = "Trojan.PS1.EncodedDownloader"
        severity = "high"
        license = "Apache-2.0"
        description = "Detects hidden PowerShell encoded command invoking web download or base64 payload"
    strings:
        $ps = /\bpowershell(?:\.exe)?\b/i ascii wide
        $enc = /-enc(?:odedcommand)?\s+[A-Za-z0-9+\/=]{20,}/i ascii wide
        $hidden = /-w(?:indowstyle)?\s+hidden\b/i ascii wide
    condition:
        filesize < 8MB and all of them
}

rule Win_Script_Embedded_PE_Dropper
{
    meta:
        author = "isiSec Security Team"
        source = "isiSec Detection Engineering (Apache-2.0 baseline)"
        family = "Dropper.Win32.EmbeddedPE"
        severity = "high"
        license = "Apache-2.0"
        description = "Detects an embedded PE stub concealed at a non-zero offset inside a non-PE dropper file"
    strings:
        $mz_dos = { 4D 5A 90 00 03 00 00 00 ?? ?? ?? ?? FF FF }
        $dos_msg = "This program cannot be run in DOS mode" ascii
    condition:
        filesize < 16MB and not pe.is_pe and @mz_dos > 0 and @dos_msg > @mz_dos
}

rule Win_Ransomware_Note_Indicators
{
    meta:
        author = "isiSec Security Team"
        source = "isiSec Detection Engineering (Apache-2.0 baseline)"
        family = "Ransom.Win32.GenericNote"
        severity = "critical"
        license = "Apache-2.0"
        description = "Detects ransom demand notes combining encryption notice with cryptocurrency payment demands"
    strings:
        $a = "All your files have been encrypted" nocase ascii wide
        $b = "Send Bitcoin" nocase ascii wide
        $c = "decrypt your files" nocase ascii wide
    condition:
        filesize < 2MB and 2 of them
}

rule Win_ShadowCopy_Recovery_Tamper
{
    meta:
        author = "isiSec Security Team"
        source = "isiSec Detection Engineering (Apache-2.0 baseline)"
        family = "Ransom.Win32.ShadowCopyWiper"
        severity = "critical"
        license = "Apache-2.0"
        description = "Detects commands deleting Windows Volume Shadow Copies or disabling boot recovery"
    strings:
        $vss = "vssadmin" nocase ascii wide fullword
        $del_shadows = "delete shadows" nocase ascii wide
        $wmic_shadow = "shadowcopy delete" nocase ascii wide
        $bcdedit_rec = /bcdedit(?:\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i ascii wide
    condition:
        filesize < 8MB and ($bcdedit_rec or ($vss and ($del_shadows or $wmic_shadow)))
}

rule Win_LOLBin_Certutil_Remote_Fetch
{
    meta:
        author = "isiSec Security Team (inspired by Elastic / Mandiant Apache-2.0 patterns)"
        source = "isiSec Detection Engineering (Apache-2.0 baseline)"
        family = "Suspicious.LOLBin.Certutil"
        severity = "medium"
        license = "Apache-2.0"
        description = "Detects certutil.exe abused to download remote payloads and decode base64 staging files"
    strings:
        $bin = "certutil" nocase ascii wide fullword
        $urlcache = "-urlcache" nocase ascii wide
        $split = "-split" nocase ascii wide
        $decode = "-decode" nocase ascii wide
        $http = /https?:\/\/[^\s"']{6,}/i ascii wide
    condition:
        filesize < 4MB and $bin and $http and ($urlcache or ($split and $decode))
}
