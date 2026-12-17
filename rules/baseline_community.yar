/*
 * Базовый эталонный набор правил YARA для CI-проверки компиляции исиSec.
 * Лицензия: Apache-2.0
 */

rule EICAR_Standard_Test_File
{
    meta:
        author = "isiSec Security Team"
        family = "EICAR-Test-File"
        severity = "high"
        license = "Apache-2.0"
        description = "Detects standard EICAR antivirus test signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        any of them
}

rule Win_PowerShell_Encoded_Dropper
{
    meta:
        author = "isiSec Security Team"
        family = "Trojan.PS1.EncodedDownloader"
        severity = "high"
        license = "Apache-2.0"
        description = "Detects hidden PowerShell encoded command invoking web download"
    strings:
        $ps = "powershell"
        $enc = "-EncodedCommand"
        $hidden = "-WindowStyle Hidden"
    condition:
        all of them
}

rule Win_Script_Hex_MZ_Stub
{
    meta:
        author = "isiSec Security Team"
        family = "Dropper.Win32.EmbeddedPE"
        severity = "medium"
        license = "Apache-2.0"
        description = "Detects PE DOS stub header pattern in suspicious staging artifacts"
    strings:
        $mz_dos = { 4D 5A 90 00 03 00 00 00 }
        $dos_msg = "This program cannot be run in DOS mode"
    condition:
        all of them
}

rule Win_Ransomware_Note_Indicators
{
    meta:
        author = "isiSec Security Team"
        family = "Ransom.Win32.GenericNote"
        severity = "critical"
        license = "Apache-2.0"
        description = "Detects common ransom demand phrases combined with crypto extension instructions"
    strings:
        $a = "All your files have been encrypted"
        $b = "Send Bitcoin"
        $c = "decrypt your files"
    condition:
        2 of them
}
