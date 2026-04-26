/*
 DoNoHarm sample YARA rules — synthetic IOCs for CASE-EVIL-001.
 Real-world rules belong in a separate, regularly-updated repo.
*/

rule Mimikatz_Generic
{
    meta:
        author = "donoharm-sample"
        description = "Generic Mimikatz strings"
    strings:
        $a = "sekurlsa::logonpasswords" ascii
        $b = "lsadump::sam" ascii
        $c = "kerberos::ptt" ascii
    condition:
        any of them
}

rule PowerShell_Encoded
{
    strings:
        $a = "powershell" nocase ascii
        $b = "-enc" nocase ascii
    condition:
        all of them
}

rule Suspicious_RunDll32_Network_Loader
{
    strings:
        $a = "rundll32" nocase ascii
        $b = "\\\\share" ascii
    condition:
        all of them
}
