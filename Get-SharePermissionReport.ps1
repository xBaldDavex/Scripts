#Requires -Version 5.1
#Requires -RunAsAdministrator
#Dave Harlow - 2026 feel free to use and modify
<#
.SYNOPSIS
    Reports all SMB shares, their share and NTFS permissions, and every subfolder
    whose permissions differ from its parent folder. Read-only: changes no permissions.

.DESCRIPTION
    Writes one CSV row per folder. Filter DiffersFromParent = Yes to see the exceptions.

    DiffersFromParent compares who has what access on the folder itself with the
    folder directly above it. AddedVsParent and MissingVsParent show the difference.
    A folder can have InheritanceDisabled = Yes and still show DiffersFromParent = No:
    its access matches today, but later changes to the parent will not reach it.

.PARAMETER OutputPath
    CSV to create. Default: a timestamped file next to this script.

.PARAMETER ShareName
    Only report these shares (wildcards allowed). Default: all.

.PARAMETER DifferencesOnly
    Leave out subfolders that match their parent. Share roots and errors are always kept.

.PARAMETER MaxDepth
    How many levels below the share to check. 0 = unlimited (default).

.PARAMETER IncludeAdminShares
    Also scan C$, ADMIN$ and similar. This can take a very long time.

.EXAMPLE
    .\Get-SharePermissionReport.ps1

.EXAMPLE
    .\Get-SharePermissionReport.ps1 -DifferencesOnly -OutputPath C:\Temp\diffs.csv

.EXAMPLE
    .\Get-SharePermissionReport.ps1 -ShareName Accounting,HR* -MaxDepth 3
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string[]]$ShareName = '*',
    [switch]$DifferencesOnly,
    [ValidateRange(0, 1000)][int]$MaxDepth = 0,
    [switch]$IncludeAdminShares
)

$ErrorActionPreference = 'Stop'
$script:NameCache   = @{}
$script:FolderCount = 0
$script:DiffCount   = 0
$script:ErrorCount  = 0

#region Helpers
function Get-IOPath([string]$Path) {
    # Long paths need the \\?\ prefix
    if ($Path.Length -lt 240 -or $Path.StartsWith('\\')) { return $Path }
    return '\\?\' + $Path
}

function Resolve-Sid([string]$Sid) {
    if (-not $script:NameCache.ContainsKey($Sid)) {
        try {
            $id = [System.Security.Principal.SecurityIdentifier]::new($Sid)
            $script:NameCache[$Sid] = $id.Translate([System.Security.Principal.NTAccount]).Value
        } catch {
            $script:NameCache[$Sid] = "$Sid (unresolved)"
        }
    }
    return $script:NameCache[$Sid]
}

function ConvertTo-Mask([int]$Rights) {
    # Expand generic rights and ignore Synchronize, so equal access compares as equal
    $m = [int64]$Rights -band 0xFFFFFFFFL
    $out = $m -band 0x0FFFFFFFL
    if ($m -band 0x10000000L) { $out = $out -bor 0x1F01FFL }
    if ($m -band 0x80000000L) { $out = $out -bor 0x120089L }
    if ($m -band 0x40000000L) { $out = $out -bor 0x120116L }
    if ($m -band 0x20000000L) { $out = $out -bor 0x1200A0L }
    return ($out -band 0x0EFFFFFL)
}

function ConvertTo-RightsName([int64]$Mask) {
    if ($Mask -eq 0x0F01FFL) { return 'FullControl' }
    return ([System.Security.AccessControl.FileSystemRights][int]$Mask).ToString()
}

function Get-ScopeName($Rule) {
    $self = -not $Rule.InheritOnly
    $parts = @()
    if ($self)       { $parts += 'this folder' }
    if ($Rule.ToDirs)  { $parts += 'subfolders' }
    if ($Rule.ToFiles) { $parts += 'files' }
    return ($parts -join ' + ')
}

function Read-FolderAcl([string]$Path) {
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $acl = [System.Security.AccessControl.DirectorySecurity]::new((Get-IOPath $Path), 'Access,Owner')
    $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, $sidType)) {
        [pscustomobject]@{
            Sid         = $r.IdentityReference.Value
            Type        = $r.AccessControlType.ToString()
            Mask        = ConvertTo-Mask ([int]$r.FileSystemRights)
            Inherited   = $r.IsInherited
            InheritOnly = [bool]([int]$r.PropagationFlags -band 2)
            ToDirs      = [bool]([int]$r.InheritanceFlags -band 1)
            ToFiles     = [bool]([int]$r.InheritanceFlags -band 2)
        }
    })
    $owner = $acl.GetOwner($sidType)
    [pscustomobject]@{
        Protected = $acl.AreAccessRulesProtected
        OwnerSid  = $(if ($owner) { $owner.Value } else { '' })
        Rules     = $rules
    }
}

function Get-AccessSet($Acl) {
    # Here = access on this folder itself. All = also entries that only affect children.
    # Rights are merged per account, so split or duplicate entries do not look different.
    $here = @{}; $all = @{}
    $creatorMasks = @($Acl.Rules | Where-Object { $_.Sid -in 'S-1-3-0', 'S-1-3-1' } |
        ForEach-Object { $_.Mask })

    foreach ($r in $Acl.Rules) {
        # CREATOR OWNER gives each folder an entry for whoever created it.
        # That is normal inheritance, not a permission difference.
        if ($r.Inherited -and -not $r.ToDirs -and -not $r.ToFiles -and
            $creatorMasks -contains $r.Mask) { continue }

        $key = "$($r.Sid)|$($r.Type)"
        $all[$key] = [int64]$all[$key] -bor $r.Mask
        if (-not $r.InheritOnly) { $here[$key] = [int64]$here[$key] -bor $r.Mask }
    }
    return @{ Here = $here; All = $all }
}

function Format-Entry([string]$Key, [int64]$Mask, [string]$Suffix) {
    $sid, $type = $Key -split '\|'
    return "$(Resolve-Sid $sid): $(ConvertTo-RightsName $Mask) ($type$Suffix)"
}

function Compare-Access($Parent, $Child, $ChildAcl) {
    $added = @(); $missing = @()
    foreach ($k in $Child.Here.Keys) {
        if (-not $Parent.Here.ContainsKey($k) -or $Parent.Here[$k] -ne $Child.Here[$k]) {
            $added += Format-Entry $k $Child.Here[$k]
        }
    }
    foreach ($k in $Parent.Here.Keys) {
        if (-not $Child.Here.ContainsKey($k) -or $Parent.Here[$k] -ne $Child.Here[$k]) {
            $missing += Format-Entry $k $Parent.Here[$k]
        }
    }
    # Entries set directly here that only affect the contents of this folder
    foreach ($r in $ChildAcl.Rules) {
        if ($r.Inherited -or -not $r.InheritOnly) { continue }
        $k = "$($r.Sid)|$($r.Type)"
        if (([int64]$Parent.All[$k] -band $r.Mask) -ne $r.Mask) {
            $added += Format-Entry $k $r.Mask ", $(Get-ScopeName $r) only"
        }
    }
    return @{ Added = @($added | Sort-Object -Unique); Missing = @($missing | Sort-Object -Unique) }
}

function New-Row($Share, [string]$Path, [int]$Depth, [string]$SharePerms) {
    [pscustomobject][ordered]@{
        Server                 = $env:COMPUTERNAME
        Share                  = $Share.Name
        FolderPath             = $Path
        Level                  = $Depth
        DiffersFromParent      = ''
        AddedVsParent          = ''
        MissingVsParent        = ''
        InheritanceDisabled    = ''
        HasExplicitPermissions = ''
        Owner                  = ''
        NTFSPermissions        = ''
        SharePermissions       = $SharePerms
        Error                  = ''
    }
}
#endregion

function Get-ShareReport($Share) {
    try {
        $sharePerms = (Get-SmbShareAccess -Name $Share.Name -ScopeName $Share.ScopeName | ForEach-Object {
            "$($_.AccountName): $($_.AccessRight) ($($_.AccessControlType))"
        }) -join '; '
    } catch {
        $sharePerms = "ERROR: $($_.Exception.Message)"
        $script:ErrorCount++
    }

    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push(@{ Path = $Share.Path; Depth = 0; Parent = $null; IsLink = $false })

    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $script:FolderCount++
        if ($script:FolderCount % 100 -eq 1) {
            Write-Progress -Activity "Scanning share '$($Share.Name)'" `
                -Status "$($script:FolderCount) folders checked, $($script:DiffCount) differ" `
                -CurrentOperation $item.Path
        }

        $row = New-Row $Share $item.Path $item.Depth $sharePerms
        $errors = @()
        $access = $null

        try {
            $acl    = Read-FolderAcl $item.Path
            $access = Get-AccessSet $acl

            $row.InheritanceDisabled    = $(if ($acl.Protected) { 'Yes' } else { 'No' })
            $row.HasExplicitPermissions = $(if (@($acl.Rules | Where-Object { -not $_.Inherited }).Count) { 'Yes' } else { 'No' })
            $row.Owner                  = $(if ($acl.OwnerSid) { Resolve-Sid $acl.OwnerSid } else { '' })
            $row.NTFSPermissions        = ($acl.Rules | ForEach-Object {
                $source = $(if ($_.Inherited) { 'inherited' } else { 'explicit' })
                Format-Entry "$($_.Sid)|$($_.Type)" $_.Mask ", $source, $(Get-ScopeName $_)"
            }) -join '; '

            if ($item.Depth -eq 0) {
                $row.DiffersFromParent = 'N/A (share root)'
            } elseif ($null -eq $item.Parent) {
                $row.DiffersFromParent = 'Unknown (parent unreadable)'
            } else {
                $diff = Compare-Access $item.Parent $access $acl
                $row.AddedVsParent   = $diff.Added -join '; '
                $row.MissingVsParent = $diff.Missing -join '; '
                if ($diff.Added.Count -or $diff.Missing.Count) {
                    $row.DiffersFromParent = 'Yes'
                    $script:DiffCount++
                } else {
                    $row.DiffersFromParent = 'No'
                }
            }
        } catch {
            $row.DiffersFromParent = 'Unknown'
            $errors += "Cannot read permissions: $($_.Exception.GetBaseException().Message)"
        }

        if ($item.IsLink) {
            $errors += 'Junction or symbolic link: contents not scanned'
        } elseif ($MaxDepth -eq 0 -or $item.Depth -lt $MaxDepth) {
            try {
                $children = [System.IO.DirectoryInfo]::new((Get-IOPath $item.Path)).GetDirectories() |
                    Sort-Object Name -Descending
                foreach ($c in $children) {
                    $stack.Push(@{
                        Path   = [System.IO.Path]::Combine($item.Path, $c.Name)
                        Depth  = $item.Depth + 1
                        Parent = $access
                        IsLink = [bool]($c.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
                    })
                }
            } catch {
                $errors += "Cannot list subfolders: $($_.Exception.GetBaseException().Message)"
            }
        }

        if ($errors.Count) {
            $row.Error = $errors -join '; '
            $script:ErrorCount++
        }
        if (-not $DifferencesOnly -or $row.DiffersFromParent -ne 'No' -or $row.Error) { $row }
    }
    Write-Progress -Activity "Scanning share '$($Share.Name)'" -Completed
}

#region Main
if (-not $OutputPath) {
    $OutputPath = Join-Path $PSScriptRoot ("SharePermissions_{0}_{1:yyyyMMdd_HHmmss}.csv" -f $env:COMPUTERNAME, (Get-Date))
}

$shares = @(Get-SmbShare | Where-Object {
    $s = $_
    $s.Path -and $s.ShareType -eq 'FileSystemDirectory' -and
    ($IncludeAdminShares -or -not $s.Special) -and
    @($ShareName | Where-Object { $s.Name -like $_ }).Count
} | Sort-Object Name)

if (-not $shares.Count) {
    Write-Warning 'No matching file shares found.'
    return
}

Write-Host "Scanning $($shares.Count) share(s): $($shares.Name -join ', ')"
$shares | ForEach-Object { Get-ShareReport $_ } |
    Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host ''
Write-Host "Folders checked:         $($script:FolderCount)"
Write-Host "Different from parent:   $($script:DiffCount)"
Write-Host "Errors or skipped links: $($script:ErrorCount)"
Write-Host "Report: $OutputPath"
#endregion
