function Resolve-Symlinks {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0, Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string] $Path
    )

    [string] $separator = '/'
    [string] $normalized = $Path.Replace('\', '/')
    [string[]] $parts = $normalized.Split($separator, [System.StringSplitOptions]::RemoveEmptyEntries)

    [string] $realPath = ''
    if ($normalized.StartsWith('/')) {
        $realPath = '/'
    }

    foreach ($part in $parts) {
        if ($realPath -and !$realPath.EndsWith($separator)) {
            $realPath += $separator
        }

        $realPath += $part

        # Keep trailing slash on bare Windows drive letters (e.g. C:/).
        if (-not($realPath.Contains($separator)) -and $realPath.EndsWith(':')) {
            $realPath += $separator
        }

        $item = Get-Item -LiteralPath $realPath -Force -ErrorAction Stop
        $linkTarget = $null
        if ($item.PSObject.Properties['LinkTarget'] -and $item.LinkTarget) {
            $linkTarget = [string]$item.LinkTarget
        } elseif ($item.PSObject.Properties['Target'] -and $item.Target) {
            $linkTarget = [string]($item.Target | Select-Object -First 1)
        }
        if ($linkTarget) {
            if ([System.IO.Path]::IsPathRooted($linkTarget)) {
                $realPath = [System.IO.Path]::GetFullPath($linkTarget).Replace('\', '/')
            } else {
                $parentDir = Split-Path -Path $item.FullName -Parent
                $combined = Join-Path -Path $parentDir -ChildPath $linkTarget
                $realPath = [System.IO.Path]::GetFullPath($combined).Replace('\', '/')
            }
        }
    }
    $realPath
}

$path = Resolve-Symlinks -Path $args[0]
Write-Output $path
