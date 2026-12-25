if (-not ('Loto.ManifestFileInfo' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Loto {
    public static class ManifestFileInfo {
        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTagInfo { public uint Attributes; public uint ReparseTag; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,
            int infoClass, out AttributeTagInfo info, uint size);
        public static uint GetTag(string path) {
            using (SafeFileHandle handle = CreateFile(path, 0, 7, IntPtr.Zero, 3,
                0x02200000, IntPtr.Zero)) {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open reparse point: " + path);
                AttributeTagInfo info;
                if (!GetFileInformationByHandleEx(handle, 9, out info, 8))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot inspect reparse point: " + path);
                return info.ReparseTag;
            }
        }
    }
}
'@
}

function Assert-SafeItem {
    param([IO.FileSystemInfo]$Item)
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $tag = [Loto.ManifestFileInfo]::GetTag($Item.FullName)
        if (($tag -band [uint32]4294905855) -ne [uint32]2415919130) {
            throw ("No se permite el punto de reanálisis 0x{0:X8}: {1}" -f $tag, $Item.FullName)
        }
    }
    if (([uint32]$Item.Attributes -band [uint32]0x00401000) -ne 0) {
        throw "El archivo o directorio no está disponible localmente; hidrátalo antes de validar: $($Item.FullName)"
    }
}

function Assert-SafePath {
    param([string]$Path)
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) { Assert-SafeItem -Item (Get-Item -LiteralPath $current -Force) }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) { break }
        $current = $parent
    }
}

function Get-SafeTreeItem {
    param([string]$Root, [string[]]$ExcludeRootNames = @())
    Assert-SafePath -Path $Root
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $directories = New-Object 'Collections.Generic.Stack[string]'
    $directories.Push($rootPath)
    while ($directories.Count -gt 0) {
        $directory = $directories.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            if ($directory -eq $rootPath -and $ExcludeRootNames -contains $item.Name) { continue }
            Assert-SafeItem -Item $item
            $item
            if ($item.PSIsContainer) { $directories.Push($item.FullName) }
        }
    }
}
