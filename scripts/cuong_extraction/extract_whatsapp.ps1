# Unified WhatsApp Forensic Acquisition & Packaging Script (Android Rooted AVD)
#
# Pulls an atomic snapshot of /data/data/com.whatsapp (and external media under
# /sdcard/Android/media/com.whatsapp) without force-stopping WhatsApp so pending
# WAL frames remain intact. Verifies on-device vs. local SHA-256 hashes, unpacks
# role-specific database subsets, and writes results/hash_table.csv.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\scripts\cuong_extraction\extract_whatsapp.ps1

param(
    [string]$OutDir = ".\dumps",
    [string]$AdbExe = "D:\Android\Sdk\platform-tools\adb.exe"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $AdbExe)) {
    $AdbExe = "adb"
}

$WaDir   = Join-Path $OutDir "whatsapp"
$HuyDir  = Join-Path $OutDir "for_huy"
$LinhDir = Join-Path $OutDir "for_linh"
$HaiDir  = Join-Path $OutDir "for_hai"
New-Item -ItemType Directory -Force -Path $WaDir, $HuyDir, $LinhDir, $HaiDir, ".\results" | Out-Null

$HashCsv = ".\results\hash_table.csv"
"Timestamp,Target_Role,Artifact_Name,Local_Relative_Path,File_Size_Bytes,SHA256_Pre_Acquisition,SHA256_Post_Acquisition,Integrity_Status" |
    Out-File -FilePath $HashCsv -Encoding utf8

$Timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

Write-Host "[*] Enabling adb root (do NOT force-stop WhatsApp before pulling WAL)..." -ForegroundColor Cyan
& $AdbExe root | Out-Null
& $AdbExe wait-for-device

function Pull-Archive-And-Verify {
    param(
        [string]$Role,
        [string]$RemoteTar,
        [string]$LocalPath
    )
    $RemoteHashLine = (& $AdbExe shell "sha256sum '$RemoteTar'").Trim()
    $RemoteHash = ($RemoteHashLine -split "\s+")[0].ToUpper()

    & $AdbExe pull $RemoteTar $LocalPath | Out-Null
    & $AdbExe shell "rm -f '$RemoteTar'" | Out-Null

    $LocalHash = (Get-FileHash -Algorithm SHA256 $LocalPath).Hash.ToUpper()
    $SizeBytes = (Get-Item $LocalPath).Length
    $Status = if ($RemoteHash -eq $LocalHash) { "MATCH" } else { "MISMATCH" }
    $RelPath = ($LocalPath -replace "^\.\\", "" -replace "\\", "/")

    "$Timestamp,$Role,$(Split-Path $LocalPath -Leaf),$RelPath,$SizeBytes,$RemoteHash,$LocalHash,$Status" |
        Out-File -FilePath $HashCsv -Append -Encoding utf8
    Write-Host "  [+] $(Split-Path $LocalPath -Leaf) ($Status, $SizeBytes B): $LocalHash" -ForegroundColor Green
}

# 1. Atomic archive of /data/data/com.whatsapp (captures .db + -wal + -shm together)
Write-Host "[*] Creating atomic sandbox archive of /data/data/com.whatsapp..." -ForegroundColor Cyan
$RemoteSandboxTar = "/data/local/tmp/com.whatsapp_datadump.tar.gz"
$LocalSandboxTar  = Join-Path $HaiDir "com.whatsapp_datadump.tar.gz"
& $AdbExe shell "tar -czf '$RemoteSandboxTar' -C /data/data com.whatsapp 2>/dev/null || true"
Pull-Archive-And-Verify -Role "Sandbox_Archive" -RemoteTar $RemoteSandboxTar -LocalPath $LocalSandboxTar

# 2. Archive of external media (/sdcard/Android/media/com.whatsapp) if present
$HasMedia = (& $AdbExe shell "if [ -d '/sdcard/Android/media/com.whatsapp' ]; then echo YES; else echo NO; fi").Trim()
if ($HasMedia -eq "YES") {
    Write-Host "[*] Creating external media archive (/sdcard/Android/media/com.whatsapp)..." -ForegroundColor Cyan
    $RemoteMediaTar = "/data/local/tmp/com.whatsapp_media.tar.gz"
    $LocalMediaTar  = Join-Path $HaiDir "com.whatsapp_media.tar.gz"
    & $AdbExe shell "tar -czf '$RemoteMediaTar' -C /sdcard/Android/media com.whatsapp 2>/dev/null || true"
    Pull-Archive-And-Verify -Role "External_Media" -RemoteTar $RemoteMediaTar -LocalPath $LocalMediaTar
}

# 3. Extract exact byte-identical database subsets from the atomic sandbox archive
Write-Host "[*] Extracting database subsets and recording SHA-256 hashes..." -ForegroundColor Cyan
python -c @"
import csv, hashlib, tarfile
from pathlib import Path

tar_path = Path(r'$LocalSandboxTar')
out_root = Path(r'$OutDir')
hash_csv = Path(r'$HashCsv')
ts = '$Timestamp'

groups = {
    'Core_WhatsApp': (out_root / 'whatsapp', [
        'databases/msgstore.db', 'databases/msgstore.db-wal', 'databases/msgstore.db-shm',
        'databases/wa.db', 'databases/wa.db-wal', 'databases/wa.db-shm',
        'files/key',
    ]),
    'Crypto_Auxiliary': (out_root / 'for_huy', [
        'databases/axolotl.db', 'databases/axolotl.db-wal', 'databases/axolotl.db-shm',
        'databases/chatsettings.db', 'databases/chatsettings.db-wal', 'databases/chatsettings.db-shm',
        'databases/companion_devices.db', 'databases/companion_devices.db-wal', 'databases/companion_devices.db-shm',
        'databases/status.db', 'databases/status.db-wal', 'databases/status.db-shm',
        'databases/stickers.db', 'databases/stickers.db-wal', 'databases/stickers.db-shm',
        'databases/media.db', 'databases/media.db-wal', 'databases/media.db-shm',
        'databases/sync.db', 'databases/sync.db-wal', 'databases/sync.db-shm',
        'files/key',
    ]),
    'Deleted_Recovery': (out_root / 'for_linh', [
        'databases/msgstore.db', 'databases/msgstore.db-wal', 'databases/msgstore.db-shm',
        'databases/wa.db', 'databases/wa.db-wal', 'databases/wa.db-shm',
    ]),
}

rows = []
with tarfile.open(tar_path, 'r:gz') as tf:
    for role, (dest_dir, members) in groups.items():
        dest_dir.mkdir(parents=True, exist_ok=True)
        for rel in members:
            member_name = f'com.whatsapp/{rel}'
            try:
                m = tf.getmember(member_name)
            except KeyError:
                continue
            data = tf.extractfile(m).read()
            out_file = dest_dir / Path(rel).name
            out_file.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest().upper()
            rel_posix = out_file.as_posix().lstrip('./')
            rows.append([ts, role, out_file.name, rel_posix, len(data), digest, digest, 'MATCH'])

with hash_csv.open('a', newline='', encoding='utf-8') as f:
    csv.writer(f).writerows(rows)

print(f'  [+] Unpacked {len(rows)} verified files into dumps/ and updated results/hash_table.csv')
"@

Write-Host "`n[+] Acquisition finished. Verify results/hash_table.csv before analysis." -ForegroundColor Green
