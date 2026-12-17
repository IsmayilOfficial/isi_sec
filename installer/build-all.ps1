# Сборка исиSec для Windows 10/11 (x64)
$ErrorActionPreference = "Stop"

Write-Host "[1/5] Проверка правил, тестирование и сборка ядра Rust, службы SYSTEM и обновлятора..."
cargo run --manifest-path updater/Cargo.toml -- validate-rules rules
cargo test --manifest-path engine/Cargo.toml
cargo test --manifest-path updater/Cargo.toml
cargo test --manifest-path service/Cargo.toml
cargo build --release --manifest-path engine/Cargo.toml
cargo build --release --manifest-path service/Cargo.toml
cargo build --release --manifest-path updater/Cargo.toml

Write-Host "[2/5] Сборка React UI..."
npm ci
npm run build

Write-Host "[3/5] Сборка Electron-оболочки..."
Push-Location app
npm ci
npm run build:electron
npx electron-builder --win dir --x64
Pop-Location

Write-Host "[4/5] Подготовка MSI-установщика (WiX Toolset v4)..."
wix build -ext WixToolset.Util.wixext installer/isiSec.wxs -o installer/dist/isiSec-1.0.0-x64.msi

Write-Host "[5/5] Готово: installer/dist/isiSec-1.0.0-x64.msi"
