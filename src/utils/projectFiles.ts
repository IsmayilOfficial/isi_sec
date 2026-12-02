export interface ProjectTreeNode {
  path: string;
  role: string;
  language: 'rust' | 'typescript' | 'javascript' | 'xml' | 'powershell';
  snippet: string;
}

export const PROJECT_TREE_TEXT = `isiSec/
├── app/                         # Клиент Electron + React UI (Windows 11 Mica)
│   ├── package.json
│   └── electron/
│       ├── main.ts              # Окно Mica, системный трей, CLI --scan-path, IPC клиент
│       └── preload.ts           # Безопасный contextBridge без nodeIntegration
├── service/                     # Системная служба Windows (NT AUTHORITY\\SYSTEM)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs              # Named Pipe IPC (\\\\.\\pipe\\isiSecCoreIPC), самозащита Ed25519
│       ├── audio_alert.rs       # Звуковые оповещения Windows (MessageBeep / PlaySoundW WAV)
│       ├── autostart.rs         # Запись автозапуска в реестр Windows (RegSetValueExW)
│       ├── fs_watcher.rs        # Наблюдатель ФС, поведенческий монитор, откат шифрования
│       ├── quarantine.rs        # Шифрованный карантин AES-256-GCM + DPAPI ключ
│       ├── telemetry.rs         # Телеметрия ЦП и ОЗУ хоста/службы через sysinfo
│       └── db.rs                # Локальная БД SQLite (журналы, карантин, настройки)
├── engine/                      # Нативный 4-слойный сканер на Rust
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs               # Потоковое чтение блоками 64 КиБ, квота ЦП <= 15%
│   │   ├── sha256_db.rs         # Слой 1: Локальная база SHA-256 хешей
│   │   ├── yara_engine.rs       # Слой 2: Движок YARA-правил (Aho-Corasick)
│   │   ├── heuristics.rs        # Слой 3: Энтропия Шеннона, PE-упаковщики, WinAPI, макросы
│   │   └── cloud_lookup.rs      # Слой 4: Опциональная проверка только SHA-256 хеша
│   └── tests/
│       └── eicar_and_heuristics.rs  # Тесты на EICAR и эвристику
├── extension/                   # Браузерное расширение Manifest V3 (Edge / Chrome)
│   ├── manifest.json
│   ├── background.js
│   ├── rules.json
│   ├── blocked.html
│   └── popup.html / popup.js
├── updater/                     # Модуль подписанного автообновления баз угроз
│   ├── Cargo.toml
│   └── src/main.rs              # Проверка Ed25519 подписи и SHA-256, атомарная замена
├── installer/                   # Установщик MSI и сборочный конвейер
│   ├── isiSec.wxs               # WiX v4: служба SYSTEM + контекстное меню Проводника
│   └── build-all.ps1            # Сборка Rust + Vite/React + Electron + MSI
└── src/                         # Исходный код React UI (TypeScript + Tailwind CSS)`;

export const KEY_MODULES: ProjectTreeNode[] = [
  {
    path: 'engine/src/lib.rs',
    role: 'Ядро 4-слойного сканера и троттлинг ЦП <= 15%',
    language: 'rust',
    snippet: `// 4 слоя: SHA-256 (64 КиБ блоки) -> YARA -> Эвристика -> Облачный хеш (opt-in)
let target_threads = ((cpu_count as f32) * (config.max_cpu_percent / 100.0))
    .ceil().max(1.0) as usize;
let pool = rayon::ThreadPoolBuilder::new().num_threads(target_threads).build()?;`,
  },
  {
    path: 'service/src/autostart.rs',
    role: 'Регистрация автозапуска Windows через Win32 Registry API',
    language: 'rust',
    snippet: `// Безопасная запись в HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
let cmd = build_autostart_command(exe_path, start_minimized)?; // "...\\isiSec.exe" --minimized
RegSetValueExW(hkey, PCWSTR(value_name_w.as_ptr()), 0, REG_SZ, Some(byte_slice));`,
  },
  {
    path: 'service/src/fs_watcher.rs',
    role: 'Поведенческий монитор и теневой откат шифровальщиков',
    language: 'rust',
    snippet: `// Снимок файла до перезаписи и автоматический откат при >= 5 высокоэнтропийных записях
pub fn inspect_write_burst(&mut self, pid: u32, ..., target_file: &Path, sample: &[u8]) -> Option<RollbackEvent> {
    if queue.len() >= 5 { /* Восстановление из shadow_backups */ }
}`,
  },
  {
    path: 'service/src/quarantine.rs',
    role: 'Изоляция и шифрование карантина AES-256-GCM',
    language: 'rust',
    snippet: `// Запечатанное хранилище .isq с уникальным 96-битным nonce на каждый объект
let cipher = Aes256Gcm::new_from_slice(&self.master_key)?;
let ciphertext = cipher.encrypt(nonce, plaintext.as_ref())?;`,
  },
  {
    path: 'app/electron/main.ts',
    role: 'Electron UI, системный трей (Tray) и автозапуск',
    language: 'typescript',
    snippet: `tray = new Tray(buildTrayIcon('protected'));
tray.setContextMenu(Menu.buildFromTemplate([
  { label: 'Открыть окно исиSec', click: () => showMainWindow('overview') },
  { label: 'Быстрая проверка', click: () => showMainWindow('scanner') },
]));`,
  },
  {
    path: 'installer/isiSec.wxs',
    role: 'WiX v4 MSI: служба LocalSystem и контекстное меню Проводника',
    language: 'xml',
    snippet: `<ServiceInstall Name="isiSecService" Start="auto" Account="LocalSystem" />
<RegistryKey Root="HKLM" Key="Software\\Classes\\*\\shell\\isiSecScan">
  <RegistryValue Type="string" Value="Проверить с помощью исиSec" />
</RegistryKey>`,
  },
];

export interface RoadmapStage {
  phase: string;
  title: string;
  timeframe: string;
  deliverables: string[];
}

export const ROADMAP_STAGES: RoadmapStage[] = [
  {
    phase: 'Этап 1 · MVP',
    title: 'Локальное ядро и защита Windows 10/11',
    timeframe: 'Месяцы 1–3',
    deliverables: [
      'Нативный сканер Rust (SHA-256 + YARA + эвристика) с потоковым чтением блоками 64 КиБ',
      'Разделение процессов: служба NT AUTHORITY\\SYSTEM + Electron UI через Named Pipe IPC',
      'Шифрованный карантин AES-256-GCM в SQLite и контекстное меню Проводника',
      'Интеграционный тест на EICAR и проверка целостности бинарных файлов Ed25519',
    ],
  },
  {
    phase: 'Этап 2 · Бета-тестирование',
    title: 'Поведенческий откат и стабилизация в реальной среде',
    timeframe: 'Месяцы 4–6',
    deliverables: [
      'Драйвер-фильтр / ReadDirectoryChangesW для защиты папок от массового шифрования с откатом',
      'Автоматический игровой режим «Не беспокоить» при полноэкранных DirectX/Vulkan приложениях',
      'Подписанный дельта-обновлятор баз сигнатур и публикация MSI-установщика (WiX v4)',
      'Закрытое бета-тестирование на 500+ рабочих станциях Windows 10/11 с профилированием ЦП <= 15%',
    ],
  },
  {
    phase: 'Этап 3 · Облачная интеграция',
    title: 'Приватная репутация хешей и расширение веб-защиты',
    timeframe: 'Месяцы 7–9',
    deliverables: [
      'Опциональный k-анонимный облачный сервис репутации SHA-256 префиксов (без отправки файлов)',
      'Синхронизация подписанных списков фишинговых доменов для расширения Edge / Chrome MV3',
      'Автоматическая генерация PDF-отчетов аудита и централизованный экспорт журналов',
    ],
  },
  {
    phase: 'Этап 4 · Кроссплатформенность и мобильная защита',
    title: 'Выход на Android и iOS с общим ядром Rust',
    timeframe: 'Месяцы 10–14',
    deliverables: [
      'Перенос ядра isisec_engine через UniFFI (Kotlin/Android и Swift/iOS)',
      'Мобильный антифишинг-фильтр (VPN/DNS-уровень без внешнего проксирования трафика)',
      'Сканирование загружаемых APK/архивов и единый приватный стандарт отчётности',
    ],
  },
];
