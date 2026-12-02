import { useState } from 'react';
import { Code2, FolderTree, Milestone, Terminal } from 'lucide-react';
import { KEY_MODULES, PROJECT_TREE_TEXT, ROADMAP_STAGES } from '../utils/projectFiles';

export function ArchitectureView() {
  const [selectedModuleIdx, setSelectedModuleIdx] = useState(0);
  const activeModule = KEY_MODULES[selectedModuleIdx];

  return (
    <div className="space-y-6">
      {/* Дерево проекта и ключевые модули */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-3">
          <div className="flex items-center gap-2">
            <FolderTree className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Структура проекта исиSec
            </h2>
          </div>
          <pre className="p-4 rounded-lg bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
            {PROJECT_TREE_TEXT}
          </pre>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Code2 className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Ключевые модули в репозитории
            </h2>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {KEY_MODULES.map((mod, idx) => (
              <button
                key={mod.path}
                type="button"
                onClick={() => setSelectedModuleIdx(idx)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-mono transition-colors ${
                  idx === selectedModuleIdx
                    ? 'bg-[#0067C0] text-white'
                    : 'bg-slate-100 dark:bg-[#14171D] text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800'
                }`}
              >
                {mod.path}
              </button>
            ))}
          </div>

          <div className="space-y-2">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300">
              {activeModule.role}
            </div>
            <pre className="p-4 rounded-lg bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
              {activeModule.snippet}
            </pre>
          </div>

          <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Terminal className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
              <span>Команды сборки под Windows 10/11 (PowerShell)</span>
            </div>
            <pre className="p-3 rounded-lg bg-slate-100 dark:bg-[#14171D] text-slate-800 dark:text-slate-200 text-xs font-mono overflow-x-auto">
{`cargo test --manifest-path engine/Cargo.toml
cargo build --release --manifest-path service/Cargo.toml
npm run build && pwsh ./installer/build-all.ps1`}
            </pre>
          </div>
        </div>
      </section>

      {/* План развития (Roadmap) */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Milestone className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            План развития (Roadmap): от MVP до мобильной защиты
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {ROADMAP_STAGES.map((stage) => (
            <div
              key={stage.phase}
              className="rounded-xl border border-slate-200/90 dark:border-slate-800 bg-slate-50/60 dark:bg-[#151820] p-4 space-y-2.5"
            >
              <div className="text-xs font-semibold text-[#0067C0] dark:text-[#4CC2FF]">
                {stage.phase} · {stage.timeframe}
              </div>
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {stage.title}
              </div>
              <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                {stage.deliverables.map((d, idx) => (
                  <li key={idx}>• {d}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
