import { useState } from 'react';
import { CheckCircle2, Globe, Plus, ShieldBan, Trash2 } from 'lucide-react';
import type { WebBlockedDomain, WebFilterLog } from '../types/antivirus';

interface WebProtectionViewProps {
  webShieldEnabled: boolean;
  onToggleWebShield: () => void;
  blocklist: WebBlockedDomain[];
  webLogs: WebFilterLog[];
  onAddDomain: (domain: string) => void;
  onRemoveDomain: (id: string) => void;
  onTestUrl: (url: string) => { blocked: boolean; matchedDomain?: string; category?: string };
}

export function WebProtectionView({
  webShieldEnabled,
  onToggleWebShield,
  blocklist,
  webLogs,
  onAddDomain,
  onRemoveDomain,
  onTestUrl,
}: WebProtectionViewProps) {
  const [urlInput, setUrlInput] = useState('https://phish-login-verify-example.invalid/auth');
  const [checkResult, setCheckResult] = useState<{
    url: string;
    blocked: boolean;
    category?: string;
  } | null>(null);
  const [newDomain, setNewDomain] = useState('');

  return (
    <div className="space-y-6">
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Globe className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Защита в вебе — расширение браузера (Manifest V3)
              </h2>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Фильтрует фишинговые и вредоносные адреса локально по правилам declarativeNetRequest в Microsoft Edge и Google Chrome. История браузера никуда не отправляется.
            </p>
          </div>

          <button
            type="button"
            onClick={onToggleWebShield}
            className={`px-4 py-2 rounded-lg text-xs font-medium whitespace-nowrap ${
              webShieldEnabled
                ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
                : 'bg-slate-200 dark:bg-slate-800 text-slate-800 dark:text-slate-200'
            }`}
          >
            {webShieldEnabled ? 'Веб-фильтр включён' : 'Веб-фильтр отключён'}
          </button>
        </div>

        {/* Проверка URL */}
        <form
          className="flex flex-col sm:flex-row gap-2 pt-2 border-t border-slate-200/80 dark:border-slate-800"
          onSubmit={(e) => {
            e.preventDefault();
            if (!urlInput.trim()) return;
            const res = onTestUrl(urlInput.trim());
            setCheckResult({
              url: urlInput.trim(),
              blocked: res.blocked,
              category: res.category,
            });
          }}
        >
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="Введите адрес для проверки локальным фильтром..."
            className="flex-1 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white whitespace-nowrap"
          >
            Проверить адрес
          </button>
        </form>

        {checkResult && (
          <div
            className={`rounded-lg px-4 py-3 text-xs flex items-center gap-2.5 ${
              checkResult.blocked
                ? 'bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300 border border-red-200 dark:border-red-900/60'
                : 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900/60'
            }`}
          >
            {checkResult.blocked ? (
              <ShieldBan className="w-4 h-4 shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            )}
            <span>
              {checkResult.blocked
                ? `Переход к ${checkResult.url} заблокирован (категория: ${checkResult.category})`
                : `Адрес ${checkResult.url} отсутствует в базе фишинговых и вредоносных доменов.`}
            </span>
          </div>
        )}
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Локальный чёрный список доменов
          </h3>
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!newDomain.trim()) return;
              onAddDomain(newDomain.trim().toLowerCase());
              setNewDomain('');
            }}
          >
            <input
              type="text"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="suspicious-domain.example"
              className="flex-1 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Блокировать</span>
            </button>
          </form>

          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {blocklist.map((entry) => (
              <div key={entry.id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-mono text-slate-900 dark:text-slate-100 truncate">
                    {entry.domain}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {entry.category} · добавлен {entry.addedAt}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={`Удалить ${entry.domain}`}
                  onClick={() => onRemoveDomain(entry.id)}
                  className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Журнал срабатываний веб-фильтра
          </h3>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {webLogs.map((log) => (
              <div key={log.id} className="py-2.5 space-y-1">
                <div className="text-xs font-mono text-slate-900 dark:text-slate-100 break-all">
                  {log.url}
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {log.timestamp} · {log.browser} · {log.category}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
