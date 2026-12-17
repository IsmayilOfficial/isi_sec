import { useEffect, useState, type FormEvent } from 'react';
import { Eye, EyeOff, Lock, ShieldAlert, Timer, X } from 'lucide-react';
import type { TamperActionDescriptor, TamperStatus } from '../types/antivirus';

interface TamperPinModalProps {
  open: boolean;
  action: TamperActionDescriptor | null;
  status: TamperStatus;
  errorMessage: string | null;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmitPin: (pin: string) => Promise<void>;
}

export function TamperPinModal({
  open,
  action,
  status,
  errorMessage,
  isSubmitting,
  onClose,
  onSubmitPin,
}: TamperPinModalProps) {
  const [pin, setPin] = useState('');
  const [showPin, setShowPin] = useState(false);
  const [countdownSecs, setCountdownSecs] = useState(status.lockoutRemainingSecs);

  useEffect(() => {
    setCountdownSecs(status.lockoutRemainingSecs);
  }, [status.lockoutRemainingSecs, open]);

  useEffect(() => {
    if (!open || countdownSecs <= 0) return;
    const timer = window.setInterval(() => {
      setCountdownSecs((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [open, countdownSecs]);

  useEffect(() => {
    if (!open) {
      setPin('');
      setShowPin(false);
    }
  }, [open]);

  if (!open || !action) return null;

  const isLocked = countdownSecs > 0;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (isLocked || isSubmitting || !pin) return;
    const entered = pin;
    setPin('');
    await onSubmitPin(entered);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="tamper-pin-modal-title"
    >
      <div className="w-full max-w-md rounded-2xl bg-white dark:bg-[#1C2028] border border-slate-200 dark:border-slate-700 shadow-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-[#0067C0]/10 dark:bg-[#4CC2FF]/15 text-[#0067C0] dark:text-[#4CC2FF] flex items-center justify-center shrink-0">
              <Lock className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2
                id="tamper-pin-modal-title"
                className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 truncate"
              >
                Защита от изменений (PIN-код)
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                Проверка выполняется в службе SYSTEM ({status.kdf})
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Отменить операцию"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="p-5 space-y-4">
          <div className="rounded-xl bg-slate-50 dark:bg-[#14171D] border border-slate-200/80 dark:border-slate-800 px-3.5 py-3 space-y-1">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              {action.title}
            </div>
            <div className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              {action.description}
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all pt-1">
              Объект: {action.target}
            </div>
          </div>

          {isLocked ? (
            <div
              role="alert"
              className="rounded-xl border border-red-500/40 bg-red-500/10 px-3.5 py-3 flex items-start gap-2.5 text-xs text-red-700 dark:text-red-300"
            >
              <Timer className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="space-y-0.5 tabular-nums">
                <div className="font-semibold">
                  Повторный ввод заблокирован на {countdownSecs} сек.
                </div>
                <div className="text-[11px] opacity-90">
                  Экспоненциальная задержка после {status.failedAttempts} неудачных попыток. Попытка зафиксирована в Центре событий.
                </div>
              </div>
            </div>
          ) : errorMessage ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 flex items-start gap-2 text-xs text-amber-800 dark:text-amber-300"
            >
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{errorMessage}</span>
            </div>
          ) : null}

          <div className="space-y-1.5">
            <label
              htmlFor="tamper-pin-input"
              className="text-xs font-medium text-slate-700 dark:text-slate-300 block"
            >
              Введите PIN-код администратора защиты
            </label>
            <div className="relative">
              <input
                id="tamper-pin-input"
                type={showPin ? 'text' : 'password'}
                value={pin}
                onChange={(e) => setPin(e.target.value)}
                disabled={isLocked || isSubmitting}
                autoFocus
                autoComplete="off"
                maxLength={64}
                placeholder="Минимум 4 символа"
                className="w-full pl-3 pr-10 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#14171D] text-sm font-mono tracking-wider text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#0067C0] disabled:opacity-60"
              />
              <button
                type="button"
                onClick={() => setShowPin((v) => !v)}
                aria-label={showPin ? 'Скрыть PIN' : 'Показать PIN'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                {showPin ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Отмена
            </button>
            <button
              type="submit"
              disabled={isLocked || isSubmitting || pin.length < 4}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white disabled:opacity-50"
            >
              {isSubmitting ? 'Проверка...' : 'Подтвердить PIN'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
