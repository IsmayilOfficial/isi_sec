import { useEffect } from 'react';
import { ArrowLeft, ArrowRight, GraduationCap, X } from 'lucide-react';
import type { NavSection } from '../types/antivirus';

export interface DashboardTourStep {
  id: string;
  targetId: string;
  title: string;
  description: string;
  actionLabel?: string;
  actionTarget?: NavSection;
}

export const DASHBOARD_TOUR_STEPS: DashboardTourStep[] = [
  {
    id: 'step-hero',
    targetId: 'tour-hero',
    title: 'Состояние защиты и быстрые проверки',
    description:
      'Здесь отображается сводный статус всех экранов, версия локальных баз SHA-256 / YARA, статус автозапуска и время следующей плановой проверки. Кнопки справа запускают быстрое сканирование или обновление баз с проверкой подписи Ed25519.',
    actionLabel: 'Открыть сканер угроз',
    actionTarget: 'scanner',
  },
  {
    id: 'step-monitor',
    targetId: 'tour-monitor',
    title: 'Системный монитор, трафик процессов и S.M.A.R.T.',
    description:
      'Отслеживайте нагрузку ЦП и ОЗУ службы защиты, график сетевого трафика в реальном времени для выявления аномальной активности подозрительных процессов, а также здоровье физического системного диска (S.M.A.R.T.) через мост Electron.',
  },
  {
    id: 'step-quarantine',
    targetId: 'tour-quarantine',
    title: 'Карантин AES-256-GCM и игровой режим',
    description:
      'Изолированные файлы хранятся в зашифрованных контейнерах с ключом DPAPI SYSTEM. Ниже расположен переключатель режима «Не беспокоить», который откладывает плановые проверки и скрывает обычные уведомления во время игр.',
    actionLabel: 'Перейти в карантин',
    actionTarget: 'quarantine',
  },
  {
    id: 'step-timeline',
    targetId: 'tour-network-timeline',
    title: 'Сетевая активность и хронология событий',
    description:
      'Анализируйте заблокированные входящие и исходящие соединения за 24 часа, отмечайте обработанные алерты как «Просмотрено» и изучайте прогноз вероятной активности угроз по дням недели.',
    actionLabel: 'Открыть веб-фильтр',
    actionTarget: 'web',
  },
  {
    id: 'step-syslog',
    targetId: 'tour-system-log',
    title: 'Журнал критических событий системы',
    description:
      'В реальном времени фиксирует изменения автозапуска, доступ к защищённым файлам и события служб. Доступны фильтрация по категориям, поиск по имени процесса и экспорт выборки в CSV.',
    actionLabel: 'Открыть настройки',
    actionTarget: 'settings',
  },
  {
    id: 'step-shields',
    targetId: 'tour-shields',
    title: 'Модули защиты в реальном времени',
    description:
      'Четыре независимых экрана: файловый монитор блоками по 64 КиБ, поведенческий анализатор с откатом шифрования, защита пользовательских папок от вымогателей и локальный веб-фильтр браузера.',
    actionLabel: 'Управление папками и откатом',
    actionTarget: 'realtime',
  },
];

interface DashboardTourGuideProps {
  stepIndex: number;
  onChangeStep: (nextIndex: number) => void;
  onClose: () => void;
  onNavigate: (section: NavSection) => void;
}

export function DashboardTourGuide({
  stepIndex,
  onChangeStep,
  onClose,
  onNavigate,
}: DashboardTourGuideProps) {
  const total = DASHBOARD_TOUR_STEPS.length;
  const clampedIndex = Math.max(0, Math.min(total - 1, stepIndex));
  const step = DASHBOARD_TOUR_STEPS[clampedIndex];
  const isFirst = clampedIndex === 0;
  const isLast = clampedIndex === total - 1;

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      } else if (e.key === 'ArrowRight' && clampedIndex < total - 1) {
        onChangeStep(clampedIndex + 1);
      } else if (e.key === 'ArrowLeft' && clampedIndex > 0) {
        onChangeStep(clampedIndex - 1);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [clampedIndex, total, onChangeStep, onClose]);

  return (
    <div
      role="dialog"
      aria-modal="false"
      aria-labelledby="dashboard-tour-title"
      className="fixed bottom-5 left-1/2 -translate-x-1/2 z-40 w-[calc(100%-2rem)] max-w-2xl rounded-xl bg-white/95 dark:bg-[#1C2028]/95 backdrop-blur-xl border border-[#0067C0]/40 dark:border-[#4CC2FF]/40 shadow-2xl p-5 space-y-3.5 no-print"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span className="inline-flex items-center gap-1.5 font-medium text-[#0067C0] dark:text-[#4CC2FF]">
              <GraduationCap className="w-3.5 h-3.5 shrink-0" />
              <span>Интерактивное обучение</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Шаг {clampedIndex + 1} из {total}
            </span>
          </div>
          <h4
            id="dashboard-tour-title"
            className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            {step.title}
          </h4>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Завершить обучение"
          className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
        {step.description}
      </p>

      {/* Индикатор шагов */}
      <div className="grid grid-cols-6 gap-1.5" role="group" aria-label="Шаги обучения">
        {DASHBOARD_TOUR_STEPS.map((s, idx) => {
          const active = idx === clampedIndex;
          const completed = idx < clampedIndex;
          return (
            <button
              key={s.id}
              type="button"
              onClick={() => onChangeStep(idx)}
              aria-label={`Перейти к шагу ${idx + 1}: ${s.title}`}
              aria-current={active ? 'step' : undefined}
              className={`h-1.5 rounded-full transition-colors ${
                active
                  ? 'bg-[#0067C0] dark:bg-[#4CC2FF]'
                  : completed
                    ? 'bg-[#0067C0]/45 dark:bg-[#4CC2FF]/45'
                    : 'bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600'
              }`}
            />
          );
        })}
      </div>

      <div className="pt-1 flex flex-wrap items-center justify-between gap-3">
        <div>
          {step.actionLabel && step.actionTarget && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigate(step.actionTarget!);
              }}
              className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline inline-flex items-center gap-1 whitespace-nowrap"
            >
              <span>{step.actionLabel}</span>
              <ArrowRight className="w-3.5 h-3.5 shrink-0" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={isFirst}
            onClick={() => onChangeStep(clampedIndex - 1)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <ArrowLeft className="w-3.5 h-3.5 shrink-0" />
            <span>Назад</span>
          </button>

          {isLast ? (
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <span>Завершить обучение</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onChangeStep(clampedIndex + 1)}
              className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <span>Далее</span>
              <ArrowRight className="w-3.5 h-3.5 shrink-0" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
