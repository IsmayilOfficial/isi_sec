import { ArrowRight, BookOpen, GraduationCap } from 'lucide-react';
import type { NavSection } from '../types/antivirus';

interface KnowledgeCenterWidgetProps {
  onNavigate: (section: NavSection) => void;
  onStartTour?: () => void;
  isTourActive?: boolean;
  className?: string;
}

interface KnowledgeFaqItem {
  id: string;
  question: string;
  answer: string;
  links: Array<{
    label: string;
    target: NavSection;
  }>;
}

const FAQ_ITEMS: KnowledgeFaqItem[] = [
  {
    id: 'false-positive',
    question: 'Что делать при ложном срабатывании?',
    answer:
      'Откройте карантин и запустите проверку SHA-256 по облачной базе. Если угроза не подтвердилась, нажмите «Восстановить и исключить» или добавьте доверенный PKI-сертификат разработчика.',
    links: [
      { label: 'Открыть карантин', target: 'quarantine' },
      { label: 'Сертификаты и исключения', target: 'settings' },
    ],
  },
  {
    id: 'gaming-cpu',
    question: 'Как снизить нагрузку во время игр?',
    answer:
      'Включите «Игровой режим», чтобы подавить всплывающие уведомления и отложить плановые проверки. В параметрах расписания также можно ограничить фоновую квоту процессора до 10% или 15%.',
    links: [{ label: 'Настройки расписания и ЦП', target: 'settings' }],
  },
  {
    id: 'ransomware-folders',
    question: 'Как защитить папки от шифровальщиков?',
    answer:
      'Проверьте, что активны «Защита папок от вымогателей» и «Поведенческий монитор». Они блокируют массовое шифрование и разрешают запись в документы только доверенным программам.',
    links: [{ label: 'Защищённые папки и откат', target: 'realtime' }],
  },
];

export function KnowledgeCenterWidget({
  onNavigate,
  onStartTour,
  isTourActive = false,
  className = '',
}: KnowledgeCenterWidgetProps) {
  return (
    <section
      aria-labelledby="knowledge-center-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-4 ${className}`}
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
          <h3
            id="knowledge-center-heading"
            className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Центр знаний
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            · Частые вопросы и быстрые переходы
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0 self-start sm:self-auto">
          {onStartTour && (
            <button
              type="button"
              onClick={onStartTour}
              aria-pressed={isTourActive}
              className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <GraduationCap className="w-3.5 h-3.5 shrink-0" />
              <span>{isTourActive ? 'Обучение активно' : 'Начать обучение'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            <span>Все параметры защиты</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-5 md:gap-0 divide-y md:divide-y-0 md:divide-x divide-slate-200/80 dark:divide-slate-800">
        {FAQ_ITEMS.map((item, idx) => {
          const padClass =
            idx === 0
              ? 'md:pr-5'
              : idx === 1
                ? 'pt-4 md:pt-0 md:px-5'
                : 'pt-4 md:pt-0 md:pl-5';

          return (
            <article key={item.id} className={`${padClass} flex flex-col justify-between gap-3`}>
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {item.question}
                </h4>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {item.answer}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 pt-1">
                {item.links.map((link) => (
                  <button
                    key={`${item.id}-${link.target}-${link.label}`}
                    type="button"
                    onClick={() => onNavigate(link.target)}
                    className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                  >
                    <span>{link.label}</span>
                    <ArrowRight className="w-3 h-3 shrink-0" />
                  </button>
                ))}
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}
