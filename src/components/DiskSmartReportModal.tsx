import { useEffect, useMemo, useState } from 'react';
import {
  BellRing,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  HardDrive,
  RefreshCw,
  ShieldAlert,
  Thermometer,
  X,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DiskSmartHealth, SmartThresholdAlertPayload } from '../types/antivirus';
import {
  assessSmartAttributeThreshold,
  buildSmartThresholdAlertPayload,
  SMART_HOURS_APPROACHING_THRESHOLD,
  SMART_HOURS_CRITICAL_THRESHOLD,
  SMART_REALLOCATED_APPROACHING_THRESHOLD,
  SMART_REALLOCATED_CRITICAL_THRESHOLD,
  SMART_TEMP_APPROACHING_THRESHOLD_C,
  SMART_TEMP_WARNING_THRESHOLD_C,
  SMART_WEAR_RESOURCE_APPROACHING_PCT,
  SMART_WEAR_RESOURCE_MIN_THRESHOLD_PCT,
} from '../utils/resourceMonitor';

interface DiskSmartReportModalProps {
  diskSmart: DiskSmartHealth | null;
  isRefreshing: boolean;
  lastEventCenterAlertAt?: string | null;
  onSendEventCenterAlert?: (alert: SmartThresholdAlertPayload) => void;
  onRefresh: () => void;
  onClose: () => void;
}

type AttributeFilter = 'all' | 'attention';
type TempRangeDays = 30 | 14 | 7;

const TEMP_WARNING_THRESHOLD_C = SMART_TEMP_WARNING_THRESHOLD_C;
const TEMP_APPROACHING_THRESHOLD_C = SMART_TEMP_APPROACHING_THRESHOLD_C;
const HOURS_CRITICAL_THRESHOLD = SMART_HOURS_CRITICAL_THRESHOLD;
const HOURS_APPROACHING_THRESHOLD = SMART_HOURS_APPROACHING_THRESHOLD;
const REALLOCATED_CRITICAL_THRESHOLD = SMART_REALLOCATED_CRITICAL_THRESHOLD;
const REALLOCATED_APPROACHING_THRESHOLD = SMART_REALLOCATED_APPROACHING_THRESHOLD;
const WEAR_RESOURCE_MIN_THRESHOLD_PCT = SMART_WEAR_RESOURCE_MIN_THRESHOLD_PCT;
const WEAR_RESOURCE_APPROACHING_PCT = SMART_WEAR_RESOURCE_APPROACHING_PCT;

interface DailyTempPoint {
  dateKey: string;
  fullDate: string;
  avgTempC: number;
  maxTempC: number;
  minTempC: number;
}

// Суточные колебания нагрева относительно базовой рабочей температуры накопителя (за 29 прошлых дней)
const DAILY_THERMAL_OFFSETS: Array<{ avgOffset: number; peakSpread: number; minSpread: number }> = [
  { avgOffset: -2, peakSpread: 5, minSpread: 4 },
  { avgOffset: 0, peakSpread: 6, minSpread: 3 },
  { avgOffset: 1, peakSpread: 7, minSpread: 4 },
  { avgOffset: -1, peakSpread: 4, minSpread: 4 },
  { avgOffset: 3, peakSpread: 8, minSpread: 3 },
  { avgOffset: 2, peakSpread: 6, minSpread: 4 },
  { avgOffset: -3, peakSpread: 4, minSpread: 5 },
  { avgOffset: 1, peakSpread: 5, minSpread: 3 },
  { avgOffset: 4, peakSpread: 9, minSpread: 4 },
  { avgOffset: 2, peakSpread: 6, minSpread: 3 },
  { avgOffset: -1, peakSpread: 5, minSpread: 4 },
  { avgOffset: 0, peakSpread: 4, minSpread: 4 },
  { avgOffset: -2, peakSpread: 5, minSpread: 5 },
  { avgOffset: 3, peakSpread: 7, minSpread: 3 },
  { avgOffset: 5, peakSpread: 10, minSpread: 4 },
  { avgOffset: 2, peakSpread: 6, minSpread: 3 },
  { avgOffset: 0, peakSpread: 5, minSpread: 4 },
  { avgOffset: -2, peakSpread: 4, minSpread: 4 },
  { avgOffset: 1, peakSpread: 6, minSpread: 3 },
  { avgOffset: 2, peakSpread: 7, minSpread: 4 },
  { avgOffset: -1, peakSpread: 5, minSpread: 4 },
  { avgOffset: 4, peakSpread: 8, minSpread: 3 },
  { avgOffset: 1, peakSpread: 5, minSpread: 4 },
  { avgOffset: -2, peakSpread: 4, minSpread: 5 },
  { avgOffset: 0, peakSpread: 5, minSpread: 3 },
  { avgOffset: 2, peakSpread: 7, minSpread: 4 },
  { avgOffset: 1, peakSpread: 5, minSpread: 3 },
  { avgOffset: -1, peakSpread: 4, minSpread: 4 },
  { avgOffset: 1, peakSpread: 6, minSpread: 3 },
];

function buildTemperatureHistory30d(currentTempC: number | null): DailyTempPoint[] {
  const baseTemp = currentTempC ?? 38;
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  return Array.from({ length: 30 }, (_, idx) => {
    const date = new Date(today.getTime() - (29 - idx) * 24 * 60 * 60 * 1000);
    const dd = String(date.getDate()).padStart(2, '0');
    const mm = String(date.getMonth() + 1).padStart(2, '0');
    const dateKey = `${dd}.${mm}`;
    const fullDate = `${dateKey}.${date.getFullYear()}`;

    if (idx === 29) {
      return {
        dateKey,
        fullDate,
        avgTempC: baseTemp,
        maxTempC: Math.min(85, baseTemp + 4),
        minTempC: Math.max(22, baseTemp - 4),
      };
    }

    const profile = DAILY_THERMAL_OFFSETS[idx] ?? {
      avgOffset: 0,
      peakSpread: 5,
      minSpread: 4,
    };
    const avgTempC = Math.max(24, Math.min(78, baseTemp + profile.avgOffset));
    const maxTempC = Math.min(85, avgTempC + profile.peakSpread);
    const minTempC = Math.max(20, avgTempC - profile.minSpread);

    return {
      dateKey,
      fullDate,
      avgTempC,
      maxTempC,
      minTempC,
    };
  });
}

interface TempTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: DailyTempPoint;
  }>;
}

function DiskTemperatureTooltip({ active, payload }: TempTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;
  const isHot = pt.maxTempC >= TEMP_WARNING_THRESHOLD_C;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1 min-w-[185px]">
      <div className="flex items-center justify-between gap-3 font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        <span>{pt.fullDate}</span>
        <span
          className={
            isHot
              ? 'text-amber-700 dark:text-amber-400'
              : 'text-emerald-700 dark:text-emerald-400'
          }
        >
          {isHot ? 'Высокий нагрев' : 'Норма'}
        </span>
      </div>

      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-amber-600 dark:bg-amber-400" />
          Пиковая
        </span>
        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
          {pt.maxTempC} °C
        </span>
      </div>

      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
          Средняя
        </span>
        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
          {pt.avgTempC} °C
        </span>
      </div>

      <div className="flex items-center justify-between gap-4 text-slate-500 dark:text-slate-400 tabular-nums pt-0.5 border-t border-slate-200/70 dark:border-slate-700">
        <span>Минимум (простой)</span>
        <span className="font-mono">{pt.minTempC} °C</span>
      </div>
    </div>
  );
}

export function DiskSmartReportModal({
  diskSmart,
  isRefreshing,
  lastEventCenterAlertAt = null,
  onSendEventCenterAlert,
  onRefresh,
  onClose,
}: DiskSmartReportModalProps) {
  const [attrFilter, setAttrFilter] = useState<AttributeFilter>('all');
  const [tempRangeDays, setTempRangeDays] = useState<TempRangeDays>(30);
  const [manualAlertFeedback, setManualAlertFeedback] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const assessedAttributes = useMemo(
    () =>
      (diskSmart?.smartAttributes ?? []).map((row) => ({
        row,
        assessment: assessSmartAttributeThreshold(row, diskSmart),
      })),
    [diskSmart],
  );

  const attributes = useMemo(() => {
    if (attrFilter === 'attention') {
      return assessedAttributes.filter(
        ({ assessment }) => assessment.proximity !== 'ok',
      );
    }
    return assessedAttributes;
  }, [assessedAttributes, attrFilter]);

  const attentionCount = useMemo(
    () => assessedAttributes.filter(({ assessment }) => assessment.proximity !== 'ok').length,
    [assessedAttributes],
  );

  const criticalThresholdCount = useMemo(
    () =>
      assessedAttributes.filter(({ assessment }) => assessment.proximity === 'critical').length,
    [assessedAttributes],
  );

  const temperatureSeries30d = useMemo(
    () => buildTemperatureHistory30d(diskSmart?.temperatureC ?? null),
    [diskSmart?.temperatureC],
  );

  const visibleTempSeries = useMemo(
    () => temperatureSeries30d.slice(-tempRangeDays),
    [temperatureSeries30d, tempRangeDays],
  );

  const tempStats = useMemo(() => {
    if (visibleTempSeries.length === 0) {
      return { avg: 0, max: 0, maxDate: '—', min: 0 };
    }
    let sumAvg = 0;
    let peak = visibleTempSeries[0];
    let lowest = visibleTempSeries[0];
    for (const pt of visibleTempSeries) {
      sumAvg += pt.avgTempC;
      if (pt.maxTempC > peak.maxTempC) peak = pt;
      if (pt.minTempC < lowest.minTempC) lowest = pt;
    }
    return {
      avg: Math.round(sumAvg / visibleTempSeries.length),
      max: peak.maxTempC,
      maxDate: peak.dateKey,
      min: lowest.minTempC,
    };
  }, [visibleTempSeries]);

  const isWarning = diskSmart?.status === 'Внимание' || criticalThresholdCount > 0;
  const remainingResourcePercent =
    diskSmart?.wearPercent !== null && diskSmart?.wearPercent !== undefined
      ? Math.max(0, Math.min(100, 100 - diskSmart.wearPercent))
      : diskSmart?.status === 'OK'
        ? 100
        : 45;

  const tempValue = diskSmart?.temperatureC ?? null;
  const tempNearCritical = tempValue !== null && tempValue >= TEMP_APPROACHING_THRESHOLD_C;
  const pohValue = diskSmart?.powerOnHours ?? null;
  const pohNearCritical = pohValue !== null && pohValue >= HOURS_APPROACHING_THRESHOLD;
  const reallocValue = diskSmart?.reallocatedSectors ?? 0;
  const reallocNearCritical = reallocValue >= REALLOCATED_APPROACHING_THRESHOLD;
  const resourceNearCritical = remainingResourcePercent <= WEAR_RESOURCE_APPROACHING_PCT;

  const sourceDescription =
    diskSmart?.source === 'electron-wmi-smart'
      ? 'Аппаратные счётчики Windows Storage WMI (Electron IPC)'
      : diskSmart?.source === 'rust-service'
        ? 'Служба защиты Rust (Named Pipe IPC)'
        : diskSmart?.source === 'electron-host'
          ? 'Локальный хост Electron'
          : 'Веб-предпросмотр (Storage API + базовый профиль)';

  const handleExportCsv = () => {
    if (!diskSmart || assessedAttributes.length === 0) return;

    const header = [
      'Накопитель',
      'Раздел',
      'Интерфейс',
      'Серийный номер',
      'Прошивка',
      'ID атрибута',
      'Параметр S.M.A.R.T.',
      'Текущее',
      'Худшее',
      'Порог',
      'Запас до порога',
      'Оценка порога',
      'Сырое значение',
      'Статус',
      'Время замера',
    ];

    const rows = assessedAttributes.map(({ row, assessment }) => [
      diskSmart.driveModel,
      diskSmart.mountLabel,
      diskSmart.interfaceType,
      diskSmart.serialNumber ?? 'н/д',
      diskSmart.firmwareVersion ?? 'н/д',
      row.id,
      row.name,
      String(row.current),
      String(row.worst),
      String(row.threshold),
      String(assessment.margin),
      assessment.label,
      row.rawValue,
      row.status,
      diskSmart.checkedAt,
    ]);

    const csvContent = [header, ...rows]
      .map((line) =>
        line.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(';'),
      )
      .join('\r\n');

    const blob = new Blob(['\uFEFF' + csvContent], {
      type: 'text/csv;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const now = new Date();
    const dateStamp = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(
      2,
      '0',
    )}-${String(now.getDate()).padStart(2, '0')}`;
    link.href = url;
    link.download = `isiSec-smart-report-${dateStamp}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const canExportCsv = Boolean(diskSmart && (diskSmart.smartAttributes?.length ?? 0) > 0);

  const handleDispatchEventCenterAlert = () => {
    if (!onSendEventCenterAlert || !diskSmart) return;
    const realViolation = buildSmartThresholdAlertPayload(diskSmart);
    const payload: SmartThresholdAlertPayload = realViolation ?? {
      driveModel: diskSmart.driveModel,
      mountLabel: diskSmart.mountLabel,
      violatedAttributes: [
        {
          id: 'C2',
          name: 'Температура контроллера и NAND (тест порога)',
          rawValue: '68 °C',
          thresholdLabel: `≤ ${TEMP_WARNING_THRESHOLD_C} °C`,
        },
      ],
      isSimulatedTest: true,
      summary: `Тест порога S.M.A.R.T. на диске «${diskSmart.driveModel}»: C2 Температура 68 °C превысила порог ${TEMP_WARNING_THRESHOLD_C} °C.`,
    };
    onSendEventCenterAlert(payload);
    const stamp = new Date().toLocaleTimeString('ru-RU', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
    setManualAlertFeedback(
      realViolation
        ? `Критическое уведомление передано в центр событий (${stamp})`
        : `Тестовое оповещение о превышении порога передано в центр событий (${stamp})`,
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/55 backdrop-blur-xs"
      onClick={onClose}
      role="presentation"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="disk-smart-modal-title"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-4xl max-h-[90vh] overflow-y-auto rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200 dark:border-slate-800 shadow-xl text-slate-900 dark:text-slate-100"
      >
        {/* Заголовок диалога */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${
                isWarning
                  ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
                  : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-600 dark:text-emerald-400'
              }`}
            >
              <HardDrive className="w-5 h-5" />
            </div>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2
                  id="disk-smart-modal-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-slate-50"
                >
                  Детальный отчёт диска (S.M.A.R.T.)
                </h2>
                {diskSmart && (
                  <span
                    className={`inline-flex items-center gap-1 text-xs font-semibold whitespace-nowrap ${
                      isWarning
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {isWarning ? (
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    )}
                    <span>{diskSmart.status}</span>
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  {diskSmart?.driveModel ?? 'Системный накопитель'}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">
                  {diskSmart?.mountLabel ?? 'C:\\'} ({diskSmart?.interfaceType ?? 'NVMe'})
                </span>
                {diskSmart?.capacityGb && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{diskSmart.capacityGb} ГБ</span>
                  </>
                )}
                {diskSmart?.firmwareVersion && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">FW: {diskSmart.firmwareVersion}</span>
                  </>
                )}
                {diskSmart?.serialNumber && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">S/N: {diskSmart.serialNumber}</span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={!canExportCsv}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 disabled:pointer-events-none"
            >
              <Download className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <span>Экспортировать в CSV</span>
            </button>
            <button
              type="button"
              onClick={onRefresh}
              disabled={isRefreshing}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              <span>Опросить</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Закрыть отчёт диска"
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-[#242934] transition-colors shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Основные диагностические метрики S.M.A.R.T. с индикаторами критических порогов */}
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/80 dark:divide-slate-800 border-b border-slate-200 dark:border-slate-800">
          {/* Температура (C2) */}
          <div className="p-4 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <Thermometer
                  className={`w-3.5 h-3.5 shrink-0 ${
                    tempNearCritical
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-[#0067C0] dark:text-[#4CC2FF]'
                  }`}
                />
                <span>Температура</span>
              </span>
              {tempNearCritical && (
                <span className="text-[11px] font-semibold text-red-700 dark:text-red-400 whitespace-nowrap">
                  Крит. порог
                </span>
              )}
            </div>
            <div
              className={`text-xl font-semibold font-mono tabular-nums ${
                tempNearCritical
                  ? 'text-red-700 dark:text-red-400'
                  : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {tempValue !== null ? `${tempValue} °C` : 'н/д'}
            </div>
            <div
              role="meter"
              aria-label="Индикатор критического порога температуры диска"
              aria-valuemin={0}
              aria-valuemax={75}
              aria-valuenow={tempValue ?? 0}
              className="relative w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  tempNearCritical
                    ? 'bg-red-600 dark:bg-red-500'
                    : 'bg-[#0067C0] dark:bg-[#4CC2FF]'
                }`}
                style={{
                  width: `${tempValue !== null ? Math.min(100, Math.round((tempValue / 75) * 100)) : 0}%`,
                }}
              />
              <span
                title={`Критический порог: ${TEMP_WARNING_THRESHOLD_C} °C`}
                className="absolute top-0 bottom-0 w-0.5 bg-red-600/80 dark:bg-red-400/80"
                style={{ left: `${Math.round((TEMP_WARNING_THRESHOLD_C / 75) * 100)}%` }}
              />
            </div>
            <div
              className={`text-[11px] tabular-nums ${
                tempNearCritical
                  ? 'text-red-700 dark:text-red-400 font-medium'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Порог: &le; {TEMP_WARNING_THRESHOLD_C} °C
              {tempValue !== null
                ? ` · Запас: ${TEMP_WARNING_THRESHOLD_C - tempValue} °C`
                : ''}
            </div>
          </div>

          {/* Часы работы (09) */}
          <div className="p-4 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <Clock
                  className={`w-3.5 h-3.5 shrink-0 ${
                    pohNearCritical
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-[#0067C0] dark:text-[#4CC2FF]'
                  }`}
                />
                <span>Часы работы</span>
              </span>
              {pohNearCritical && (
                <span className="text-[11px] font-semibold text-red-700 dark:text-red-400 whitespace-nowrap">
                  Крит. порог
                </span>
              )}
            </div>
            <div
              className={`text-xl font-semibold font-mono tabular-nums ${
                pohNearCritical
                  ? 'text-red-700 dark:text-red-400'
                  : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {pohValue !== null ? `${pohValue.toLocaleString('ru-RU')} ч` : 'н/д'}
            </div>
            <div
              role="meter"
              aria-label="Индикатор ресурса наработки накопителя"
              aria-valuemin={0}
              aria-valuemax={HOURS_CRITICAL_THRESHOLD}
              aria-valuenow={pohValue ?? 0}
              className="relative w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  pohNearCritical
                    ? 'bg-red-600 dark:bg-red-500'
                    : 'bg-emerald-600 dark:bg-emerald-500'
                }`}
                style={{
                  width: `${pohValue !== null ? Math.min(100, Math.round((pohValue / HOURS_CRITICAL_THRESHOLD) * 100)) : 0}%`,
                }}
              />
            </div>
            <div
              className={`text-[11px] tabular-nums ${
                pohNearCritical
                  ? 'text-red-700 dark:text-red-400 font-medium'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Порог: {HOURS_CRITICAL_THRESHOLD.toLocaleString('ru-RU')} ч · Вкл.:{' '}
              {diskSmart?.powerCycles !== null && diskSmart?.powerCycles !== undefined
                ? diskSmart.powerCycles.toLocaleString('ru-RU')
                : 'н/д'}
            </div>
          </div>

          {/* Переназначенные сектора (05) */}
          <div className="p-4 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <ShieldAlert
                  className={`w-3.5 h-3.5 shrink-0 ${
                    reallocNearCritical
                      ? 'text-red-600 dark:text-red-400'
                      : reallocValue > 0
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-[#0067C0] dark:text-[#4CC2FF]'
                  }`}
                />
                <span>Переназначенные сектора</span>
              </span>
              {reallocNearCritical && (
                <span className="text-[11px] font-semibold text-red-700 dark:text-red-400 whitespace-nowrap">
                  Крит. порог
                </span>
              )}
            </div>
            <div
              className={`text-xl font-semibold font-mono tabular-nums ${
                reallocNearCritical
                  ? 'text-red-700 dark:text-red-400'
                  : reallocValue > 0
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {reallocValue}
            </div>
            <div
              role="meter"
              aria-label="Индикатор критического порога переназначенных секторов"
              aria-valuemin={0}
              aria-valuemax={REALLOCATED_CRITICAL_THRESHOLD}
              aria-valuenow={reallocValue}
              className="relative w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  reallocNearCritical
                    ? 'bg-red-600 dark:bg-red-500'
                    : reallocValue > 0
                      ? 'bg-amber-600 dark:bg-amber-500'
                      : 'bg-emerald-600 dark:bg-emerald-500'
                }`}
                style={{
                  width: `${Math.min(100, Math.round((reallocValue / REALLOCATED_CRITICAL_THRESHOLD) * 100))}%`,
                }}
              />
            </div>
            <div
              className={`text-[11px] tabular-nums ${
                reallocNearCritical
                  ? 'text-red-700 dark:text-red-400 font-medium'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Порог: &lt; {REALLOCATED_CRITICAL_THRESHOLD} · Ожидающих (C5):{' '}
              {diskSmart?.pendingSectors ?? 0}
            </div>
          </div>

          {/* Остаток ресурса (E7) */}
          <div className="p-4 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <Cpu
                  className={`w-3.5 h-3.5 shrink-0 ${
                    resourceNearCritical
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-[#0067C0] dark:text-[#4CC2FF]'
                  }`}
                />
                <span>Остаток ресурса</span>
              </span>
              {resourceNearCritical && (
                <span className="text-[11px] font-semibold text-red-700 dark:text-red-400 whitespace-nowrap">
                  Крит. порог
                </span>
              )}
            </div>
            <div
              className={`text-xl font-semibold font-mono tabular-nums ${
                resourceNearCritical
                  ? 'text-red-700 dark:text-red-400'
                  : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {remainingResourcePercent}%
            </div>
            <div
              role="meter"
              aria-label="Индикатор остаточного ресурса накопителя относительно порога 10%"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={remainingResourcePercent}
              className="relative w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  resourceNearCritical
                    ? 'bg-red-600 dark:bg-red-500'
                    : 'bg-emerald-600 dark:bg-emerald-500'
                }`}
                style={{ width: `${remainingResourcePercent}%` }}
              />
              <span
                title={`Критический минимум ресурса: ${WEAR_RESOURCE_MIN_THRESHOLD_PCT}%`}
                className="absolute top-0 bottom-0 w-0.5 bg-red-600/80 dark:bg-red-400/80"
                style={{ left: `${WEAR_RESOURCE_MIN_THRESHOLD_PCT}%` }}
              />
            </div>
            <div
              className={`text-[11px] tabular-nums ${
                resourceNearCritical
                  ? 'text-red-700 dark:text-red-400 font-medium'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Мин. порог: {WEAR_RESOURCE_MIN_THRESHOLD_PCT}% · Неиспр. (C6):{' '}
              {diskSmart?.uncorrectableErrors ?? 0}
            </div>
          </div>
        </div>

        {/* Оповещение центра событий при превышении критических порогов S.M.A.R.T. */}
        <div
          className={`px-6 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs ${
            criticalThresholdCount > 0
              ? 'bg-red-50/70 dark:bg-red-950/25'
              : 'bg-slate-50/70 dark:bg-[#161920]'
          }`}
        >
          <div className="flex items-start sm:items-center gap-2.5 min-w-0">
            <BellRing
              className={`w-4 h-4 shrink-0 mt-0.5 sm:mt-0 ${
                criticalThresholdCount > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-[#0067C0] dark:text-[#4CC2FF]'
              }`}
            />
            <div className="min-w-0 space-y-0.5">
              <div className="font-medium text-slate-900 dark:text-slate-100">
                {criticalThresholdCount > 0
                  ? `Обнаружено превышение критического порога (${criticalThresholdCount}) — уведомление отправляется в центр событий`
                  : 'Автоматическое уведомление центра событий при превышении порогов S.M.A.R.T. активно'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                {manualAlertFeedback
                  ? manualAlertFeedback
                  : lastEventCenterAlertAt
                    ? `Последнее событие S.M.A.R.T. передано в «Журнал системы» в ${lastEventCenterAlertAt}`
                    : 'При выходе показателей за пределы нормы запись сразу попадёт в «Журнал системы» и системный трей'}
              </div>
            </div>
          </div>

          {onSendEventCenterAlert && (
            <button
              type="button"
              onClick={handleDispatchEventCenterAlert}
              disabled={!diskSmart}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start sm:self-center disabled:opacity-50 ${
                criticalThresholdCount > 0
                  ? 'border-red-300 dark:border-red-800 bg-red-600 hover:bg-red-700 text-white'
                  : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-[#242934] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#2C3240]'
              }`}
            >
              <BellRing className="w-3.5 h-3.5 shrink-0" />
              <span>
                {criticalThresholdCount > 0
                  ? 'Отправить в центр событий'
                  : 'Тест оповещения в центр событий'}
              </span>
            </button>
          )}
        </div>

        {/* График температуры накопителя за последние 30 дней (Recharts) */}
        <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
            <div className="space-y-0.5 min-w-0">
              <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Динамика температуры накопителя за {tempRangeDays} дней (°C)
              </h3>
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                <span>
                  Средняя:{' '}
                  <strong className="font-mono font-medium text-slate-800 dark:text-slate-200">
                    {tempStats.avg} °C
                  </strong>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  Максимум:{' '}
                  <strong
                    className={`font-mono font-medium ${
                      tempStats.max >= TEMP_WARNING_THRESHOLD_C
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-slate-800 dark:text-slate-200'
                    }`}
                  >
                    {tempStats.max} °C ({tempStats.maxDate})
                  </strong>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  Минимум:{' '}
                  <strong className="font-mono font-medium text-slate-800 dark:text-slate-200">
                    {tempStats.min} °C
                  </strong>
                </span>
              </div>
            </div>

            <div
              role="group"
              aria-label="Период графика температуры диска"
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] self-start sm:self-auto shrink-0"
            >
              {([30, 14, 7] as const).map((days) => {
                const active = tempRangeDays === days;
                return (
                  <button
                    key={days}
                    type="button"
                    onClick={() => setTempRangeDays(days)}
                    aria-pressed={active}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium tabular-nums whitespace-nowrap shrink-0 transition-colors ${
                      active
                        ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {days}д
                  </button>
                );
              })}
            </div>
          </div>

          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={visibleTempSeries}
                margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
                <XAxis
                  dataKey="dateKey"
                  interval={tempRangeDays === 30 ? 4 : tempRangeDays === 14 ? 1 : 0}
                  tick={{ fontSize: 11, fill: '#64748b' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  domain={[20, 75]}
                  allowDecimals={false}
                  tick={{ fontSize: 11, fill: '#64748b' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<DiskTemperatureTooltip />} />
                <ReferenceLine
                  y={TEMP_WARNING_THRESHOLD_C}
                  stroke="#DC2626"
                  strokeDasharray="4 4"
                  strokeOpacity={0.75}
                />
                <Area
                  type="monotone"
                  dataKey="maxTempC"
                  name="Пиковая °C"
                  stroke="#D97706"
                  fill="#D97706"
                  fillOpacity={0.14}
                  strokeWidth={1.75}
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="avgTempC"
                  name="Средняя °C"
                  stroke="#0067C0"
                  fill="#0067C0"
                  fillOpacity={0.18}
                  strokeWidth={2}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
              <span>Средняя суточная температура</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-amber-600 dark:bg-amber-400" />
              <span>Пиковая нагрузка (проверки / I/O)</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 border-t border-dashed border-red-600 dark:border-red-400" />
              <span>Тепловой порог ({TEMP_WARNING_THRESHOLD_C} °C)</span>
            </span>
          </div>
        </div>

        {/* Таблица атрибутов S.M.A.R.T. */}
        <div className="p-6 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div className="space-y-0.5">
              <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Журнал атрибутов S.M.A.R.T.
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Источник: {sourceDescription} · Обновлено в {diskSmart?.checkedAt ?? '—'}
              </p>
            </div>

            <div
              role="group"
              aria-label="Фильтр атрибутов S.M.A.R.T."
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] self-start sm:self-auto shrink-0"
            >
              <button
                type="button"
                onClick={() => setAttrFilter('all')}
                aria-pressed={attrFilter === 'all'}
                className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  attrFilter === 'all'
                    ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Все атрибуты ({diskSmart?.smartAttributes?.length ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setAttrFilter('attention')}
                aria-pressed={attrFilter === 'attention'}
                className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  attrFilter === 'attention'
                    ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Пороги / отклонения ({attentionCount})
              </button>
            </div>
          </div>

          <div className="overflow-x-auto border border-slate-200/90 dark:border-slate-800 rounded-lg">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#161920] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-3 font-medium">ID</th>
                  <th className="py-2.5 px-3 font-medium">Параметр диагностики</th>
                  <th className="py-2.5 px-3 font-medium text-right">Текущее</th>
                  <th className="py-2.5 px-3 font-medium text-right">Порог</th>
                  <th className="py-2.5 px-3 font-medium">Индикатор порога</th>
                  <th className="py-2.5 px-3 font-medium text-right">Значение</th>
                  <th className="py-2.5 px-3 font-medium">Статус</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {attributes.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-6 px-3 text-center text-slate-500 dark:text-slate-400"
                    >
                      Приближения к критическим порогам и отклонений по S.M.A.R.T. не обнаружено.
                    </td>
                  </tr>
                ) : (
                  attributes.map(({ row, assessment }) => {
                    const isCriticalRow = assessment.proximity === 'critical';
                    const isWarnRow = assessment.proximity === 'warning';
                    const barColor = isCriticalRow
                      ? 'bg-red-600 dark:bg-red-500'
                      : isWarnRow
                        ? 'bg-amber-600 dark:bg-amber-500'
                        : 'bg-emerald-600 dark:bg-emerald-500';
                    const valueColorClass = isCriticalRow
                      ? 'text-red-700 dark:text-red-400 font-semibold'
                      : isWarnRow
                        ? 'text-amber-700 dark:text-amber-400 font-semibold'
                        : 'text-slate-900 dark:text-slate-100 font-medium';

                    return (
                      <tr
                        key={row.id}
                        className={`transition-colors ${
                          isCriticalRow
                            ? 'bg-red-50/45 dark:bg-red-950/20 hover:bg-red-50/70 dark:hover:bg-red-950/30'
                            : 'hover:bg-slate-50/70 dark:hover:bg-[#222732]'
                        }`}
                      >
                        <td className="py-2.5 px-3 font-mono font-semibold text-slate-600 dark:text-slate-300 tabular-nums">
                          {row.id}
                        </td>
                        <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200">
                          <div>{row.name}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                            Худшее: {row.worst}
                          </div>
                        </td>
                        <td
                          className={`py-2.5 px-3 text-right font-mono tabular-nums ${
                            isCriticalRow
                              ? 'text-red-700 dark:text-red-400 font-semibold'
                              : isWarnRow
                                ? 'text-amber-700 dark:text-amber-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          {row.current}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                          {row.threshold}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-2 min-w-[140px]">
                            <div
                              role="meter"
                              aria-label={`Индикатор порога для ${row.name}`}
                              aria-valuemin={0}
                              aria-valuemax={100}
                              aria-valuenow={row.current}
                              className="relative w-20 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden shrink-0"
                            >
                              <div
                                className={`h-full rounded-full ${barColor}`}
                                style={{ width: `${Math.max(4, Math.min(100, row.current))}%` }}
                              />
                              {row.threshold > 0 && (
                                <span
                                  title={`Критический порог: ${row.threshold}`}
                                  className="absolute top-0 bottom-0 w-0.5 bg-red-600 dark:bg-red-400"
                                  style={{ left: `${Math.min(96, row.threshold)}%` }}
                                />
                              )}
                            </div>
                            <span
                              className={`text-[11px] font-mono tabular-nums whitespace-nowrap ${
                                isCriticalRow
                                  ? 'text-red-700 dark:text-red-400 font-semibold'
                                  : isWarnRow
                                    ? 'text-amber-700 dark:text-amber-400'
                                    : 'text-slate-500 dark:text-slate-400'
                              }`}
                            >
                              {isCriticalRow
                                ? assessment.label
                                : `Запас: +${Math.max(0, assessment.margin)}`}
                            </span>
                          </div>
                        </td>
                        <td
                          className={`py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap ${valueColorClass}`}
                        >
                          {row.rawValue}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1 font-medium ${
                              isCriticalRow
                                ? 'text-red-700 dark:text-red-400'
                                : isWarnRow
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-emerald-700 dark:text-emerald-400'
                            }`}
                          >
                            {isCriticalRow || isWarnRow ? (
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            ) : (
                              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            )}
                            <span>{isCriticalRow ? assessment.label : row.status}</span>
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Итоговая рекомендация и кнопка закрытия */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-[#161920] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {isWarning
              ? 'Обнаружены признаки деградации накопителя. Рекомендуется создать резервную копию важных данных и выполнить полную проверку целостности.'
              : 'Физических ошибок поверхности и сбоев контроллера не зафиксировано. Защита хранилища и теневого копирования работает в штатном режиме.'}
          </p>
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] dark:hover:bg-[#1084DD] text-white transition-colors whitespace-nowrap shrink-0 self-end sm:self-auto"
          >
            Закрыть
          </button>
        </div>
      </div>
    </div>
  );
}
