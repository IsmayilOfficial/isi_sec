import { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { FolderTree } from 'lucide-react';
import type { ScanHistoryEntry } from '../types/antivirus';

interface ThreatDirectoryTreemapWidgetProps {
  scanHistory: ScanHistoryEntry[];
}

type TreemapMetricMode = 'threats' | 'coverage';
type TreemapScanFilter = 'all' | 'Быстрое' | 'Полное' | 'Выборочное';

interface DirectoryStats {
  directory: string;
  shortName: string;
  zone: string;
  threatsFound: number;
  filesChecked: number;
  scansCount: number;
  modes: Set<string>;
}

interface TreemapDatum {
  name: string;
  shortName: string;
  zone?: string;
  directory?: string;
  threatsFound?: number;
  filesChecked?: number;
  scansCount?: number;
  modes?: string[];
  valueWeight?: number;
  children?: TreemapDatum[];
}

const MODE_FILTER_OPTIONS: Array<{ id: TreemapScanFilter; label: string }> = [
  { id: 'all', label: 'Все' },
  { id: 'Быстрое', label: 'Быстрое' },
  { id: 'Полное', label: 'Полное' },
  { id: 'Выборочное', label: 'Выборочное' },
];

function normalizeDirPath(raw: string): string {
  const cleaned = raw.replaceAll('/', '\\').replace(/\\+$/, '').trim();
  return cleaned || 'C:\\Users\\Пользователь\\Downloads';
}

function getShortDirectoryName(fullPath: string): string {
  const normalized = normalizeDirPath(fullPath);
  const parts = normalized.split('\\').filter(Boolean);
  if (parts.length <= 2) return normalized;
  return parts.slice(-2).join('\\');
}

function classifyDirectoryZone(dirPath: string): string {
  const lower = dirPath.toLowerCase();
  if (
    lower.includes('\\windows\\') ||
    lower.includes('\\program files') ||
    lower.includes('\\programdata')
  ) {
    return 'Системные каталоги Windows';
  }
  if (lower.startsWith('c:\\users\\')) {
    return 'Профиль пользователя и Temp';
  }
  return 'Пользовательские тома';
}

function getCanonicalAllocationForEntry(
  entry: ScanHistoryEntry,
): Array<{ directory: string; fileShare: number; threatWeight: number }> {
  if (entry.mode === 'Быстрое') {
    return [
      { directory: 'C:\\Users\\Пользователь\\Downloads', fileShare: 0.30, threatWeight: 3 },
      { directory: 'C:\\Users\\Пользователь\\AppData\\Local\\Temp', fileShare: 0.25, threatWeight: 2 },
      { directory: 'C:\\Windows\\System32', fileShare: 0.22, threatWeight: 1 },
      { directory: 'C:\\Users\\Пользователь\\Desktop', fileShare: 0.13, threatWeight: 0 },
      { directory: 'C:\\ProgramData', fileShare: 0.10, threatWeight: 0 },
    ];
  }
  if (entry.mode === 'Полное') {
    return [
      { directory: 'C:\\Windows\\System32', fileShare: 0.26, threatWeight: 3 },
      { directory: 'C:\\Program Files', fileShare: 0.24, threatWeight: 0 },
      { directory: 'C:\\Users\\Пользователь\\AppData\\Local\\Temp', fileShare: 0.14, threatWeight: 2 },
      { directory: 'C:\\Users\\Пользователь\\Downloads', fileShare: 0.12, threatWeight: 1 },
      { directory: 'C:\\ProgramData', fileShare: 0.10, threatWeight: 0 },
      { directory: 'C:\\Users\\Пользователь\\Documents', fileShare: 0.08, threatWeight: 0 },
      { directory: 'D:\\Архив_проектов', fileShare: 0.06, threatWeight: 0 },
    ];
  }
  if (entry.mode === 'Выборочное') {
    const target = normalizeDirPath(entry.targetPath || 'D:\\Проекты\\Загрузки');
    return [
      { directory: target, fileShare: 0.65, threatWeight: 3 },
      { directory: 'C:\\Users\\Пользователь\\AppData\\Local\\Temp', fileShare: 0.20, threatWeight: 2 },
      { directory: 'C:\\Users\\Пользователь\\Documents', fileShare: 0.15, threatWeight: 1 },
    ];
  }
  const explorerTarget = normalizeDirPath(
    entry.targetPath || 'C:\\Users\\Пользователь\\Downloads',
  );
  return [{ directory: explorerTarget, fileShare: 1, threatWeight: 1 }];
}

function aggregateDirectoriesFromScanHistory(
  scanHistory: ScanHistoryEntry[],
  modeFilter: TreemapScanFilter,
): DirectoryStats[] {
  const dirMap = new Map<string, DirectoryStats>();

  const addContribution = (
    rawDir: string,
    files: number,
    threats: number,
    modeLabel: string,
  ) => {
    const dir = normalizeDirPath(rawDir);
    const existing = dirMap.get(dir) ?? {
      directory: dir,
      shortName: getShortDirectoryName(dir),
      zone: classifyDirectoryZone(dir),
      threatsFound: 0,
      filesChecked: 0,
      scansCount: 0,
      modes: new Set<string>(),
    };
    existing.filesChecked += Math.max(0, files);
    existing.threatsFound += Math.max(0, threats);
    existing.scansCount += 1;
    existing.modes.add(modeLabel);
    dirMap.set(dir, existing);
  };

  for (const entry of scanHistory) {
    if (modeFilter !== 'all' && entry.mode !== modeFilter) continue;

    if (entry.directoryFindings && entry.directoryFindings.length > 0) {
      let accountedFiles = 0;
      let accountedThreats = 0;
      for (const f of entry.directoryFindings) {
        accountedFiles += f.filesChecked;
        accountedThreats += f.threatsFound;
        addContribution(f.directory, f.filesChecked, f.threatsFound, entry.mode);
      }
      const leftoverFiles = Math.max(0, entry.filesChecked - accountedFiles);
      const leftoverThreats = Math.max(0, entry.threatsFound - accountedThreats);
      if (leftoverFiles > 0 || leftoverThreats > 0) {
        const fallbackDir =
          entry.targetPath || entry.directoryFindings[0]?.directory || 'C:\\Users\\Пользователь\\Downloads';
        const prev = dirMap.get(normalizeDirPath(fallbackDir));
        if (prev) {
          prev.filesChecked += leftoverFiles;
          prev.threatsFound += leftoverThreats;
        }
      }
      continue;
    }

    const plan = getCanonicalAllocationForEntry(entry);
    let remainingThreats = Math.max(0, entry.threatsFound);

    // Сортируем копию по приоритету угрозы, чтобы распределить integer threats детерминированно
    const threatOrder = [...plan].sort((a, b) => b.threatWeight - a.threatWeight);
    const threatAllocation = new Map<string, number>();
    let idx = 0;
    while (remainingThreats > 0 && threatOrder.length > 0) {
      const slot = threatOrder[idx % threatOrder.length];
      threatAllocation.set(slot.directory, (threatAllocation.get(slot.directory) ?? 0) + 1);
      remainingThreats -= 1;
      idx += 1;
    }

    let allocatedFilesSum = 0;
    plan.forEach((slot, slotIdx) => {
      const filesForSlot =
        slotIdx === plan.length - 1
          ? Math.max(0, entry.filesChecked - allocatedFilesSum)
          : Math.round(entry.filesChecked * slot.fileShare);
      allocatedFilesSum += filesForSlot;
      addContribution(
        slot.directory,
        filesForSlot,
        threatAllocation.get(slot.directory) ?? 0,
        entry.mode,
      );
    });
  }

  return Array.from(dirMap.values()).sort(
    (a, b) => b.threatsFound - a.threatsFound || b.filesChecked - a.filesChecked,
  );
}

function getRiskLabel(threats: number): string {
  if (threats >= 3) return 'Критический фокус';
  if (threats === 2) return 'Повышенный риск';
  if (threats === 1) return 'Единичные обнаружения';
  return 'Угроз не выявлено';
}

export function ThreatDirectoryTreemapWidget({
  scanHistory,
}: ThreatDirectoryTreemapWidgetProps) {
  const [metricMode, setMetricMode] = useState<TreemapMetricMode>('threats');
  const [scanFilter, setScanFilter] = useState<TreemapScanFilter>('all');
  const [selectedDirectory, setSelectedDirectory] = useState<string | null>(null);
  const [hoveredNode, setHoveredNode] = useState<{
    directory: string;
    zone: string;
    threatsFound: number;
    filesChecked: number;
    scansCount: number;
    modes: string[];
    x: number;
    y: number;
  } | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const [containerWidth, setContainerWidth] = useState(840);
  const [isDark, setIsDark] = useState(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark'),
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const target = document.documentElement;
    const syncTheme = () => setIsDark(target.classList.contains('dark'));
    syncTheme();
    const observer = new MutationObserver(syncTheme);
    observer.observe(target, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const updateWidth = () => {
      const next = Math.max(320, Math.round(el.getBoundingClientRect().width));
      setContainerWidth(next);
    };
    updateWidth();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(updateWidth);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const directoryStats = useMemo(
    () => aggregateDirectoriesFromScanHistory(scanHistory, scanFilter),
    [scanHistory, scanFilter],
  );

  const { totalThreats, totalFiles, maxThreats, hotspotDirectory } = useMemo(() => {
    let threatsSum = 0;
    let filesSum = 0;
    let maxT = 0;
    let hotspot: DirectoryStats | null = null;
    for (const item of directoryStats) {
      threatsSum += item.threatsFound;
      filesSum += item.filesChecked;
      if (item.threatsFound > maxT) {
        maxT = item.threatsFound;
      }
      if (item.threatsFound > 0 && (!hotspot || item.threatsFound > hotspot.threatsFound)) {
        hotspot = item;
      }
    }
    return {
      totalThreats: threatsSum,
      totalFiles: filesSum,
      maxThreats: Math.max(1, maxT),
      hotspotDirectory: hotspot,
    };
  }, [directoryStats]);

  const svgHeight = containerWidth < 640 ? 320 : 340;

  // D3 цветовая шкала тепловой карты (0 угроз -> нейтральный тон, >0 -> градиент Amber -> Orange -> Crimson)
  const colorScale = useMemo(() => {
    const scale = d3
      .scaleLinear<string>()
      .domain([1, Math.max(2, Math.ceil(maxThreats * 0.6)), Math.max(3, maxThreats)])
      .range(['#F59E0B', '#EA580C', '#DC2626'])
      .clamp(true);
    return (threats: number) => {
      if (threats <= 0) {
        return isDark ? '#252B37' : '#E2E8F0';
      }
      return scale(threats);
    };
  }, [maxThreats, isDark]);

  const treemapLayout = useMemo(() => {
    if (directoryStats.length === 0) {
      return { groups: [], leaves: [] };
    }

    const byZone = new Map<string, DirectoryStats[]>();
    for (const item of directoryStats) {
      const list = byZone.get(item.zone) ?? [];
      list.push(item);
      byZone.set(item.zone, list);
    }

    const rootDatum: TreemapDatum = {
      name: 'Система',
      shortName: 'Система',
      children: Array.from(byZone.entries()).map(([zoneName, items]) => ({
        name: zoneName,
        shortName: zoneName,
        zone: zoneName,
        children: items.map((item) => ({
          name: item.directory,
          shortName: item.shortName,
          zone: item.zone,
          directory: item.directory,
          threatsFound: item.threatsFound,
          filesChecked: item.filesChecked,
          scansCount: item.scansCount,
          modes: Array.from(item.modes),
          valueWeight:
            metricMode === 'threats'
              ? item.threatsFound > 0
                ? item.threatsFound * 10
                : Math.max(1.4, Math.log10(Math.max(10, item.filesChecked)) * 0.9)
              : Math.max(1, item.filesChecked),
        })),
      })),
    };

    const hierarchyRoot = d3
      .hierarchy<TreemapDatum>(rootDatum)
      .sum((d) => d.valueWeight ?? 0)
      .sort((a, b) => (b.value ?? 0) - (a.value ?? 0));

    const treemapGenerator = d3
      .treemap<TreemapDatum>()
      .size([containerWidth, svgHeight])
      .tile(d3.treemapSquarify)
      .paddingOuter(4)
      .paddingTop(22)
      .paddingInner(4)
      .round(true);

    const computedRoot = treemapGenerator(hierarchyRoot);

    const groups = (computedRoot.children ?? []).map((grp) => ({
      name: grp.data.name,
      x0: grp.x0,
      y0: grp.y0,
      x1: grp.x1,
      y1: grp.y1,
    }));

    const leaves = computedRoot.leaves().map((leaf) => {
      const threats = leaf.data.threatsFound ?? 0;
      const fill = colorScale(threats);
      const width = Math.max(0, leaf.x1 - leaf.x0);
      const height = Math.max(0, leaf.y1 - leaf.y0);
      const isClean = threats <= 0;
      const textColor = isClean
        ? isDark
          ? '#E2E8F0'
          : '#0F172A'
        : threats === 1
          ? '#1E1B18'
          : '#FFFFFF';
      const subTextColor = isClean
        ? isDark
          ? '#94A3B8'
          : '#475569'
        : threats === 1
          ? '#451A03'
          : 'rgba(255,255,255,0.88)';

      return {
        directory: leaf.data.directory ?? leaf.data.name,
        shortName: leaf.data.shortName,
        zone: leaf.data.zone ?? '',
        threatsFound: threats,
        filesChecked: leaf.data.filesChecked ?? 0,
        scansCount: leaf.data.scansCount ?? 0,
        modes: leaf.data.modes ?? [],
        x0: leaf.x0,
        y0: leaf.y0,
        width,
        height,
        fill,
        textColor,
        subTextColor,
      };
    });

    return { groups, leaves };
  }, [directoryStats, metricMode, containerWidth, svgHeight, colorScale, isDark]);

  const activeDetails = useMemo(() => {
    if (!selectedDirectory) return hotspotDirectory;
    return (
      directoryStats.find((d) => d.directory === selectedDirectory) ?? hotspotDirectory
    );
  }, [selectedDirectory, directoryStats, hotspotDirectory]);

  return (
    <section
      aria-labelledby="threat-heatmap-treemap-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
    >
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <FolderTree className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <h3
              id="threat-heatmap-treemap-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Threat Heatmap — карта угроз по системным каталогам (D3.js Treemap)
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Каталогов в отчёте: {directoryStats.length} · Обнаружено угроз: {totalThreats} · Проверено файлов:{' '}
            {totalFiles.toLocaleString('ru-RU')}
            {hotspotDirectory
              ? ` · Главный очаг: ${hotspotDirectory.shortName} (${hotspotDirectory.threatsFound})`
              : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print shrink-0">
          <div
            role="group"
            aria-label="Метрика размера блоков Threat Heatmap"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'threats', label: 'Площадь: угрозы' },
                { id: 'coverage', label: 'Площадь: файлы' },
              ] as const
            ).map((opt) => {
              const active = metricMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setMetricMode(opt.id)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          <div
            role="group"
            aria-label="Фильтр режимов сканирования для Threat Heatmap"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {MODE_FILTER_OPTIONS.map((opt) => {
              const active = scanFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setScanFilter(opt.id);
                    setSelectedDirectory(null);
                  }}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {directoryStats.length === 0 ? (
        <div className="h-64 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 flex flex-col items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400 px-4 text-center">
          <p>
            По выбранному фильтру режимов проверок в scanHistory записей не найдено.
          </p>
          {scanFilter !== 'all' && (
            <button
              type="button"
              onClick={() => setScanFilter('all')}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] no-print"
            >
              Показать все режимы
            </button>
          )}
        </div>
      ) : (
        <div
          ref={containerRef}
          className="relative w-full overflow-hidden rounded-lg border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-[#14171D]"
        >
          <svg
            width={containerWidth}
            height={svgHeight}
            viewBox={`0 0 ${containerWidth} ${svgHeight}`}
            role="img"
            aria-label="Иерархическая тепловая карта угроз по каталогам Windows (D3.js Treemap)"
            className="block select-none"
          >
            {treemapLayout.groups.map((grp) => {
              const gw = Math.max(0, grp.x1 - grp.x0);
              const gh = Math.max(0, grp.y1 - grp.y0);
              return (
                <g key={grp.name}>
                  <rect
                    x={grp.x0}
                    y={grp.y0}
                    width={gw}
                    height={gh}
                    rx={6}
                    fill={isDark ? '#1A1F29' : '#F1F5F9'}
                    stroke={isDark ? '#2E3646' : '#CBD5E1'}
                    strokeWidth={1}
                  />
                  {gw > 110 && (
                    <text
                      x={grp.x0 + 8}
                      y={grp.y0 + 15}
                      fontSize={11}
                      fontWeight={600}
                      fill={isDark ? '#94A3B8' : '#475569'}
                    >
                      {grp.name}
                    </text>
                  )}
                </g>
              );
            })}

            {treemapLayout.leaves.map((leaf) => {
              const isSelected = activeDetails?.directory === leaf.directory;
              const showTitle = leaf.width >= 76 && leaf.height >= 36;
              const showCount = leaf.width >= 58 && leaf.height >= 48;
              const showFiles = leaf.width >= 120 && leaf.height >= 68;
              const maxChars = Math.max(6, Math.floor((leaf.width - 14) / 6.5));
              const truncatedTitle =
                leaf.shortName.length > maxChars
                  ? `${leaf.shortName.slice(0, maxChars - 1)}…`
                  : leaf.shortName;

              return (
                <g
                  key={leaf.directory}
                  role="button"
                  tabIndex={0}
                  aria-label={`${leaf.directory}: обнаружено угроз ${leaf.threatsFound}, проверено файлов ${leaf.filesChecked}`}
                  className="cursor-pointer focus:outline-none"
                  onClick={() => setSelectedDirectory(leaf.directory)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedDirectory(leaf.directory);
                    }
                  }}
                  onMouseEnter={() => {
                    setHoveredNode({
                      directory: leaf.directory,
                      zone: leaf.zone,
                      threatsFound: leaf.threatsFound,
                      filesChecked: leaf.filesChecked,
                      scansCount: leaf.scansCount,
                      modes: leaf.modes,
                      x: leaf.x0 + leaf.width / 2,
                      y: leaf.y0 + 10,
                    });
                  }}
                  onMouseLeave={() => setHoveredNode(null)}
                >
                  <rect
                    x={leaf.x0}
                    y={leaf.y0}
                    width={leaf.width}
                    height={leaf.height}
                    rx={4}
                    fill={leaf.fill}
                    stroke={
                      isSelected
                        ? '#0067C0'
                        : isDark
                          ? 'rgba(15, 23, 42, 0.55)'
                          : 'rgba(255, 255, 255, 0.7)'
                    }
                    strokeWidth={isSelected ? 2.2 : 1}
                  />
                  {showTitle && (
                    <text
                      x={leaf.x0 + 8}
                      y={leaf.y0 + 18}
                      fontSize={11.5}
                      fontWeight={600}
                      fill={leaf.textColor}
                      style={{ fontFamily: 'JetBrains Mono, monospace' }}
                    >
                      {truncatedTitle}
                    </text>
                  )}
                  {showCount && (
                    <text
                      x={leaf.x0 + 8}
                      y={leaf.y0 + 35}
                      fontSize={11}
                      fontWeight={600}
                      fill={leaf.subTextColor}
                      style={{
                        fontFamily: 'JetBrains Mono, monospace',
                        fontVariantNumeric: 'tabular-nums',
                      }}
                    >
                      {leaf.threatsFound > 0
                        ? `${leaf.threatsFound} угр.`
                        : '0 угр.'}
                    </text>
                  )}
                  {showFiles && (
                    <text
                      x={leaf.x0 + 8}
                      y={leaf.y0 + 51}
                      fontSize={10}
                      fill={leaf.subTextColor}
                      style={{
                        fontFamily: 'JetBrains Mono, monospace',
                        fontVariantNumeric: 'tabular-nums',
                      }}
                    >
                      {leaf.filesChecked.toLocaleString('ru-RU')} файл.
                    </text>
                  )}
                </g>
              );
            })}
          </svg>

          {hoveredNode && (
            <div
              style={{
                left: `${Math.min(Math.max(hoveredNode.x, 130), containerWidth - 130)}px`,
                top: `${Math.max(8, Math.min(hoveredNode.y, svgHeight - 110))}px`,
                transform: 'translateX(-50%)',
              }}
              className="pointer-events-none absolute z-10 w-64 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-md text-xs space-y-1"
            >
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                {hoveredNode.directory}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {hoveredNode.zone}
              </div>
              <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 space-y-0.5 tabular-nums">
                <div className="flex items-center justify-between">
                  <span className="text-slate-600 dark:text-slate-300">Обнаружено угроз</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {hoveredNode.threatsFound} (
                    {totalThreats > 0
                      ? `${Math.round((hoveredNode.threatsFound / totalThreats) * 100)}%`
                      : '0%'}
                    )
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-600 dark:text-slate-300">Проверено файлов</span>
                  <span className="font-mono text-slate-800 dark:text-slate-200">
                    {hoveredNode.filesChecked.toLocaleString('ru-RU')}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-600 dark:text-slate-300">Проверок / режимы</span>
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {hoveredNode.scansCount} ({hoveredNode.modes.join(', ')})
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {activeDetails && (
        <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs tabular-nums">
          <div className="space-y-0.5 min-w-0">
            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
              {activeDetails.directory}
            </div>
            <div className="text-slate-500 dark:text-slate-400">
              {activeDetails.zone} · Режимы: {Array.from(activeDetails.modes).join(', ')} ·{' '}
              {getRiskLabel(activeDetails.threatsFound)}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-4 shrink-0 font-mono">
            <span className="text-slate-700 dark:text-slate-300">
              Угроз: <strong className="text-slate-900 dark:text-slate-100">{activeDetails.threatsFound}</strong>
            </span>
            <span className="text-slate-700 dark:text-slate-300">
              Файлов:{' '}
              <strong className="text-slate-900 dark:text-slate-100">
                {activeDetails.filesChecked.toLocaleString('ru-RU')}
              </strong>
            </span>
            <span className="text-slate-700 dark:text-slate-300">
              Доля угроз:{' '}
              <strong className="text-slate-900 dark:text-slate-100">
                {totalThreats > 0
                  ? `${Math.round((activeDetails.threatsFound / totalThreats) * 100)}%`
                  : '0%'}
              </strong>
            </span>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-slate-300 dark:bg-slate-600" />
          <span>0 угроз (чисто)</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-amber-500" />
          <span>1 угроза</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-orange-600" />
          <span>2 угрозы</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-red-600" />
          <span>3+ угроз</span>
        </span>
      </div>
    </section>
  );
}
