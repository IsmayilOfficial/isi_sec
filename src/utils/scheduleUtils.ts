import type {
  AppTheme,
  ScanScheduleConfig,
  ThemeScheduleConfig,
  WeekdayCode,
} from '../types/antivirus';

export const WEEKDAYS_ORDERED: { code: WeekdayCode; short: string; full: string }[] = [
  { code: 1, short: 'Пн', full: 'Понедельник' },
  { code: 2, short: 'Вт', full: 'Вторник' },
  { code: 3, short: 'Ср', full: 'Среда' },
  { code: 4, short: 'Чт', full: 'Четверг' },
  { code: 5, short: 'Пт', full: 'Пятница' },
  { code: 6, short: 'Сб', full: 'Суббота' },
  { code: 0, short: 'Вс', full: 'Воскресенье' },
];

export function computeNextScheduledRun(
  schedule: ScanScheduleConfig,
  now: Date = new Date(),
): string {
  if (!schedule.enabled) {
    return 'Отключено';
  }

  const [hhStr, mmStr] = schedule.time.split(':');
  const hh = Number.parseInt(hhStr || '3', 10);
  const mm = Number.parseInt(mmStr || '0', 10);

  if (Number.isNaN(hh) || Number.isNaN(mm)) {
    return 'Не задано время';
  }

  const activeWeekdays =
    schedule.weekdays.length > 0 ? schedule.weekdays : ([1] as WeekdayCode[]);

  for (let offsetDays = 0; offsetDays <= 7; offsetDays++) {
    const candidate = new Date(now);
    candidate.setDate(now.getDate() + offsetDays);
    candidate.setHours(hh, mm, 0, 0);

    if (candidate.getTime() <= now.getTime()) {
      continue;
    }

    const dayCode = candidate.getDay() as WeekdayCode;
    if (schedule.frequency === 'weekly' && !activeWeekdays.includes(dayCode)) {
      continue;
    }

    if (offsetDays === 0) {
      return `Сегодня, ${schedule.time}`;
    }
    if (offsetDays === 1) {
      return `Завтра, ${schedule.time}`;
    }
    const dayLabel = WEEKDAYS_ORDERED.find((d) => d.code === dayCode)?.short || '';
    const dateStr = candidate.toLocaleDateString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    });
    return `${dayLabel}, ${dateStr} в ${schedule.time}`;
  }

  return `В ${schedule.time}`;
}

export function shouldTriggerScheduledScan(
  schedule: ScanScheduleConfig,
  gamingDndMode: boolean,
  now: Date = new Date(),
): boolean {
  if (!schedule.enabled) return false;
  if (schedule.deferDuringGamingDnd && gamingDndMode) return false;

  const currentHHMM = `${String(now.getHours()).padStart(2, '0')}:${String(
    now.getMinutes(),
  ).padStart(2, '0')}`;
  if (currentHHMM !== schedule.time) return false;

  if (schedule.frequency === 'weekly') {
    const todayCode = now.getDay() as WeekdayCode;
    if (!schedule.weekdays.includes(todayCode)) return false;
  }

  const currentDatePrefix = now.toLocaleDateString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
  const expectedStamp = `${currentDatePrefix}, ${currentHHMM}`;
  return schedule.lastRunAt !== expectedStamp;
}

function parseMinutesOfDay(hhmm: string, fallbackMinutes: number): number {
  const match = /^(\d{1,2}):(\d{2})$/.exec((hhmm || '').trim());
  if (!match) return fallbackMinutes;
  const hours = Number.parseInt(match[1], 10);
  const mins = Number.parseInt(match[2], 10);
  if (hours < 0 || hours > 23 || mins < 0 || mins > 59) return fallbackMinutes;
  return hours * 60 + mins;
}

export function resolveThemeForTime(
  schedule: ThemeScheduleConfig,
  now: Date = new Date(),
): AppTheme {
  const dayStartMin = parseMinutesOfDay(schedule.dayStart, 7 * 60);
  const nightStartMin = parseMinutesOfDay(schedule.nightStart, 19 * 60);
  const nowMinutes = now.getHours() * 60 + now.getMinutes();

  if (dayStartMin === nightStartMin) {
    return nowMinutes >= 7 * 60 && nowMinutes < 19 * 60 ? 'light' : 'dark';
  }

  if (dayStartMin < nightStartMin) {
    return nowMinutes >= dayStartMin && nowMinutes < nightStartMin ? 'light' : 'dark';
  }

  // Wrap-around case if dayStart is later than nightStart (e.g. day 08:00, night 01:00)
  return nowMinutes >= dayStartMin || nowMinutes < nightStartMin ? 'light' : 'dark';
}

export function getNextThemeTransitionLabel(
  schedule: ThemeScheduleConfig,
  now: Date = new Date(),
): string {
  const active = resolveThemeForTime(schedule, now);
  if (active === 'light') {
    return `Тёмная тема включится в ${schedule.nightStart || '19:00'}`;
  }
  return `Светлая тема включится в ${schedule.dayStart || '07:00'}`;
}
