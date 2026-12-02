import type { AppSettings } from '../types/antivirus';

export type AlertSoundKind = 'threat' | 'scan_complete' | 'test';

let sharedAudioCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctor =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctor) return null;
  if (!sharedAudioCtx) {
    sharedAudioCtx = new Ctor();
  }
  if (sharedAudioCtx.state === 'suspended') {
    void sharedAudioCtx.resume().catch(() => undefined);
  }
  return sharedAudioCtx;
}

function playWebChime(kind: AlertSoundKind): void {
  const ctx = getAudioContext();
  if (!ctx) return;

  const now = ctx.currentTime;
  const tones: Array<{ freq: number; start: number; dur: number; type: OscillatorType; gain: number }> =
    kind === 'threat'
      ? [
          { freq: 587.33, start: 0, dur: 0.14, type: 'triangle', gain: 0.16 },
          { freq: 440.0, start: 0.15, dur: 0.22, type: 'triangle', gain: 0.18 },
        ]
      : kind === 'scan_complete'
        ? [
            { freq: 523.25, start: 0, dur: 0.1, type: 'sine', gain: 0.11 },
            { freq: 659.25, start: 0.11, dur: 0.12, type: 'sine', gain: 0.12 },
            { freq: 783.99, start: 0.24, dur: 0.18, type: 'sine', gain: 0.12 },
          ]
        : [
            { freq: 587.33, start: 0, dur: 0.11, type: 'sine', gain: 0.12 },
            { freq: 880.0, start: 0.12, dur: 0.16, type: 'sine', gain: 0.12 },
          ];

  for (const t of tones) {
    const osc = ctx.createOscillator();
    const amp = ctx.createGain();
    osc.type = t.type;
    osc.frequency.setValueAtTime(t.freq, now + t.start);

    amp.gain.setValueAtTime(0.0001, now + t.start);
    amp.gain.exponentialRampToValueAtTime(t.gain, now + t.start + 0.015);
    amp.gain.exponentialRampToValueAtTime(0.0001, now + t.start + t.dur);

    osc.connect(amp);
    amp.connect(ctx.destination);
    osc.start(now + t.start);
    osc.stop(now + t.start + t.dur + 0.02);
  }
}

/**
 * Воспроизводит звуковое оповещение:
 * - в среде Electron/Windows вызывает нативный Win32 `MessageBeep` / `PlaySoundW` через IPC;
 * - в браузерном предпросмотре воспроизводит эквивалентный системный сигнал через Web Audio API.
 */
export async function playAlertSound(
  kind: AlertSoundKind,
  settings: AppSettings,
): Promise<{ played: boolean; via: string }> {
  const isManualTest = kind === 'test';
  if (!settings.soundAlertsEnabled && !isManualTest) {
    return { played: false, via: 'disabled' };
  }
  if (settings.gamingDndMode && !isManualTest) {
    return { played: false, via: 'gaming-dnd-muted' };
  }

  const bridge = (window as unknown as {
    isiSecBridge?: {
      playSoundAlert?: (
        k: AlertSoundKind,
        wavPath?: string,
      ) => Promise<{ ok?: boolean; api?: string }>;
    };
  }).isiSecBridge;

  if (bridge?.playSoundAlert) {
    try {
      const res = await bridge.playSoundAlert(kind);
      if (res?.ok) {
        return { played: true, via: res.api || 'win32-MessageBeep' };
      }
    } catch {
      // Резервный Web Audio сигнал
    }
  }

  playWebChime(kind);
  return { played: true, via: 'web-audio-fallback' };
}
