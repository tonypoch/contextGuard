import { installPiGuard, type PiEvents } from './pi-events.ts';

export default function contextGuard(pi: PiEvents & { setLabel(label: string): void }) {
  pi.setLabel('ContextGuard');
  installPiGuard(pi, 'omp');
}
