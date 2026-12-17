import { installPiGuard, type PiEvents } from './pi-events.ts';

export default function contextGuard(pi: PiEvents) {
  installPiGuard(pi, 'pi');
}
