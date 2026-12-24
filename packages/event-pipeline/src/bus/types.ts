import type { SecurityEventV2 } from '@shieldx/security-contracts';

export type EventHandler = (
  event: SecurityEventV2,
  meta: { messageId: string; attempt: number },
) => Promise<void>;

export interface EventBus {
  /** Publishes each event as an individually acknowledgeable message. */
  publish(events: SecurityEventV2[]): Promise<void>;
  /** Starts consuming. Resolves once the consumer loop is running. */
  start(handler: EventHandler): Promise<void>;
  /** Stops consuming and closes the driver's client. */
  stop(): Promise<void>;
  /** Writes a payload that can never be processed to the dead-letter store. */
  deadLetter(reason: string, payload: unknown, attempts: number): Promise<void>;
  health(): Promise<{ driver: string; ok: boolean; detail: string }>;
}

export interface BusLogger {
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
  error(fields: Record<string, unknown>, message: string): void;
}

export const silentLogger: BusLogger = {
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};
