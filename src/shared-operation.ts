import { AppError } from './errors.js';
import { abortable } from './transfer-abort.js';

interface Flight<T> {
  controller: AbortController;
  promise: Promise<T>;
  waiters: number;
}

/** Merge identical work only while it is in flight. Each caller can cancel independently. */
export class SharedOperations<T> {
  private readonly active = new Map<string, Flight<T>>();

  async run(key: string, start: (signal: AbortSignal) => Promise<T>, signal?: AbortSignal) {
    if (signal?.aborted) throw this.cancelReason(signal);
    const current = this.active.get(key);
    const flight = current ?? this.begin(key, start);
    flight.waiters++;
    try {
      const value = await (signal ? abortable(flight.promise, signal) : flight.promise);
      return { value, joined: current !== undefined };
    } catch (error) {
      if (signal?.aborted) throw this.cancelReason(signal);
      throw error;
    } finally {
      if (--flight.waiters === 0 && this.active.get(key) === flight) {
        this.active.delete(key);
        flight.controller.abort(new AppError('TRANSFER_CANCELLED', 'All callers cancelled'));
      }
    }
  }

  cancel(reason: AppError, prefix = ''): void {
    for (const [key, flight] of this.active) {
      if (!key.startsWith(prefix)) continue;
      this.active.delete(key);
      flight.controller.abort(reason);
    }
  }

  private begin(key: string, start: (signal: AbortSignal) => Promise<T>): Flight<T> {
    const controller = new AbortController();
    const promise = Promise.resolve().then(() => {
      controller.signal.throwIfAborted();
      return start(controller.signal);
    }).finally(() => {
      if (this.active.get(key) === flight) this.active.delete(key);
    });
    const flight = { controller, promise, waiters: 0 };
    this.active.set(key, flight);
    return flight;
  }

  private cancelReason(signal: AbortSignal): AppError {
    return signal.reason instanceof AppError ? signal.reason : new AppError('TRANSFER_CANCELLED', 'Request cancelled');
  }
}
