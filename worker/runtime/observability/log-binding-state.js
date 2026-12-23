import { createBindingStateManager } from "../../core/binding-state.js";

export function makeLogBindingStateManager() {
  return createBindingStateManager(() => ({
    LogQueue: [],
    LogDedupe: new Map(),
    LogFlushInFlightUntil: 0,
    LogClearEpochMs: 0,
    LogLastFlushAt: 0,
    runtimeConfig: null,
  }));
}
