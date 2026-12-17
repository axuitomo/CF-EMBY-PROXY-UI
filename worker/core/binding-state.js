export function createBindingStateManager(createState) {
  let states = new WeakMap();
  const defaultState = createState();
  return {
    get(binding = null) {
      if (!binding || (typeof binding !== "object" && typeof binding !== "function"))
        return defaultState;
      let state = states.get(binding);
      if (!state) {
        state = createState();
        states.set(binding, state);
      }
      return state;
    },
    reset() {
      states = new WeakMap();
      const freshState = createState();
      for (const [key, value] of Object.entries(freshState)) {
        const currentValue = defaultState[key];
        if (currentValue instanceof Map || currentValue instanceof Set) currentValue.clear();
        else if (Array.isArray(currentValue)) currentValue.length = 0;
        else defaultState[key] = value;
      }
    },
  };
}
