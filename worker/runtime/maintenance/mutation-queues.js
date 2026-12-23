export function makeKvMutationQueueRunner(_bindingStates) {
  function runDataMutation(mutation, kv = null) {
    if (typeof mutation !== "function") {
      const binding = mutation;
      return (nextMutation) => runDataMutation(nextMutation, binding);
    }
    return Promise.resolve().then(() => mutation());
  }

  function runTidyMutation(mutation, kv = null) {
    if (typeof mutation !== "function") {
      const binding = mutation;
      return (nextMutation) => runTidyMutation(nextMutation, binding);
    }
    return runDataMutation(mutation, kv);
  }

  return Object.freeze({ runDataMutation, runTidyMutation });
}
