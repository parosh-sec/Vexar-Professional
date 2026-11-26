export function specToPSet(spec, makeDefault) {
  const base = makeDefault((spec?.list || []).join("\n"));
  const processors = spec?.processors || [];
  const processorSteps = spec?.processorSteps || [];

  if (spec?.numbers) {
    return {
      ...base,
      mode: "numbers",
      from: spec.numbers.from ?? base.from,
      to: spec.numbers.to ?? base.to,
      step: spec.numbers.step ?? base.step,
      pad: spec.numbers.pad ?? base.pad,
      processors,
      processorSteps,
    };
  }
  if (spec?.iterator) {
    const sets = spec.iterator.sets || [];
    return {
      ...base,
      mode: "custom_iterator",
      iterSeparator: spec.iterator.separator ?? "",
      iterSet1: (sets[0] || []).join("\n"),
      iterSet2: (sets[1] || []).join("\n"),
      processors,
      processorSteps,
    };
  }
  if (typeof spec?.frobberSource === "string") {
    return {
      ...base,
      mode: "char_frobber",
      frobberSource: spec.frobberSource,
      processors,
      processorSteps,
    };
  }
  if (spec?.usernameGen) {
    return {
      ...base,
      mode: "username_gen",
      userFirst: spec.usernameGen.first ?? "",
      userLast: spec.usernameGen.last ?? "",
      processors,
      processorSteps,
    };
  }
  if (typeof spec?.nullCount === "number" && spec.nullCount > 0) {
    return {
      ...base,
      mode: "null_payloads",
      nullCount: spec.nullCount,
      processors,
      processorSteps,
    };
  }
  if (spec?.charBlocks) {
    return {
      ...base,
      mode: "char_blocks",
      charBase: spec.charBlocks.char || base.charBase,
      charFrom: spec.charBlocks.start ?? base.charFrom,
      charTo: spec.charBlocks.end ?? base.charTo,
      charStep: spec.charBlocks.step ?? base.charStep,
      processors,
      processorSteps,
    };
  }
  if (spec?.bruteForce) {
    return {
      ...base,
      mode: "bruteforce",
      bruteCharset: spec.bruteForce.charset || base.bruteCharset,
      bruteMin: spec.bruteForce.minLen ?? base.bruteMin,
      bruteMax: spec.bruteForce.maxLen ?? base.bruteMax,
      processors,
      processorSteps,
    };
  }
  if (spec?.dates) {
    return {
      ...base,
      mode: "dates",
      dateFrom: spec.dates.from ?? base.dateFrom,
      dateTo: spec.dates.to ?? base.dateTo,
      dateFormat: spec.dates.format || base.dateFormat,
      dateStepDays: spec.dates.stepDays ?? base.dateStepDays,
      processors,
      processorSteps,
    };
  }
  return {
    ...base,
    mode: "list",
    processors,
    processorSteps,
  };
}
