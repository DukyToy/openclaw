import { normalizeLowercaseStringOrEmpty } from "../../shared/string-coerce.js";
import {
  isAnthropicModelRef,
  resolveAnthropicCacheRetentionFamily,
} from "./anthropic-family-cache-semantics.js";

type CacheRetention = "none" | "short" | "long";

export function isGooglePromptCacheEligible(params: {
  modelApi?: string;
  modelId?: string;
}): boolean {
  if (params.modelApi !== "google-generative-ai") {
    return false;
  }
  const normalizedModelId = normalizeLowercaseStringOrEmpty(params.modelId);
  return normalizedModelId.startsWith("gemini-2.5") || normalizedModelId.startsWith("gemini-3");
}

export function resolveCacheRetention(
  extraParams: Record<string, unknown> | undefined,
  provider: string,
  modelApi?: string,
  modelId?: string,
): CacheRetention | undefined {
  const hasExplicitCacheConfig =
    extraParams?.cacheRetention !== undefined || extraParams?.cacheControlTtl !== undefined;

  // Check explicit config first for verified OpenRouter Anthropic routes.
  // Only bypass the family gate when provider + model match the same
  // contract as createOpenRouterSystemCacheWrapper — this avoids emitting
  // Anthropic cache_control or OpenAI prompt-cache hints for non-Anthropic
  // OpenRouter models (DeepSeek, Moonshot, etc.).
  if (
    provider === "openrouter" &&
    modelId != null &&
    isAnthropicModelRef(modelId) &&
    hasExplicitCacheConfig
  ) {
    const newVal = extraParams?.cacheRetention;
    if (newVal === "none" || newVal === "short" || newVal === "long") {
      return newVal;
    }
    const legacy = extraParams?.cacheControlTtl;
    if (legacy === "5m") {
      return "short";
    }
    if (legacy === "1h") {
      return "long";
    }
  }

  const family = resolveAnthropicCacheRetentionFamily({
    provider,
    modelApi,
    modelId,
    hasExplicitCacheConfig,
  });
  const googleEligible = isGooglePromptCacheEligible({ modelApi, modelId });

  if (!family && !googleEligible) {
    return undefined;
  }

  const newVal = extraParams?.cacheRetention;
  if (newVal === "none" || newVal === "short" || newVal === "long") {
    return newVal;
  }

  const legacy = extraParams?.cacheControlTtl;
  if (legacy === "5m") {
    return "short";
  }
  if (legacy === "1h") {
    return "long";
  }

  return family === "anthropic-direct" ? "short" : undefined;
}
