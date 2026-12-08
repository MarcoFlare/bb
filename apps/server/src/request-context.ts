import { getConnInfo } from "@hono/node-server/conninfo";
import {
  APP_SURFACE_API,
  APP_SURFACE_HEADER_NAME,
  CALLER_THREAD_HEADER_NAME,
  CLI_REQUEST_HEADER_NAME,
  parseRequestAppSurface,
  type RequestAppSurface,
} from "@bb/config/app-surface";
import type { RequestAuth } from "@bb/domain";
import type { Context } from "hono";
import {
  getRequestAccess,
  isLoopbackPeer,
  type RequestAccessReader,
} from "./request-access.js";
import {
  PLUGIN_RPC_CALLER_HEADER,
  type PluginRpcCallerResolution,
} from "./services/plugins/plugin-rpc-caller.js";

export const TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY = "bbTrustedRemoteAddress";
const GATE_OAUTH_SCOPE_HEADER_NAME = "x-bb-gate-oauth-scope";

export interface RequestHeaderReader {
  req: { header(name: string): string | undefined };
}

export interface TrustedRemoteAddressReader {
  get(key: typeof TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY): string | undefined;
}

declare module "hono" {
  interface ContextVariableMap {
    [TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY]: string | undefined;
  }
}

export function captureTrustedRemoteAddress(context: Context): void {
  try {
    context.set(
      TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY,
      getConnInfo(context).remote.address ?? "",
    );
  } catch {
    context.set(TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY, undefined);
  }
}

export function getTrustedRemoteAddress(
  context: TrustedRemoteAddressReader,
): string | undefined {
  return context.get(TRUSTED_REMOTE_ADDRESS_CONTEXT_KEY);
}

export function getGateOAuthScopes(context: RequestHeaderReader): string[] {
  return (context.req.header(GATE_OAUTH_SCOPE_HEADER_NAME) ?? "")
    .split(/\s+/u)
    .filter((scope) => scope.length > 0);
}

export function resolveRequestAccessRoute(
  context: Context,
): "connect" | "direct" | "loopback" | null {
  if (context.req.path.startsWith("/internal/")) return null;
  const access = getRequestAccess(context);
  switch (access.kind) {
    case "machine":
      return null;
    case "oauth":
      return "connect";
    case "owner":
      switch (access.via) {
        case "connect":
          return "connect";
        case "credential":
          return "direct";
        case "open":
          return isLoopbackPeer(getTrustedRemoteAddress(context))
            ? "loopback"
            : "direct";
        default:
          return "loopback";
      }
    case "anonymous":
      return access.via;
  }
}

export function resolveRequestAppSurface(
  context: RequestHeaderReader,
): RequestAppSurface {
  return (
    parseRequestAppSurface(context.req.header(APP_SURFACE_HEADER_NAME)) ??
    APP_SURFACE_API
  );
}

export type RequestSource =
  | { kind: "plugin"; pluginId: string }
  | { kind: "cli"; callerThreadId: string | null }
  | { kind: "app"; surface: Exclude<RequestAppSurface, "api"> }
  | { kind: "api" };

export type ResolvePluginRpcCaller = (
  token: string | undefined,
) => PluginRpcCallerResolution;

export function resolveRequestSource(
  context: RequestHeaderReader,
  resolvePluginCaller: ResolvePluginRpcCaller,
): RequestSource {
  const pluginCaller = resolvePluginCaller(
    context.req.header(PLUGIN_RPC_CALLER_HEADER),
  );
  if (pluginCaller.ok && pluginCaller.caller.kind === "plugin") {
    return { kind: "plugin", pluginId: pluginCaller.caller.pluginId };
  }
  if (context.req.header(CLI_REQUEST_HEADER_NAME) !== undefined) {
    return {
      kind: "cli",
      callerThreadId: context.req.header(CALLER_THREAD_HEADER_NAME) ?? null,
    };
  }
  const surface = resolveRequestAppSurface(context);
  return surface === "api" ? { kind: "api" } : { kind: "app", surface };
}

/**
 * How the server records that this request was authenticated, on any message
 * whose text it supplies. It comes
 * only from what the server verified: a running plugin's caller token, then
 * the request's resolved access. Body fields such as `senderThreadId` and
 * `originPluginId`, and self-declared headers such as `x-bb-cli` or
 * `x-bb-app-surface`, never reach it.
 */
export function resolveRequestAuth(
  context: RequestHeaderReader & RequestAccessReader,
  resolvePluginCaller: ResolvePluginRpcCaller,
): RequestAuth {
  const pluginCaller = resolvePluginCaller(
    context.req.header(PLUGIN_RPC_CALLER_HEADER),
  );
  if (pluginCaller.ok && pluginCaller.caller.kind === "plugin") {
    return { kind: "plugin", pluginId: pluginCaller.caller.pluginId };
  }
  const access = getRequestAccess(context);
  switch (access.kind) {
    case "owner":
      switch (access.via) {
        case "connect":
          return { kind: "connect-session", accountId: access.accountId };
        case "credential":
          return {
            kind: "credential",
            credentialId: access.credential.id,
            credentialKind: access.credential.kind,
            parentCredentialId: access.credential.parentId,
          };
        // In-process requests carry no peer; `/access/session` reports them
        // as local too.
        case "local":
        case "in-process":
          return { kind: "local" };
        // A plugin token the registry no longer knows (revoked between
        // access and here) proves nothing about which plugin sent it.
        case "plugin":
        case "open":
          return { kind: "unauthenticated" };
      }
      break;
    case "machine":
      return { kind: "machine" };
    case "oauth":
      return { kind: "oauth" };
    case "anonymous":
      return { kind: "unauthenticated" };
  }
}
