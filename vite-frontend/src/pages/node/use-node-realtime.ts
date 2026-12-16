import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import axios from "axios";

import { createWsTicket } from "@/api";
import { IS_DEMO, startDemoRealtime } from "@/demo";
import { hasSession, SESSION_UPDATED_EVENT } from "@/utils/session";

export interface NodeRealtimeMessage {
  id?: string | number;
  type?: string;
  data?: unknown;
  message?: string;
}

interface UseNodeRealtimeOptions {
  onMessage?: (message: NodeRealtimeMessage) => void;
  onMessages?: (messages: NodeRealtimeMessage[]) => void;
  enabled?: boolean;
}

const MAX_STANDARD_RECONNECT_ATTEMPTS = 5;
const STANDARD_RECONNECT_DELAY_MS = 3000;
const MAX_STANDARD_RECONNECT_DELAY_MS = 15000;
const FALLBACK_RECONNECT_DELAY_MS = 30000;
/** Kept open this long after the last page leaves, so switching back reuses it. */
const LINGER_MS = 60_000;
/** A first connection quicker than this shows no "connecting" notice. */
const QUIET_CONNECT_MS = 2000;
/**
 * Messages are handed to the pages at most this often. Each message used to
 * re-render the whole node list (every node reports every few seconds, and a
 * new connection replays all of them at once); delivered together, React
 * renders once per batch.
 */
const FLUSH_INTERVAL_MS = 1000;
/** The first batch after a quiet spell goes out this soon. */
const FIRST_FLUSH_MS = 50;

const getRealtimeWsUrl = (ticket: string): string => {
  const baseUrl =
    axios.defaults.baseURL ||
    (import.meta.env.VITE_API_BASE
      ? `${import.meta.env.VITE_API_BASE}/api/v1/`
      : "/api/v1/");
  const origin =
    typeof window !== "undefined" ? window.location.origin : "http://localhost";
  const url = new URL(baseUrl, origin);

  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = `${url.pathname.replace(/\/api\/v1\/?$/, "")}/system-info`;
  url.searchParams.set("type", "0");
  url.searchParams.set("ticket", ticket);

  return url.toString();
};

// One connection is shared by every page that shows live node data, so
// switching between them does not reconnect.

interface RealtimeState {
  connected: boolean;
  connecting: boolean;
  /** Connecting for the first time and not yet slow enough to mention. */
  starting: boolean;
  usingPollingFallback: boolean;
}

let state: RealtimeState = {
  connected: false,
  connecting: false,
  starting: false,
  usingPollingFallback: false,
};
const stateListeners = new Set<() => void>();
const handlers = new Set<(messages: NodeRealtimeMessage[]) => void>();

let socket: WebSocket | null = null;
let socketSession = "";
let sessionSignature = "";
let openGeneration = 0;
let opening = false;
let authRejected = false;
let attempts = 0;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let lingerTimer: ReturnType<typeof setTimeout> | null = null;
let quietTimer: ReturnType<typeof setTimeout> | null = null;
let queue: NodeRealtimeMessage[] = [];
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let lastFlush = 0;
let visibilityBound = false;
let sessionBound = false;

function isTabHidden(): boolean {
  return (
    typeof document !== "undefined" && document.visibilityState === "hidden"
  );
}

function ensureVisibilityListener() {
  if (visibilityBound || typeof document === "undefined") return;
  visibilityBound = true;
  document.addEventListener("visibilitychange", () => {
    if (
      document.visibilityState === "visible" &&
      handlers.size > 0 &&
      !authRejected &&
      !socket &&
      !opening
    ) {
      reconnectTimer = clearTimer(reconnectTimer);
      void openSocket();
    }
  });
}

function flush() {
  flushTimer = null;
  lastFlush = Date.now();
  const batch = queue;

  queue = [];
  // One task: React batches every handler's state updates into one render.
  handlers.forEach((handler) => handler(batch));
}

function enqueue(m: NodeRealtimeMessage) {
  queue.push(m);
  if (flushTimer) return;
  const wait = Math.max(
    FIRST_FLUSH_MS,
    lastFlush + FLUSH_INTERVAL_MS - Date.now(),
  );

  flushTimer = setTimeout(flush, wait);
}

function setState(patch: Partial<RealtimeState>) {
  state = { ...state, ...patch };
  stateListeners.forEach((l) => l());
}

function clearTimer(t: ReturnType<typeof setTimeout> | null) {
  if (t) clearTimeout(t);

  return null;
}

function closeSocket() {
  openGeneration += 1;
  opening = false;
  authRejected = false;
  reconnectTimer = clearTimer(reconnectTimer);
  quietTimer = clearTimer(quietTimer);
  flushTimer = clearTimer(flushTimer);
  queue = [];
  attempts = 0;
  if (socket) {
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
    if (
      socket.readyState === WebSocket.OPEN ||
      socket.readyState === WebSocket.CONNECTING
    ) {
      socket.close();
    }
    socket = null;
  }
  setState({
    connected: false,
    connecting: false,
    starting: false,
    usingPollingFallback: false,
  });
}

export function closeRealtimeSocket(): void {
  lingerTimer = clearTimer(lingerTimer);
  closeSocket();
}

function ensureSessionListener() {
  if (sessionBound || typeof window === "undefined") return;
  sessionBound = true;
  window.addEventListener(SESSION_UPDATED_EVENT, () => {
    if (!hasSession()) {
      closeRealtimeSocket();
    } else {
      sessionSignature = `${Date.now()}:${Math.random()}`;
    }
  });
}

if (typeof window !== "undefined") {
  ensureSessionListener();
}

function scheduleReconnect() {
  if (handlers.size === 0 || authRejected) return;
  if (isTabHidden()) {
    setState({
      connected: false,
      connecting: false,
      starting: false,
    });
    return;
  }
  attempts += 1;
  const exhausted = attempts >= MAX_STANDARD_RECONNECT_ATTEMPTS;

  setState({
    connected: false,
    connecting: false,
    starting: false,
    usingPollingFallback: exhausted,
  });
  const delay = exhausted
    ? FALLBACK_RECONNECT_DELAY_MS
    : Math.min(
        STANDARD_RECONNECT_DELAY_MS * attempts,
        MAX_STANDARD_RECONNECT_DELAY_MS,
      );

  reconnectTimer = clearTimer(reconnectTimer);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    void openSocket();
  }, delay);
}

async function openSocket() {
  if (!hasSession()) {
    closeSocket();

    return;
  }

  const currentSession = sessionSignature || "session";
  if (socket && socketSession !== currentSession) {
    closeSocket();
  }
  if (socket && socket.readyState === WebSocket.CLOSING) {
    closeSocket();
  }
  if (
    socket &&
    (socket.readyState === WebSocket.OPEN ||
      socket.readyState === WebSocket.CONNECTING)
  ) {
    return;
  }
  if (opening) {
    return;
  }
  if (authRejected && socketSession === currentSession) {
    return;
  }
  if (isTabHidden()) {
    return;
  }

  ensureVisibilityListener();
  opening = true;
  const gen = ++openGeneration;
  const first = attempts === 0;

  setState({ connecting: true, starting: first });
  if (first) {
    quietTimer = clearTimer(quietTimer);
    quietTimer = setTimeout(() => {
      quietTimer = null;
      setState({ starting: false });
    }, QUIET_CONNECT_MS);
  }

  let ticket = "";
  let fatalAuth = false;

  try {
    const res = await createWsTicket();

    if (res.code === 401 || res.code === 403) {
      fatalAuth = true;
    } else if (res.code === 0 && res.data?.ticket) {
      ticket = res.data.ticket;
    }
  } catch {
    ticket = "";
  } finally {
    opening = false;
  }

  if (gen !== openGeneration || handlers.size === 0) {
    quietTimer = clearTimer(quietTimer);
    setState({ connecting: false, starting: false });
    return;
  }

  const latestSession = sessionSignature || "session";
  if (latestSession !== currentSession) {
    quietTimer = clearTimer(quietTimer);
    setState({ connecting: false, starting: false });
    if (hasSession() && handlers.size > 0) {
      authRejected = false;
      void openSocket();
    }
    return;
  }

  if (fatalAuth) {
    authRejected = true;
    socketSession = currentSession;
    quietTimer = clearTimer(quietTimer);
    setState({
      connected: false,
      connecting: false,
      starting: false,
      usingPollingFallback: false,
    });
    return;
  }

  if (!ticket) {
    quietTimer = clearTimer(quietTimer);
    scheduleReconnect();
    return;
  }

  const url = getRealtimeWsUrl(ticket);
  let ws: WebSocket;

  try {
    ws = new WebSocket(url);
  } catch {
    quietTimer = clearTimer(quietTimer);
    scheduleReconnect();
    return;
  }
  socket = ws;
  socketSession = currentSession;

  ws.onopen = () => {
    if (socket !== ws) return;
    attempts = 0;
    quietTimer = clearTimer(quietTimer);
    setState({
      connected: true,
      connecting: false,
      starting: false,
      usingPollingFallback: false,
    });
  };
  ws.onmessage = (event) => {
    if (socket !== ws) return;
    try {
      const parsed = JSON.parse(event.data);

      if (parsed && typeof parsed === "object") {
        enqueue(parsed as NodeRealtimeMessage);
      }
    } catch {}
  };
  ws.onerror = () => {};
  ws.onclose = () => {
    if (socket !== ws) return;
    socket = null;
    quietTimer = clearTimer(quietTimer);
    if (handlers.size === 0) {
      setState({
        connected: false,
        connecting: false,
        starting: false,
      });
      return;
    }
    scheduleReconnect();
  };
}

function subscribe(
  handler: (messages: NodeRealtimeMessage[]) => void,
): () => void {
  handlers.add(handler);
  ensureVisibilityListener();
  lingerTimer = clearTimer(lingerTimer);
  if (!reconnectTimer) void openSocket();

  return () => {
    handlers.delete(handler);
    if (handlers.size > 0) return;
    lingerTimer = clearTimer(lingerTimer);
    lingerTimer = setTimeout(() => {
      lingerTimer = null;
      if (handlers.size === 0) closeSocket();
    }, LINGER_MS);
  };
}

function subscribeState(listener: () => void) {
  stateListeners.add(listener);

  return () => {
    stateListeners.delete(listener);
  };
}

const getState = () => state;
const inactiveState = { ...state };
const getInactiveState = () => inactiveState;
const subscribeInactive = () => () => {};

export const useNodeRealtime = ({
  onMessage,
  onMessages,
  enabled = true,
}: UseNodeRealtimeOptions) => {
  const handlersRef = useRef({ onMessage, onMessages });
  const shared = useSyncExternalStore(
    enabled ? subscribeState : subscribeInactive,
    enabled ? getState : getInactiveState,
  );
  // A page that subscribes while the shared socket is already open has
  // nothing to wait for; until its effect runs, report the shared state.
  const [subscribed, setSubscribed] = useState(false);

  useEffect(() => {
    handlersRef.current = { onMessage, onMessages };
  }, [onMessage, onMessages]);

  useEffect(() => {
    if (!enabled) return;
    // The online demo has no server to stream from.
    const deliver = (messages: NodeRealtimeMessage[]) => {
      if (handlersRef.current.onMessages) {
        handlersRef.current.onMessages(messages);
      } else {
        messages.forEach((message) => handlersRef.current.onMessage?.(message));
      }
    };

    if (IS_DEMO) return startDemoRealtime((message) => deliver([message]));
    const unsubscribe = subscribe(deliver);

    setSubscribed(true);

    return () => {
      unsubscribe();
      setSubscribed(false);
    };
  }, [enabled]);

  if (IS_DEMO) {
    // The demo shows the nodes as connected (it has no live stream).
    return {
      wsConnected: true,
      wsConnecting: false,
      wsStarting: false,
      usingPollingFallback: false,
    };
  }

  // Before the first subscribe nothing has started yet: treat it as the
  // quiet start rather than as a dropped connection.
  const starting = shared.starting || (!subscribed && !shared.connected);

  return {
    wsConnected: shared.connected,
    wsConnecting: shared.connecting && !shared.starting,
    /** Connecting for the first time; not worth a notice yet. */
    wsStarting: enabled && starting,
    usingPollingFallback: shared.usingPollingFallback,
  };
};
