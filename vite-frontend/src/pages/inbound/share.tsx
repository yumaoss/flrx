import type { InboundApiItem, InboundShareEntry } from "@/api/types";

import axios from "axios";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import toast from "react-hot-toast";
import { Copy, QrCode } from "lucide-react";

import { copyWithToast } from "@/utils/clipboard";
import { getInboundShare } from "@/api";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Chip } from "@/shadcn-bridge/heroui/chip";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";

const modalBase = "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden";

export async function copyText(text: string, label = "已复制") {
  await copyWithToast(text, label);
}

/** The panel origin the browser talks to, so links work behind a proxy. */
export function panelOrigin(): string {
  const base = axios.defaults.baseURL || "";

  try {
    return new URL(base, window.location.origin).origin;
  } catch {
    return window.location.origin;
  }
}

export function QrImage({ text, size = 220 }: { text: string; size?: number }) {
  const [src, setSrc] = useState("");

  useEffect(() => {
    let alive = true;

    QRCode.toDataURL(text, {
      margin: 1,
      width: size,
      errorCorrectionLevel: "M",
    })
      .then((url) => alive && setSrc(url))
      .catch(() => alive && setSrc(""));

    return () => {
      alive = false;
    };
  }, [text, size]);

  if (!src) {
    return (
      <div
        className="flex items-center justify-center text-xs text-default-500 bg-default-100 rounded-xl"
        style={{ width: size, height: size }}
      >
        内容过长，无法生成二维码
      </div>
    );
  }

  return (
    <img
      alt="二维码"
      className="rounded-xl bg-white p-2"
      height={size}
      src={src}
      width={size}
    />
  );
}

function ShareEntryCard({ entry }: { entry: InboundShareEntry }) {
  const [showQr, setShowQr] = useState(false);
  // Snell has no common link format; its Surge line is all there is.
  const surgeOnly = !entry.uri && !entry.conf;
  // WireGuard apps import a config file or scan it as a QR code.
  const [asConf, setAsConf] = useState(Boolean(entry.conf));
  const text = (asConf && entry.conf) || entry.uri || entry.surge;

  return (
    <div className="rounded-lg border border-divider p-4 space-y-3">
      <div className="min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <Chip
            color={entry.kind === "relay" ? "secondary" : "primary"}
            size="sm"
            variant="flat"
          >
            {entry.kind === "relay" ? "中转" : "直连"}
          </Chip>
          <span className="font-medium truncate">{entry.name}</span>
        </div>
        <p className="text-xs text-default-500 font-mono mt-1 break-all">
          {entry.host}:{entry.port}
        </p>
        {entry.shareAddressFallback && (
          <p className="text-xs text-warning mt-1">
            所选分享地址（{entry.shareAddressMode}）未配置，已回退到自动地址
          </p>
        )}
      </div>

      {entry.conf && (
        <div className="grid grid-cols-2 gap-1 rounded-xl bg-default-100 p-1 text-sm">
          {[
            [true, "配置文件"],
            [false, "分享链接"],
          ].map(([conf, label]) => (
            <button
              key={String(conf)}
              className={`rounded-lg py-1 ${asConf === conf ? "bg-background font-medium shadow-sm" : "text-default-500"}`}
              type="button"
              onClick={() => setAsConf(Boolean(conf))}
            >
              {label}
            </button>
          ))}
        </div>
      )}
      <pre className="text-xs font-mono whitespace-pre-wrap break-all rounded-xl bg-default-100 p-3 max-h-32 overflow-y-auto select-all">
        {text}
      </pre>

      <div className="flex gap-2">
        <Button
          className="flex-1"
          color="primary"
          startContent={<Copy className="w-4 h-4" />}
          onPress={() =>
            copyText(
              text,
              asConf
                ? "WireGuard 配置已复制"
                : surgeOnly
                  ? "Surge 配置行已复制"
                  : "链接已复制",
            )
          }
        >
          {asConf ? "复制配置" : surgeOnly ? "复制 Surge 配置" : "复制链接"}
        </Button>
        {!surgeOnly && (
          <Button
            isIconOnly
            aria-label="二维码"
            variant={showQr ? "solid" : "flat"}
            onPress={() => setShowQr((v) => !v)}
          >
            <QrCode className="w-4 h-4" />
          </Button>
        )}
      </div>

      {surgeOnly && (
        <p className="text-xs text-default-500">
          Snell 没有通用分享链接，粘贴到 Surge 配置的 [Proxy] 段，或使用 Surge
          订阅。
        </p>
      )}
      {asConf && (
        <p className="text-xs text-default-500">
          WireGuard 官方 App 扫码或导入配置即可；v2rayN、Clash
          等用分享链接或订阅
        </p>
      )}
      {showQr && (
        <div className="flex justify-center">
          <QrImage text={text} />
        </div>
      )}
    </div>
  );
}

export function ShareModal({
  item,
  onClose,
}: {
  item: InboundApiItem | null;
  onClose: () => void;
}) {
  const [entries, setEntries] = useState<InboundShareEntry[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!item) return;
    setEntries([]);
    setLoading(true);
    getInboundShare(item.id)
      .then((res) => {
        if (res.code === 0) {
          setEntries(res.data || []);
        } else {
          toast.error(res.msg || "获取分享链接失败");
        }
      })
      .finally(() => setLoading(false));
  }, [item]);

  return (
    <Modal
      classNames={{ base: modalBase }}
      isOpen={Boolean(item)}
      placement="center"
      scrollBehavior="inside"
      size="lg"
      onOpenChange={(open) => !open && onClose()}
    >
      <ModalContent>
        {() => (
          <>
            <ModalHeader closable className="flex flex-col gap-1">
              <h2 className="text-lg font-bold">分享 · {item?.name}</h2>
              <p className="text-small text-default-500">
                复制链接或扫码导入 v2rayN、Shadowrocket、NekoBox 等客户端；Surge
                请使用订阅
              </p>
            </ModalHeader>
            <ModalBody>
              {loading && <p className="text-sm text-default-500">加载中...</p>}
              {!loading && entries.length === 0 && (
                <p className="text-sm text-default-500">
                  没有可分享的地址：入站仅监听本机或设置了仅中转，但还没有对接中转。
                </p>
              )}
              <div className="space-y-3">
                {entries.map((e) => (
                  <ShareEntryCard
                    key={`${e.kind}-${e.host}-${e.port}`}
                    entry={e}
                  />
                ))}
              </div>
            </ModalBody>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

/**
 * Merge per-entry mihomo snippets into one `proxies:` section.
 * Each entry's snippet is a complete `proxies:` document, so
 * concatenating them verbatim produced duplicate `proxies:`
 * keys (invalid YAML) whenever an inbound had several entries.
 * Comment lines (skipped-node notes) are kept above the items.
 */
export function mergeMihomoSnippets(snippets: string[]): string {
  const comments: string[] = [];
  const items: string[] = [];
  for (const snippet of snippets) {
    for (const line of snippet.split("\n")) {
      if (/^proxies:\s*$/.test(line)) continue;
      if (line.startsWith("#")) comments.push(line);
      else if (line.trim()) items.push(line);
    }
  }
  if (!items.length && !comments.length) return "";
  return [...comments, "proxies:", ...items].join("\n") + "\n";
}

/** Preview a single inbound as a mihomo (Clash Meta) proxies snippet. */
export function MihomoPreviewModal({
  item,
  onClose,
}: {
  item: InboundApiItem | null;
  onClose: () => void;
}) {
  const [yaml, setYaml] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!item) return;
    setYaml("");
    setLoading(true);
    getInboundShare(item.id)
      .then((res) => {
        if (res.code === 0) {
          setYaml(mergeMihomoSnippets((res.data || []).map((e) => e.mihomo || "")));
        } else {
          toast.error(res.msg || "获取节点预览失败");
        }
      })
      .finally(() => setLoading(false));
  }, [item]);

  return (
    <Modal
      classNames={{ base: modalBase }}
      isOpen={Boolean(item)}
      placement="center"
      scrollBehavior="inside"
      size="lg"
      onOpenChange={(open) => !open && onClose()}
    >
      <ModalContent>
        {() => (
          <>
            <ModalHeader closable className="flex flex-col gap-1">
              <h2 className="text-lg font-bold">预览 · {item?.name}</h2>
              <p className="text-small text-default-500">
                mihomo（Clash Meta）节点配置（含完整的 proxies 段），
                复制后粘贴到配置文件即可
              </p>
            </ModalHeader>
            <ModalBody>
              {loading && <p className="text-sm text-default-500">加载中...</p>}
              {!loading && !yaml && (
                <p className="text-sm text-default-500">
                  该入站无法生成 mihomo 节点配置
                </p>
              )}
              {yaml && (
                <>
                  <pre className="text-xs font-mono whitespace-pre overflow-x-auto rounded-xl bg-default-100 p-3 max-h-96 overflow-y-auto select-all">
                    {yaml}
                  </pre>
                  <Button
                    className="w-full"
                    color="primary"
                    startContent={<Copy className="w-4 h-4" />}
                    onPress={() => copyText(yaml, "mihomo 节点配置已复制")}
                  >
                    复制 mihomo 配置
                  </Button>
                </>
              )}
            </ModalBody>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
