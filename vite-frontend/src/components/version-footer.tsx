import { useEffect, useState } from "react";

import { siteConfig } from "@/config/site";
import { fetchRuntimeVersion } from "@/utils/runtime-version";
import { useI18n } from "@/i18n";
import {
  UPDATE_CHANNEL_CHANGED_EVENT,
  type UpdateReleaseChannel,
  getLatestVersionByChannel,
  getUpdateReleaseChannel,
  hasVersionUpdate,
} from "@/utils/version-update";

const FALLBACK_GITHUB_REPO = "https://github.com/yumaoss/flrx";

interface VersionFooterProps {
  version: string;
  containerClassName?: string;
  versionClassName?: string;
  poweredClassName?: string;
  updateBadgeClassName?: string;
}

export function VersionFooter({
  version,
  containerClassName,
  versionClassName,
  poweredClassName,
  updateBadgeClassName,
}: VersionFooterProps) {
  const { t } = useI18n();
  // The prop is the frontend build-time version, which a stale PWA cache
  // can keep showing after an upgrade. The backend runtime version
  // (same source as the settings page) wins once it answers; the build
  // constant is only the offline fallback.
  const [runtimeVersion, setRuntimeVersion] = useState<string | null>(null);
  const displayVersion = runtimeVersion || version;
  const [channel, setChannel] = useState<UpdateReleaseChannel>(() =>
    getUpdateReleaseChannel(version),
  );
  const [updateAvailable, setUpdateAvailable] = useState(false);
  const [latestUpdateVersion, setLatestUpdateVersion] = useState<string | null>(
    null,
  );

  useEffect(() => {
    setChannel(getUpdateReleaseChannel(displayVersion));
  }, [displayVersion]);

  useEffect(() => {
    const handleChannelChange = () => {
      setChannel(getUpdateReleaseChannel(displayVersion));
    };

    window.addEventListener(UPDATE_CHANNEL_CHANGED_EVENT, handleChannelChange);
    window.addEventListener("storage", handleChannelChange);

    return () => {
      window.removeEventListener(
        UPDATE_CHANNEL_CHANGED_EVENT,
        handleChannelChange,
      );
      window.removeEventListener("storage", handleChannelChange);
    };
  }, [displayVersion]);

  useEffect(() => {
    let active = true;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const load = (attempt: number) => {
      fetchRuntimeVersion().then((current) => {
        if (!active) return;
        if (current) {
          setRuntimeVersion(current);
        } else if (attempt < 2) {
          // Panel may still be restarting after an upgrade.
          retry = setTimeout(() => load(attempt + 1), 3000);
        }
      });
    };

    load(0);

    return () => {
      active = false;
      if (retry) clearTimeout(retry);
    };
  }, []);

  useEffect(() => {
    let active = true;

    const checkUpdate = async () => {
      const latestVersion = await getLatestVersionByChannel(
        channel,
        siteConfig.github_repo || FALLBACK_GITHUB_REPO,
      );

      if (!active) {
        return;
      }

      if (!latestVersion) {
        setUpdateAvailable(false);
        setLatestUpdateVersion(null);

        return;
      }

      const hasUpdate = hasVersionUpdate(displayVersion, latestVersion);

      setUpdateAvailable(hasUpdate);
      setLatestUpdateVersion(hasUpdate ? latestVersion : null);
    };

    void checkUpdate();

    return () => {
      active = false;
    };
  }, [channel, displayVersion]);

  return (
    <div className={containerClassName}>
      <p className={versionClassName}>
        v{displayVersion}
        {updateAvailable && latestUpdateVersion && (
          <span
            className={updateBadgeClassName}
            role="status"
            title={t("有新版本 {version}", { version: latestUpdateVersion })}
          >
            {t("可升级 {version}", { version: latestUpdateVersion })}
          </span>
        )}
      </p>
      {siteConfig.hide_footer_brand !== true && (
        <p className={poweredClassName}>
          Powered by{" "}
          <a
            className="text-gray-500 dark:text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 transition-colors"
            href={siteConfig.github_repo}
            rel="noopener noreferrer"
            target="_blank"
          >
            FLYX
          </a>
        </p>
      )}
    </div>
  );
}
