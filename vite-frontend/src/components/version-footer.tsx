import { useEffect, useState } from "react";

import { getSystemUpgradeVersion } from "@/api";
import { siteConfig } from "@/config/site";
import { isLoggedIn } from "@/utils/auth";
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
  // constant is only the pre-login / offline fallback.
  const [runtimeVersion, setRuntimeVersion] = useState<string | null>(null);
  const displayVersion = runtimeVersion || version;
  const [channel, setChannel] = useState<UpdateReleaseChannel>(
    getUpdateReleaseChannel(),
  );
  const [updateAvailable, setUpdateAvailable] = useState(false);
  const [latestUpdateVersion, setLatestUpdateVersion] = useState<string | null>(
    null,
  );

  useEffect(() => {
    const handleChannelChange = () => {
      setChannel(getUpdateReleaseChannel());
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
  }, []);

  useEffect(() => {
    if (!isLoggedIn()) return;
    let active = true;

    getSystemUpgradeVersion()
      .then((response) => {
        const current = response.data?.currentVersion?.trim();

        if (!active || response.code !== 0 || !current) return;
        setRuntimeVersion(current.replace(/^v/i, ""));
        // Keep the shared config in sync for any other reader.
        siteConfig.version = current.replace(/^v/i, "");
      })
      .catch(() => {
        // Keep the build-time fallback.
      });

    return () => {
      active = false;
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
