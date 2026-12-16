import { useEffect, useState } from "react";

import { isSafeImageUrl, siteConfig } from "@/config/site";
import { Logo } from "@/components/icons";

type BrandLogoProps = {
  size?: number;
  className?: string;
  alt?: string;
};

const resolveSafeLogo = (raw: string | undefined): string => {
  const trimmed = (raw || "").trim();

  return isSafeImageUrl(trimmed) ? trimmed : "";
};

export const BrandLogo = ({
  size = 24,
  className,
  alt = "brand logo",
}: BrandLogoProps) => {
  const [logoUrl, setLogoUrl] = useState<string>(() =>
    resolveSafeLogo(siteConfig.app_logo),
  );
  const [imageFailed, setImageFailed] = useState(false);

  useEffect(() => {
    const syncFromSiteConfig = () => {
      setLogoUrl(resolveSafeLogo(siteConfig.app_logo));
      setImageFailed(false);
    };

    syncFromSiteConfig();
    window.addEventListener("site-config-updated", syncFromSiteConfig);

    return () => {
      window.removeEventListener("site-config-updated", syncFromSiteConfig);
    };
  }, []);

  if (!logoUrl || imageFailed) {
    return <Logo className={className} size={size} />;
  }

  return (
    <img
      alt={alt}
      className={className}
      height={size}
      src={logoUrl}
      width={size}
      onError={() => setImageFailed(true)}
    />
  );
};
