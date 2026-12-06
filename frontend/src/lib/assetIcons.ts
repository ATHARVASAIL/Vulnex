import { AppWindow, Boxes, Cloud, Globe, Link2, Network, Server, Smartphone, Webhook, type LucideIcon } from "lucide-react";

import type { AssetType } from "../api/types";

export const ASSET_ICON: Record<AssetType, LucideIcon> = {
  domain: Globe,
  subdomain: Link2,
  ip_address: Network,
  host: Server,
  web_application: AppWindow,
  api: Webhook,
  endpoint: Boxes,
  mobile_application: Smartphone,
  cloud_resource: Cloud,
};

