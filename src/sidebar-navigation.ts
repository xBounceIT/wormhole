import { KeyRound, Network, Terminal } from 'lucide-react';

export const sidebarNavigationItems = [
  { id: 'sessions', label: 'Sessions', hint: 'Open connections', icon: Terminal },
  { id: 'credentials', label: 'Credentials', hint: 'Stored access profiles', icon: KeyRound },
  { id: 'tunnels', label: 'Tunnels', hint: 'VPN and network routes', icon: Network },
] as const;

export type SidebarPage = (typeof sidebarNavigationItems)[number]['id'];
