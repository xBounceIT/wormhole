import { Globe, Monitor, Radio, Terminal } from 'lucide-react';
import type { QuickConnectProtocol } from '../quick-connect-state';
import { SftpConnectionIcon } from './SftpConnectionIcon';

export function ProtocolIcon({
  protocol,
  size = 15,
}: {
  protocol: QuickConnectProtocol;
  size?: number;
}) {
  if (protocol === 'smb' || protocol === 'sftp') return <SftpConnectionIcon size={size} />;
  if (protocol === 'ssh') return <Terminal size={size} />;
  if (protocol === 'rdp' || protocol === 'vnc') return <Monitor size={size} />;
  if (protocol === 'http' || protocol === 'https') return <Globe size={size} />;
  return <Radio size={size} />;
}
