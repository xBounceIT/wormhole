import sharedCredentialSlot from './media/shared-credential-slot.png';
import sharedCredentialWorkflow from './media/shared-credential-workflow.gif';

type ChangelogMedia =
  | { kind: 'image'; src: string; alt: string }
  | { kind: 'gif'; src: string; poster: string; alt: string }
  | { kind: 'video'; src: string; poster?: string; label: string; captions?: string };

type ChangelogSlide = {
  title: string;
  subtitle: string;
  media: ChangelogMedia;
};

export type VisualChangelogRelease = {
  version: `${number}.${number}.0`;
  slides: readonly [ChangelogSlide, ...ChangelogSlide[]];
};

export const latestRelease: VisualChangelogRelease = {
  version: '2.6.0',
  slides: [
    {
      title: 'Set a shared credential for a slot',
      subtitle:
        'Choose a slot by name in the connection editor. In Workspace administration, set the credential it uses when someone has no personal assignment.',
      media: {
        kind: 'gif',
        src: sharedCredentialWorkflow,
        poster: sharedCredentialSlot,
        alt: 'Windows desktop uses the Operations remote desktop slot. In Workspace administration, Operations RDP account is ready to be confirmed as its shared default.',
      },
    },
  ],
};

export function getVisualChangelog(currentVersion: string): VisualChangelogRelease | null {
  const {
    version,
    slides: [first, ...rest],
  } = latestRelease;
  return currentVersion === version && first ? { version, slides: [first, ...rest] } : null;
}
