import sharedCredentialSlot from './media/shared-credential-slot.png';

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
        kind: 'image',
        src: sharedCredentialSlot,
        alt: 'The Operations remote desktop slot shows Operations RDP account as the selected credential, with Set shared default ready to confirm.',
      },
    },
  ],
};

export function getVisualChangelog(currentVersion: string): VisualChangelogRelease | null {
  return currentVersion === latestRelease.version ? latestRelease : null;
}
