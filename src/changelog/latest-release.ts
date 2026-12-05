import browserBookmarks from './media/browser-bookmarks.webp';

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
      title: 'Browser is now a standalone workspace',
      subtitle:
        'Open Browser and navigate from the address bar. Open saved sites from the bookmark bar or find them in the searchable bookmark manager. Existing Browser connections automatically become bookmarks.',
      media: {
        kind: 'image',
        src: browserBookmarks,
        alt: 'The Browser workspace shows an address bar and a bookmark bar. The Browser bookmarks manager has a search field above the saved sites.',
      },
    },
  ],
};

export function getVisualChangelog(currentVersion: string): VisualChangelogRelease | null {
  return currentVersion === latestRelease.version ? latestRelease : null;
}
