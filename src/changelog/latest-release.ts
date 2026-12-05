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

export const latestRelease: {
  version: VisualChangelogRelease['version'];
  slides: readonly ChangelogSlide[];
} = { version: '2.6.0', slides: [] };

export function getVisualChangelog(currentVersion: string): VisualChangelogRelease | null {
  const {
    version,
    slides: [first, ...rest],
  } = latestRelease;
  return currentVersion === version && first ? { version, slides: [first, ...rest] } : null;
}
