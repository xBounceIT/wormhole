import { act, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  BrowserBookmarkBar,
  BrowserBookmarks,
  collectBrowserBookmarks,
  type BrowserBookmarksView,
} from '@/components/BrowserBookmarks';
import '@/index.css';

declare global {
  interface Window {
    bookmarkAssert: typeof import('node:assert/strict');
    testBookmarks: () => Promise<void>;
  }
}

const names = [
  'Operations dashboard with a deliberately long title',
  'Remote console',
  'Incomplete record',
  ...Array.from({ length: 28 }, (_, index) => `Lab service ${index + 1}`),
];
const collection = collectBrowserBookmarks([
  {
    id: 'folder',
    name: 'Lab',
    kind: 'folder',
    children: [
      {
        id: 'nested',
        name: 'North wing',
        kind: 'folder',
        children: names.slice(0, 3).map((name, index) => ({
          id: String(index),
          name,
          kind: 'connection',
          browserBookmark: {
            url: index === 2 ? undefined : `http://127.0.0.1/console-${index}`,
            tunnelConfigId: index === 1 ? 'unavailable' : undefined,
            unavailable: index === 2,
          },
        })),
      },
    ],
  },
  ...names.slice(3).map((name, index) => ({
    id: String(index + 3),
    name,
    kind: 'connection' as const,
    browserBookmark: { url: `http://127.0.0.1/service-${index + 1}` },
  })),
]);

window.testBookmarks = async () => {
  const assert = window.bookmarkAssert;
  const opened: string[] = [];
  const edited: string[] = [];
  const removed: string[] = [];
  const root = createRoot(document.getElementById('root')!);

  function Fixture({ width }: { width: number }) {
    const [view, setView] = useState<BrowserBookmarksView | null>(null);
    const trigger = useRef<HTMLButtonElement>(null);
    return (
      <div style={{ width }} className="@container">
        <BrowserBookmarkBar
          disabled={false}
          entries={collection.entries}
          onOpen={(id) => opened.push(id)}
          onManage={(button) => {
            trigger.current = button;
            setView({ kind: 'list' });
          }}
        />
        <BrowserBookmarks
          collection={collection}
          onClose={() => setView(null)}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            trigger.current?.focus();
          }}
          onOpen={(id) => opened.push(id)}
          onEdit={(id) => edited.push(id)}
          onRemove={(id) => removed.push(id)}
          onSave={async () => {}}
          tunnels={[]}
          view={view}
        />
      </div>
    );
  }

  const render = async (width: number) => {
    await act(async () => root.render(<Fixture width={width} />));
    await act(async () => {
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
  };
  const button = (label: string) =>
    document.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!;
  const click = async (target: HTMLButtonElement) => act(async () => target.click());
  const expectFocus = (target: HTMLElement, message: string) => {
    const active = document.activeElement;
    assert.ok(
      active === target,
      message + ' (focused: ' + (active?.getAttribute('aria-label') ?? active?.tagName) + ')',
    );
  };
  const barLinks = () => [
    ...document.querySelectorAll<HTMLButtonElement>('nav button:not([aria-haspopup])'),
  ];
  const rows = () => [
    ...document.querySelectorAll<HTMLLIElement>('[aria-label="Saved websites"] li'),
  ];

  try {
    await render(840);
    assert.deepEqual(
      barLinks().map((entry) => entry.ariaLabel),
      names.slice(0, barLinks().length),
    );
    assert.ok(barLinks().length > 3 && barLinks().length < names.length);
    assert.ok(button(names[2]).disabled);
    const clipped = button(names[0]).querySelector('span')!;
    assert.ok(clipped.scrollWidth > clipped.clientWidth);
    await click(button(names[0]));
    assert.deepEqual(opened, ['0']);

    const manage = button('All bookmarks');
    button(names[1]).focus();
    await render(235);
    assert.deepEqual(
      barLinks().map((entry) => entry.ariaLabel),
      names.slice(0, 1),
    );
    expectFocus(manage, 'Move focus from an overflowed bookmark');
    await render(120);
    assert.equal(barLinks().length, 0);
    const bar = manage.closest('nav')!.getBoundingClientRect();
    const control = manage.getBoundingClientRect();
    assert.ok(control.height >= 24 && control.right <= bar.right && control.bottom <= bar.bottom);
    await click(manage);

    const search = document.querySelector<HTMLInputElement>('[aria-label="Search bookmarks"]')!;
    expectFocus(search, 'Autofocus bookmark search');
    assert.equal(rows().length, names.length);
    assert.ok(rows().every((row) => row.offsetHeight >= 28 && row.offsetHeight <= 34));
    const list = rows()[0].parentElement!;
    assert.ok(list.scrollHeight > list.clientHeight);
    list.scrollTop = list.scrollHeight;
    assert.ok(list.scrollTop > 0);
    const setSearch = async (text: string) =>
      act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
          search,
          text,
        );
        search.dispatchEvent(new Event('input', { bubbles: true }));
      });

    await setSearch(' NORTH WING ');
    assert.equal(list.scrollTop, 0);
    assert.equal(rows().length, 3);
    await setSearch('/console-1');
    assert.equal(rows().length, 1);
    assert.match(rows()[0].textContent!, /Remote console.*VPN profile unavailable/);
    await click(rows()[0].querySelector('button')!);
    assert.deepEqual(opened, ['0', '1']);

    await setSearch('incomplete');
    assert.equal(rows().length, 1);
    assert.ok(rows()[0].querySelector('button')!.disabled);
    await click(button('Edit Incomplete record'));
    await click(button('Remove Incomplete record'));
    assert.deepEqual(edited, ['2']);
    assert.deepEqual(removed, ['2']);

    await setSearch('nothing matches');
    assert.match(document.querySelector('[role=status]')!.textContent!, /No matching bookmarks/);
    await click(button('Clear search'));
    assert.equal(rows().length, names.length);
    expectFocus(search, 'Refocus search after clearing');

    await act(async () =>
      search.dispatchEvent(
        new KeyboardEvent('keydown', { bubbles: true, cancelable: true, key: 'Escape' }),
      ),
    );
    // Radix restores focus after the closing dialog unmounts.
    const focusDeadline = performance.now() + 2000;
    while (document.activeElement !== manage && performance.now() < focusDeadline) {
      await act(async () => new Promise((resolve) => setTimeout(resolve, 25)));
    }
    assert.ok(
      !document.querySelector('[role=dialog][data-state=open]'),
      'Escape closes the manager',
    );
    expectFocus(manage, 'Restore focus after Escape');
  } finally {
    await act(async () => root.unmount());
  }
};
