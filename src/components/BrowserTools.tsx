import { useState, type RefObject } from 'react';
import { Popover } from 'radix-ui';
import {
  Download,
  FileText,
  FolderOpen,
  LoaderCircle,
  Minus,
  Plus,
  Trash2,
  X,
  ZoomIn,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { BrowserCommand } from './WebSurface';

export type BrowserTool = 'zoom' | 'downloads';
type Tab = WormholeWebBrowserState['tabs'][number];

const italian = /^it(?:-|$)/i.test(navigator.language);
const labels = italian
  ? {
      zoom: 'Zoom pagina',
      downloads: 'Download',
      close: 'Chiudi',
      reset: 'Ripristina',
      decrease: 'Riduci zoom',
      increase: 'Aumenta zoom',
      empty: 'Nessun download in questa scheda',
      saving: 'Download in corso…',
      completed: 'Completato',
      failed: 'Download non riuscito. Riprova dalla pagina.',
      cancelled: 'Annullato',
      unavailable: 'File mancante o modificato',
      trashing: 'Spostamento nel cestino…',
      cancel: 'Annulla download',
      reveal: 'Mostra nella cartella',
      trash: 'Sposta nel cestino',
      revealError: 'Impossibile mostrare la cartella',
      trashError: 'Impossibile spostare nel cestino',
    }
  : {
      zoom: 'Page zoom',
      downloads: 'Downloads',
      close: 'Close',
      reset: 'Reset',
      decrease: 'Zoom out',
      increase: 'Zoom in',
      empty: 'No downloads in this tab',
      saving: 'Downloading…',
      completed: 'Completed',
      failed: 'Download failed. Try again from the page.',
      cancelled: 'Cancelled',
      unavailable: 'File missing or changed',
      trashing: 'Moving to trash…',
      cancel: 'Cancel download',
      reveal: 'Show in folder',
      trash: 'Move to trash',
      revealError: 'Could not show folder',
      trashError: 'Could not move to trash',
    };

export function BrowserTools({
  open,
  setOpen,
  boundary,
  ready,
  canZoom,
  zoomPercent,
  tab,
  command,
}: {
  open?: BrowserTool;
  setOpen: (tool?: BrowserTool) => void;
  boundary: RefObject<HTMLElement | null>;
  ready: boolean;
  canZoom: boolean;
  zoomPercent: number;
  tab?: Tab;
  command: BrowserCommand;
}) {
  const latest = tab?.downloads?.[0];
  const failed = latest?.status === 'failed' || latest?.status === 'unavailable';
  return (
    <div className="flex shrink-0 items-center gap-0.5">
      {(['zoom', 'downloads'] as const).map((tool) => (
        <Popover.Root
          key={tool}
          modal
          open={open === tool}
          onOpenChange={(next) => setOpen(next ? tool : undefined)}
        >
          <Popover.Trigger asChild>
            <Button
              type="button"
              aria-label={labels[tool]}
              title={labels[tool]}
              disabled={tool === 'zoom' ? !canZoom : !ready}
              variant="ghost"
              size="icon"
              className="relative size-7 rounded-full p-0 @max-[340px]:size-6"
            >
              {tool === 'zoom' ? (
                <ZoomIn />
              ) : (
                <>
                  <Download />
                  {latest && latest.status !== 'cancelled' ? (
                    <span
                      aria-hidden="true"
                      className={`absolute right-0.5 bottom-0.5 size-1.5 rounded-full ring-2 ring-background ${failed ? 'bg-destructive' : latest.status === 'saving' ? 'animate-pulse bg-blue-500' : 'bg-emerald-500'}`}
                    />
                  ) : null}
                </>
              )}
            </Button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              align="end"
              sideOffset={6}
              collisionPadding={6}
              collisionBoundary={boundary.current}
              aria-label={labels[tool]}
              className="z-50 flex max-h-[var(--radix-popover-content-available-height)] w-80 max-w-[var(--radix-popover-content-available-width)] flex-col overflow-hidden rounded-xl border border-border bg-popover text-sm text-popover-foreground shadow-lg outline-none"
              onOpenAutoFocus={(event) => {
                const input = (event.target as HTMLElement).querySelector('input');
                if (input) {
                  event.preventDefault();
                  input.focus();
                }
              }}
            >
              <div className="flex shrink-0 items-center justify-between gap-2 px-4 py-2">
                <h2 className="font-semibold">{labels[tool]}</h2>
                <Popover.Close asChild>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={labels.close}
                    title={labels.close}
                  >
                    <X />
                  </Button>
                </Popover.Close>
              </div>
              {tool === 'zoom' ? (
                <ZoomPanel
                  initial={zoomPercent}
                  onChange={(zoomPercent) => command('set-zoom', { tabId: tab?.id, zoomPercent })}
                />
              ) : (
                <DownloadList tab={tab} command={command} />
              )}
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      ))}
      <span className="sr-only" role="status">
        {latest && labels[latest.status]}
      </span>
    </div>
  );
}

function ZoomPanel({
  initial,
  onChange,
}: {
  initial: number;
  onChange: (percent: number) => void;
}) {
  const [value, setValue] = useState(initial);
  function change(percent: number) {
    setValue(percent);
    onChange(percent);
  }
  return (
    <div className="min-h-0 overflow-y-auto px-4 pb-3">
      <div className="flex items-center gap-2">
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={labels.decrease}
          title={labels.decrease}
          disabled={value <= 50}
          onClick={() => change(value - 10)}
        >
          <Minus />
        </Button>
        <input
          type="range"
          aria-label={labels.zoom}
          aria-valuetext={value + '%'}
          min={50}
          max={300}
          step={10}
          value={value}
          onChange={(event) => change(event.currentTarget.valueAsNumber)}
          className="min-w-0 flex-1 cursor-pointer accent-primary"
        />
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={labels.increase}
          title={labels.increase}
          disabled={value >= 300}
          onClick={() => change(value + 10)}
        >
          <Plus />
        </Button>
      </div>
      <div className="mt-2 flex items-center justify-between">
        <output className="font-medium tabular-nums">{value}%</output>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={value === 100}
          onClick={() => change(100)}
        >
          {labels.reset}
        </Button>
      </div>
    </div>
  );
}

function DownloadList({ tab, command }: { tab?: Tab; command: BrowserCommand }) {
  if (!tab?.downloads?.length)
    return (
      <p className="px-4 pt-2 pb-6 text-center text-xs text-muted-foreground">{labels.empty}</p>
    );
  return (
    <ul className="min-h-0 divide-y divide-border overflow-y-auto overscroll-contain">
      {tab.downloads.map(({ id, name, status, actionError }) => {
        const label =
          actionError === 'reveal'
            ? labels.revealError
            : actionError === 'trash'
              ? labels.trashError
              : labels[status];
        const error = actionError || status === 'failed' || status === 'unavailable';
        return (
          <li key={id} className="flex items-center gap-2 px-3 py-2.5">
            {status === 'saving' || status === 'trashing' ? (
              <LoaderCircle className="size-4 shrink-0 animate-spin" />
            ) : (
              <FileText className="size-4 shrink-0 text-muted-foreground" />
            )}
            <div className="min-w-0 flex-1">
              <p dir="auto" title={name} className="truncate text-[13px] font-medium">
                {name}
              </p>
              <p
                role={error ? 'alert' : undefined}
                className={`break-words text-xs ${error ? 'text-destructive' : 'text-muted-foreground'}`}
              >
                {label}
              </p>
            </div>
            {status === 'saving' ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label={labels.cancel + ' ' + name}
                title={labels.cancel}
                onClick={() => command('cancel-download', { tabId: tab.id, downloadId: id })}
              >
                <X />
              </Button>
            ) : null}
            {status === 'completed' ? (
              <div className="flex items-center">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={labels.reveal + ' ' + name}
                  title={labels.reveal}
                  onClick={() => command('reveal-download', { tabId: tab.id, downloadId: id })}
                >
                  <FolderOpen />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="hover:text-destructive"
                  aria-label={labels.trash + ' ' + name}
                  title={labels.trash}
                  onClick={() => command('trash-download', { tabId: tab.id, downloadId: id })}
                >
                  <Trash2 />
                </Button>
              </div>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}
