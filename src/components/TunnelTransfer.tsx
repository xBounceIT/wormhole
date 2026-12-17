import { useRef, useState } from 'react';
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  ChevronDown,
  FileLock2,
  LoaderCircle,
} from 'lucide-react';
import { backupExportPasswordIsValid } from '@/backup-state';
import { normalizeListSearch } from '@/list-search';
import { SearchField } from './SearchField';
import { TunnelProviderIcon } from './TunnelProviderIcon';
import { Button } from './ui/button';
import { Checkbox } from './ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from './ui/dropdown-menu';
import { Label } from './ui/label';
import { PasswordInput } from './ui/password-input';

const english = {
  menu: 'Import / Export',
  export: 'Export tunnels',
  import: 'Import tunnels',
  save: 'Export',
  open: 'Import',
  preview: 'Preview',
  add: 'Add',
  skip: 'Skip',
  relinkAction: 'Relink',
  review:
    'Existing names will be skipped. VPN sign-ins and downloaded profiles are not transferred. Sign in again when prompted.',
  cancel: 'Cancel',
  close: 'Close',
  exportHint:
    'Save selected tunnels and their stored credentials in one encrypted file. Saved connections stay here.',
  importHint:
    'Use the master password chosen when the file was exported. Existing tunnels and workspace security settings stay unchanged.',
  search: 'Search by tunnel name or provider',
  clearSearch: 'Clear search',
  noMatches: 'No matching tunnels',
  select: 'Select all',
  selectResults: 'Select all results',
  hidden: (count: number) => `${count} hidden`,
  selected: 'selected',
  limit: 'Select up to 256 tunnels.',
  password: 'Master password',
  confirm: 'Confirm password',
  length: 'Use 8–128 characters. You’ll need this password to import the file.',
  mismatch: 'The passwords do not match.',
  successExport: 'Tunnels exported',
  successImport: 'Tunnels imported',
  skipped: 'Skipped (name already in use)',
  credentials: 'Linked SSH credentials',
  relink:
    'Edit these tunnels to reconnect a saved SSH connection or a missing Fortinet SSL fallback.',
  relinkCount: 'Tunnels to relink',
  retry: 'Incorrect master password or damaged file. Check the password and try again.',
  invalid: 'Invalid or unsupported tunnel file. No tunnels were imported.',
  failedExport:
    'Could not export. Check the selected tunnels, their credentials and the destination.',
  failedImport: 'Could not import. Check the file and unlock the system keychain.',
  refresh: 'Import completed. Reopen the workspace to refresh the list.',
  ssh: 'Manual SSH credentials are copied as new local entries. Reconnect saved jump connections and verify host keys after import.',
};
const italian: typeof english = {
  menu: 'Importa / Esporta',
  export: 'Esporta tunnel',
  import: 'Importa tunnel',
  save: 'Esporta',
  open: 'Importa',
  preview: 'Anteprima',
  add: 'Aggiungi',
  skip: 'Ignora',
  relinkAction: 'Ricollega',
  review:
    'I nomi già presenti verranno ignorati. Le sessioni VPN e i profili scaricati in cache restano sul dispositivo di origine. Accedi di nuovo quando richiesto.',
  cancel: 'Annulla',
  close: 'Chiudi',
  exportHint:
    'Salva i tunnel selezionati e le relative credenziali in un unico file cifrato. Le connessioni salvate restano qui.',
  importHint:
    'Usa la master password scelta durante l’esportazione. I tunnel esistenti e le impostazioni di sicurezza restano invariati.',
  search: 'Cerca per nome del tunnel o provider',
  clearSearch: 'Cancella ricerca',
  noMatches: 'Nessun tunnel trovato',
  select: 'Seleziona tutti',
  selectResults: 'Seleziona i risultati',
  hidden: (count) => (count === 1 ? '1 nascosto' : `${count} nascosti`),
  selected: 'selezionati',
  limit: 'Seleziona fino a 256 tunnel.',
  password: 'Master password',
  confirm: 'Conferma password',
  length: 'Usa da 8 a 128 caratteri. Questa password servirà per importare il file.',
  mismatch: 'Le password non coincidono.',
  successExport: 'Tunnel esportati',
  successImport: 'Tunnel importati',
  skipped: 'Ignorati per nome già in uso',
  credentials: 'Credenziali SSH collegate',
  relink:
    'Modifica i tunnel per ricollegare la connessione SSH salvata o il tunnel Fortinet SSL di riserva mancante.',
  relinkCount: 'Tunnel da ricollegare',
  retry: 'Master password errata o file danneggiato. Controlla la password e riprova.',
  invalid: 'File dei tunnel non valido o non supportato. Nessun tunnel importato.',
  failedExport:
    'Esportazione non riuscita. Verifica i tunnel selezionati, le credenziali e la destinazione.',
  failedImport: 'Importazione non riuscita. Verifica il file e sblocca il portachiavi di sistema.',
  refresh: 'Importazione completata. Riapri lo spazio di lavoro per aggiornare l’elenco.',
  ssh: 'Le credenziali SSH manuali vengono copiate come nuove voci locali. Dopo l’importazione ricollega le connessioni SSH salvate e verifica le chiavi host.',
};
const labels = navigator.language.toLowerCase().startsWith('it') ? italian : english;
type Props = { tunnels: WormholeWorkspaceTunnel[]; onImported: () => Promise<void> };
type Action = { mode: 'export' } | { mode: 'import'; file: string };

export function TunnelTransfer(props: Props) {
  const trigger = useRef<HTMLButtonElement>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [failed, setFailed] = useState(false);
  const [selecting, setSelecting] = useState(false);
  async function selectFile() {
    setSelecting(true);
    setFailed(false);
    try {
      const file = await window.wormhole?.selectTunnelsForImport();
      if (file) setAction({ mode: 'import', file });
    } catch {
      setFailed(true);
    } finally {
      setSelecting(false);
    }
  }
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            className="!text-xs"
            size="sm"
            variant="outline"
            ref={trigger}
            disabled={selecting || !window.wormhole}
          >
            {labels.menu}
            <ChevronDown data-icon="inline-end" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          align="end"
          className="w-48"
          onCloseAutoFocus={(event) => {
            if (action) event.preventDefault();
          }}
        >
          <DropdownMenuItem onSelect={() => void selectFile()}>
            <ArrowDownToLine />
            {labels.import}
          </DropdownMenuItem>
          <DropdownMenuItem
            disabled={!props.tunnels.length}
            onSelect={() => {
              setFailed(false);
              setAction({ mode: 'export' });
            }}
          >
            <ArrowUpFromLine />
            {labels.export}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {failed && (
        <p role="alert" className="w-full text-xs text-destructive">
          {labels.failedImport}
        </p>
      )}
      {action && (
        <TransferDialog
          {...props}
          action={action}
          close={() => {
            if (action.mode === 'import') window.wormhole?.clearTunnelImportSelection();
            setAction(null);
          }}
          restoreFocus={(event) => {
            event.preventDefault();
            if (document.activeElement === document.body)
              trigger.current?.focus({ preventScroll: true });
          }}
        />
      )}
    </>
  );
}

function TransferDialog({
  action,
  tunnels,
  onImported,
  close,
  restoreFocus,
}: Props & { action: Action; close: () => void; restoreFocus: (event: Event) => void }) {
  const exporting = action.mode === 'export';
  const [selection, setSelection] = useState(new Set<string>());
  const [search, setSearch] = useState('');
  const searchInput = useRef<HTMLInputElement>(null);
  const [error, setError] = useState('');
  const [preview, setPreview] = useState<WormholeTunnelPreview | null>(null);
  const [result, setResult] = useState<WormholeTunnelTransferResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [passwordState, setPasswordState] = useState<'empty' | 'mismatch' | 'ready'>('empty');
  // The filter scopes only the visible checkboxes. Export always uses the full selection.
  const selected = tunnels.filter((t) => selection.has(t.id));
  const query = normalizeListSearch(search);
  const visible = query
    ? tunnels.filter(
        ({ name, kind }) =>
          name.toLowerCase().includes(query) || kind.toLowerCase().includes(query),
      )
    : tunnels;
  const visibleSelected = query
    ? visible.filter((t) => selection.has(t.id)).length
    : selected.length;
  const hiddenSelected = selected.length - visibleSelected;
  const exceedsLimit = hiddenSelected + visible.length > 256;
  const valid =
    passwordState === 'ready' && (!exporting || (selected.length > 0 && selected.length <= 256));
  function select(items: WormholeWorkspaceTunnel[], checked: boolean) {
    setSelection((current) => {
      const next = new Set(current);
      for (const { id } of items) {
        if (checked) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  }
  function validate(form: HTMLFormElement) {
    const values = new FormData(form);
    const password = String(values.get('password') ?? '');
    const confirmation = String(values.get('confirmation') ?? '');
    const length = [...password.normalize('NFC')].length;
    const mismatch =
      exporting && confirmation && !backupExportPasswordIsValid(password, confirmation, true);
    setPasswordState(
      mismatch
        ? 'mismatch'
        : password.trim() && length >= 8 && length <= 128 && (!exporting || confirmation)
          ? 'ready'
          : 'empty',
    );
    setError('');
  }
  async function submit(form: HTMLFormElement) {
    const api = window.wormhole;
    if (!api || busy || !valid) return;
    setError('');
    setBusy(true);
    const password = String(new FormData(form).get('password'));
    const clearPassword = () => {
      for (const field of form.querySelectorAll<HTMLInputElement>('input[name]')) field.value = '';
      setPasswordState('empty');
      setPreview(null);
    };
    if (exporting) clearPassword();
    try {
      if (!exporting && !preview) {
        const plan = await api.previewTunnels(password);
        if ('error' in plan) {
          clearPassword();
          setError(plan.error === 'password' ? labels.retry : labels.invalid);
        } else setPreview(plan);
        return;
      }
      const receipt = exporting
        ? await api.exportTunnels(
            selected.map((t) => t.id),
            password,
          )
        : await api.importTunnels(password);
      if (!receipt) return;
      if ('error' in receipt) {
        clearPassword();
        setError(receipt.error === 'password' ? labels.retry : labels.invalid);
        return;
      }
      clearPassword();
      setResult(receipt);
      if (!exporting && receipt.count) {
        try {
          await onImported();
        } catch {
          setError(labels.refresh);
        }
      }
    } catch {
      clearPassword();
      setError(exporting ? labels.failedExport : labels.failedImport);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) close();
      }}
    >
      <DialogContent
        onCloseAutoFocus={restoreFocus}
        onEscapeKeyDown={(event) => {
          if (search && event.target === searchInput.current) {
            event.preventDefault();
            setSearch('');
          }
        }}
        showCloseButton={!busy}
        className="max-h-[calc(100vh-2rem)] overflow-y-auto border-border/70 bg-card text-card-foreground sm:max-w-lg"
      >
        <DialogHeader>
          <DialogTitle>{labels[action.mode]}</DialogTitle>
          <DialogDescription>
            {exporting ? labels.exportHint : preview ? labels.review : labels.importHint}
          </DialogDescription>
        </DialogHeader>
        {action.mode === 'import' && (
          <div className="flex items-center gap-2 rounded-lg border p-3 text-xs">
            <FileLock2 className="size-4 shrink-0 text-muted-foreground" />
            <span className="truncate">{action.file}</span>
          </div>
        )}
        {result ? (
          <>
            <dl className="grid gap-2 rounded-lg border bg-muted/30 p-3 text-xs" role="status">
              <div className="flex justify-between font-medium">
                <dt>{exporting ? labels.successExport : labels.successImport}</dt>
                <dd>{result.count}</dd>
              </div>
              {!exporting && (
                <div className="flex justify-between">
                  <dt>{labels.skipped}</dt>
                  <dd>{result.skipped}</dd>
                </div>
              )}
              {result.credentials > 0 && (
                <div className="flex justify-between">
                  <dt>{labels.credentials}</dt>
                  <dd>{result.credentials}</dd>
                </div>
              )}
              {result.relink > 0 && (
                <div className="flex justify-between">
                  <dt>{labels.relinkCount}</dt>
                  <dd>{result.relink}</dd>
                </div>
              )}
            </dl>
            {result.relink > 0 && <p className="text-xs text-muted-foreground">{labels.relink}</p>}
            {error && (
              <p role="alert" className="text-xs text-destructive">
                {error}
              </p>
            )}
            <DialogFooter>
              <Button size="sm" onClick={close} disabled={busy}>
                {labels.close}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <form
            className="grid min-w-0 gap-4"
            onInput={(e) => {
              if (e.target !== searchInput.current) validate(e.currentTarget);
            }}
            onSubmit={(e) => {
              e.preventDefault();
              void submit(e.currentTarget);
            }}
          >
            {exporting && (
              <div className="grid min-w-0 gap-2 [&_label]:px-3">
                <SearchField
                  ref={searchInput}
                  className="[&>svg]:size-4"
                  type="search"
                  aria-label={labels.search}
                  placeholder={labels.search}
                  clearLabel={labels.clearSearch}
                  autoComplete="off"
                  disabled={busy}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  onClear={() => setSearch('')}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') e.preventDefault();
                  }}
                />
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <Label className="cursor-pointer text-xs">
                    <Checkbox
                      disabled={busy || !visible.length || exceedsLimit}
                      checked={visible.length > 0 && visibleSelected === visible.length}
                      onCheckedChange={(checked) => select(visible, checked === true)}
                    />
                    {query ? `${labels.selectResults} (${visible.length})` : labels.select}
                  </Label>
                  <span className="pr-3 text-muted-foreground tabular-nums" aria-live="polite">
                    {selected.length} / {tunnels.length} {labels.selected}
                    {hiddenSelected > 0 && ` · ${labels.hidden(hiddenSelected)}`}
                  </span>
                </div>
                {exceedsLimit && <p className="text-xs text-muted-foreground">{labels.limit}</p>}
                <div className="h-[min(26vh,13rem)] min-w-0 divide-y overflow-y-auto rounded-lg inset-ring inset-ring-border">
                  {!visible.length && (
                    <p
                      aria-live="polite"
                      className="grid h-full place-items-center text-xs text-muted-foreground"
                    >
                      {labels.noMatches}
                    </p>
                  )}
                  {visible.map((t) => (
                    <Label
                      key={t.id}
                      className="min-w-0 cursor-pointer py-2 text-xs hover:bg-muted/50"
                    >
                      <Checkbox
                        checked={selection.has(t.id)}
                        disabled={busy || (!selection.has(t.id) && selected.length >= 256)}
                        onCheckedChange={(checked) => select([t], checked === true)}
                      />
                      <TunnelProviderIcon kind={t.kind} />
                      <span className="min-w-0 flex-1 truncate">{t.name}</span>
                      <span className="max-w-[45%] truncate font-normal text-muted-foreground">
                        {t.kind}
                      </span>
                    </Label>
                  ))}
                </div>
                {selected.some((t) => t.kind === 'SSH tunnel (jump host)') && (
                  <p className="text-[11px] leading-relaxed text-muted-foreground">{labels.ssh}</p>
                )}
              </div>
            )}
            {preview && <ImportPreview plan={preview} />}
            <div className={preview ? 'hidden' : 'grid gap-2'}>
              <Label htmlFor="transfer-password">{labels.password}</Label>
              <PasswordInput
                id="transfer-password"
                name="password"
                maxLength={1024}
                autoComplete={exporting ? 'new-password' : 'current-password'}
                autoFocus={!exporting}
                disabled={busy}
                required
              />
              {exporting && (
                <p className="text-[11px] leading-relaxed text-muted-foreground">{labels.length}</p>
              )}
            </div>
            {exporting && (
              <div className="grid gap-2">
                <Label htmlFor="transfer-confirm">{labels.confirm}</Label>
                <PasswordInput
                  id="transfer-confirm"
                  name="confirmation"
                  maxLength={1024}
                  autoComplete="new-password"
                  disabled={busy}
                  required
                />
              </div>
            )}
            {(error || passwordState === 'mismatch') && (
              <p role="alert" className="text-xs text-destructive">
                {error || labels.mismatch}
              </p>
            )}
            <DialogFooter>
              <Button type="button" size="sm" variant="outline" disabled={busy} onClick={close}>
                {preview?.count === 0 ? labels.close : labels.cancel}
              </Button>
              {preview?.count !== 0 && (
                <Button type="submit" size="sm" disabled={busy || !valid}>
                  {busy && <LoaderCircle className="animate-spin" />}
                  {exporting ? labels.save : preview ? labels.open : labels.preview}
                </Button>
              )}
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function ImportPreview({ plan }: { plan: WormholeTunnelPreview }) {
  return (
    <div className="grid gap-3 text-xs">
      <div className="grid grid-cols-2 gap-2">
        {[
          [labels.open, plan.count],
          [labels.skipped, plan.skipped],
        ].map(([label, count]) => (
          <div key={label} className="rounded-md bg-muted/50 px-3 py-2">
            <p className="text-lg font-semibold">{count}</p>
            <p className="text-muted-foreground">{label}</p>
          </div>
        ))}
      </div>
      <ul className="max-h-48 divide-y overflow-y-auto rounded-lg border">
        {plan.preview.map((t) => (
          <li key={t.name} className="flex items-center gap-2 px-3 py-2">
            <TunnelProviderIcon kind={t.kind} />
            <span className="min-w-0 flex-1 truncate font-medium">{t.name}</span>
            <span className="truncate text-muted-foreground">{t.kind}</span>
            <span className={t.skip ? 'text-muted-foreground' : 'font-medium'}>
              {t.skip ? labels.skip : t.relink ? labels.relinkAction : labels.add}
            </span>
          </li>
        ))}
      </ul>
      {plan.relink > 0 && <p className="text-muted-foreground">{labels.relink}</p>}
      {plan.credentials > 0 && <p className="text-muted-foreground">{labels.ssh}</p>}
    </div>
  );
}
