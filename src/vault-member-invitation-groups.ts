import type { GroupRef } from '../electron/vault-shared-admin-groups.ts';
import type { GroupAdminPort } from './vault-shared-group-administration.ts';

export function memberInvitationGroupPicker(port: GroupAdminPort, signal: AbortSignal) {
  const details = document.createElement('details');
  details.className = 'member-invitation-groups';
  const summary = document.createElement('summary');
  summary.textContent = 'Groups (optional)';
  const choices = document.createElement('div');
  const notice = document.createElement('p');
  notice.setAttribute('role', 'status');
  const more = document.createElement('button');
  more.type = 'button';
  more.className = 'startup-button startup-button-secondary';
  more.hidden = true;
  details.append(summary, choices, notice, more);
  const selected = new Map<string, GroupRef>();
  let cursor: string | undefined;
  let loaded = false,
    busy = false;
  let revision = 0;

  async function load() {
    if (signal.aborted || busy) return;
    const current = revision;
    busy = true;
    more.disabled = true;
    notice.textContent = 'Loading groups…';
    try {
      const reply = await port({ action: 'list-invitable', ...(cursor ? { after: cursor } : {}) });
      if (signal.aborted || current !== revision) return;
      if (reply.status !== 'ready') {
        if (reply.status !== 'unsupported') throw Error();
        notice.textContent = 'Update the workspace schema to assign groups during enrollment.';
        loaded = true;
        more.hidden = true;
        return;
      }
      loaded = true;
      for (const group of reply.page.entries) {
        if (!('revision' in group)) continue;
        const label = document.createElement('label');
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.onchange = () => {
          if (checkbox.checked && selected.size === 64) {
            checkbox.checked = false;
            notice.textContent = 'Select up to 64 groups.';
            return;
          }
          if (checkbox.checked)
            selected.set(group.id, { groupId: group.id, revision: group.revision });
          else selected.delete(group.id);
          summary.textContent = selected.size
            ? 'Groups (' + selected.size + ' selected)'
            : 'Groups (optional)';
          notice.textContent = '';
        };
        label.append(checkbox, group.name);
        choices.append(label);
      }
      cursor = reply.page.after;
      more.hidden = !cursor;
      more.textContent = 'Load more groups';
      notice.textContent = choices.childElementCount
        ? ''
        : 'No groups are available for initial enrollment.';
    } catch {
      if (signal.aborted || current !== revision) return;
      notice.textContent = 'Could not load groups.';
      more.textContent = 'Retry';
      more.hidden = false;
    } finally {
      if (current === revision) {
        more.disabled = false;
        busy = false;
      }
    }
  }
  details.ontoggle = () => {
    if (details.open && !loaded) void load();
  };
  more.onclick = () => void load();
  return {
    details,
    selection: () =>
      [...selected.values()].sort((a, b) =>
        a.groupId < b.groupId ? -1 : a.groupId > b.groupId ? 1 : 0,
      ),
    refresh() {
      revision++;
      selected.clear();
      choices.replaceChildren();
      summary.textContent = 'Groups (optional)';
      cursor = undefined;
      busy = loaded = false;
      more.hidden = true;
      if (details.open) void load();
    },
  };
}
