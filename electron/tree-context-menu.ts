export type TreeContextMenuKind = 'background' | 'folder' | 'connection' | 'bookmark';

export type TreeContextMenuAction =
  | 'new-folder'
  | 'new-connection'
  | 'show-credentials'
  | 'duplicate'
  | 'edit'
  | 'delete';

type TreeContextMenuItem = { action: TreeContextMenuAction; label: string } | null;

export function treeContextMenuItems(kind: TreeContextMenuKind): TreeContextMenuItem[] {
  const items: TreeContextMenuItem[] = [
    { action: 'new-folder', label: kind === 'folder' ? 'New subfolder' : 'New folder' },
    {
      action: 'new-connection',
      label: kind === 'folder' ? 'New connection here' : 'New connection',
    },
  ];
  if (kind === 'background') return items;
  items.push(null);
  if (kind === 'connection') {
    items.push(
      { action: 'show-credentials', label: 'Show credentials' },
      { action: 'duplicate', label: 'Duplicate connection' },
      null,
    );
  }
  items.push(
    { action: 'edit', label: kind === 'bookmark' ? 'Edit bookmark' : 'Edit' },
    { action: 'delete', label: kind === 'bookmark' ? 'Remove bookmark' : 'Delete' },
  );
  return items;
}
