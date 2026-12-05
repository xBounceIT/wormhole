export type TreeContextMenuKind = 'background' | 'folder' | 'connection' | 'bookmark';

export type TreeContextMenuAction =
  | 'new-folder'
  | 'new-connection'
  | 'show-credentials'
  | 'duplicate'
  | 'edit'
  | 'delete';

export type TreeContextMenuRequest = {
  kind: TreeContextMenuKind;
  x: number;
  y: number;
};

export function isTreeContextMenuRequest(value: unknown): value is TreeContextMenuRequest {
  if (
    !value ||
    typeof value !== 'object' ||
    !('kind' in value) ||
    !('x' in value) ||
    !('y' in value)
  ) {
    return false;
  }
  return (
    (value.kind === 'background' ||
      value.kind === 'folder' ||
      value.kind === 'connection' ||
      value.kind === 'bookmark') &&
    [value.x, value.y].every(
      (coordinate) => typeof coordinate === 'number' && coordinate >= 0 && coordinate <= 65535,
    )
  );
}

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
