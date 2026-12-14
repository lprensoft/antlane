/**
 * Helpers for managing proxy group expand/collapse state.
 */

export function isProxyGroupCollapsed(
  groupName: string,
  defaultCollapsed: boolean,
  overrides: Record<string, boolean>,
  searchQuery: string,
): boolean {
  if (searchQuery.trim().length > 0) {
    return false;
  }
  if (Object.prototype.hasOwnProperty.call(overrides, groupName)) {
    return overrides[groupName];
  }
  return defaultCollapsed;
}

export function areAllGroupsCollapsed(
  groupNames: string[],
  defaultCollapsed: boolean,
  overrides: Record<string, boolean>,
): boolean {
  if (groupNames.length === 0) return false;
  return groupNames.every((name) =>
    Object.prototype.hasOwnProperty.call(overrides, name)
      ? overrides[name]
      : defaultCollapsed,
  );
}

export function toggleSingleGroupCollapse(
  prev: Record<string, boolean>,
  groupName: string,
  defaultCollapsed: boolean,
): Record<string, boolean> {
  const current = Object.prototype.hasOwnProperty.call(prev, groupName)
    ? prev[groupName]
    : defaultCollapsed;
  const nextValue = !current;
  if (nextValue === defaultCollapsed) {
    if (!Object.prototype.hasOwnProperty.call(prev, groupName)) {
      return prev;
    }
    const next = { ...prev };
    delete next[groupName];
    return next;
  }
  return { ...prev, [groupName]: nextValue };
}

export function setAllGroupsCollapsed(
  prev: Record<string, boolean>,
  groupNames: string[],
  collapsed: boolean,
  defaultCollapsed: boolean,
): Record<string, boolean> {
  const next = { ...prev };
  for (const name of groupNames) {
    if (collapsed === defaultCollapsed) {
      delete next[name];
    } else {
      next[name] = collapsed;
    }
  }
  return next;
}
