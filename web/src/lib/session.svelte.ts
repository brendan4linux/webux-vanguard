import type { FleetNode, Operator } from './api';

// Shared signed-in operator, set by App after /api/auth/state.
export const session = $state<{ operator: Operator | null }>({ operator: null });

export const isAdmin = () => session.operator?.role === 'admin';

// Fleet counts shown in the Topbar; updated by any page that loads /api/nodes.
export const fleet = $state({ online: 0, total: 0 });

export function noteFleet(nodes: FleetNode[]) {
  fleet.total = nodes.length;
  fleet.online = nodes.filter(n => n.status === 'online').length;
}
