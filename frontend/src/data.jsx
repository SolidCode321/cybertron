// Shared, polled data every page needs: the user's devices, the console's own addresses
// (for the name resolver), and alerts (for the home status and the nav badge).
import { createContext, useContext, useMemo } from 'react';
import { api } from './api.js';
import { usePoll } from './usePoll.js';
import { buildDirectory } from './people.js';

const DataContext = createContext(null);

const loadAlerts = () => api.alerts(200);

export function DataProvider({ children }) {
  const agents = usePoll(api.agents, 30000);
  const consoleInfo = usePoll(api.consoleInfo, 300000);
  const alerts = usePoll(loadAlerts, 15000);
  const me = usePoll(api.me, 120000);
  const incidents = usePoll(api.incidents, 15000);

  const value = useMemo(
    () => ({
      agents,
      alerts,
      incidents,
      me,
      // viewers are read-only; until /auth/me answers we assume a writer (the API still enforces it)
      canWrite: me.data?.role !== 'viewer',
      consoleInfo: consoleInfo.data,
      directory: buildDirectory(agents.data || [], consoleInfo.data),
    }),
    [agents, alerts, incidents, me, consoleInfo.data],
  );
  return <DataContext.Provider value={value}>{children}</DataContext.Provider>;
}

export function useData() {
  return useContext(DataContext);
}
