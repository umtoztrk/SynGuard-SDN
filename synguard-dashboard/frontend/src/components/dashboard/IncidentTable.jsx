import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Clock } from 'lucide-react';
import { apiFetch } from '../../api';
import { addPage, describeBlock, describeDropped, describeTarget } from '../../live';

const COLUMNS = ['Time', 'Sender', 'Target', 'Type', 'Block', 'Severity', 'Packets/s', 'Decided by', 'Decision time'];

export default function IncidentTable({ changes }) {
  const [{ rows: incidents, hasOlder }, setIncidents] = useState({ rows: [], hasOlder: false });
  const [state, setState] = useState('loading'); // 'loading' | 'ready' | 'failed'

  // Without "before" the newest page is read
  const load = useCallback(async (before) => {
    try {
      const res = await apiFetch(`/api/incidents${before ? `?before=${before}` : ''}`);
      if (!res.ok) throw new Error(`The server answered with status ${res.status}`);
      const page = await res.json();
      setIncidents((shown) => addPage(shown, page, before));
      setState('ready');
    } catch (err) {
      console.error('Incidents could not be read', err);
      setState('failed');
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(load, 0);
    return () => clearTimeout(timer);
  }, [changes, load]);

  return (
    <div className="flex-1 overflow-auto rounded border border-zinc-800/50">
      {state === 'failed' && (
        <div role="alert" className="flex items-center gap-3 px-4 py-3 text-sm text-red-400 bg-red-500/10 border-b border-red-500/30">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          The archive could not be read. {incidents.length > 0 ? 'The list below may be out of date.' : 'There may be incidents that are not shown.'}
          <button onClick={() => load()} className="underline hover:text-red-300">Try again</button>
        </div>
      )}
      <table className="w-full text-left text-sm whitespace-nowrap">
        <thead className="bg-zinc-900/80 text-xs uppercase text-zinc-400 sticky top-0 backdrop-blur">
          <tr>
            {COLUMNS.map((name) => <th key={name} className="px-4 py-3 border-b border-zinc-800">{name}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-800/50">
          {incidents.length === 0 && state !== 'failed' && (
            <tr>
              <td colSpan={COLUMNS.length} className="px-4 py-8 text-center text-zinc-500">
                {state === 'loading' ? 'Loading...' : 'No incidents recorded.'}
              </td>
            </tr>
          )}
          {incidents.map((incident) => (
            <tr key={incident.id} className="hover:bg-zinc-800/30 transition-colors">
              <td className="px-4 py-3 font-mono text-zinc-400 text-xs">
                <div className="flex items-center gap-2">
                  <Clock className="w-3 h-3" />
                  {new Date(incident.timestamp).toLocaleString()}
                </div>
              </td>
              <td className="px-4 py-3 font-mono text-neonBlue">
                {incident.source_ip ?? 'Unknown'}
                {incident.source_mac && <span className="block text-xs text-zinc-500">{incident.source_mac}</span>}
              </td>
              <td className="px-4 py-3 font-mono text-zinc-300">{describeTarget(incident) ?? '–'}</td>
              <td className="px-4 py-3 text-red-400">{incident.attack_type}</td>
              <td className={`px-4 py-3 text-xs ${describeBlock(incident.block).good ? 'text-neonGreen' : 'text-amber-400'}`}>
                {describeBlock(incident.block).text}
                {describeDropped(incident.dropped_packets) && <span className="block text-zinc-400">{describeDropped(incident.dropped_packets)}</span>}
                {incident.switches && <span className="block text-zinc-500">Switch {incident.switches}</span>}
              </td>
              <td className="px-4 py-3">
                <span className={`inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-medium border ${
                  incident.severity === 'INFO' ? 'bg-zinc-500/10 text-zinc-400 border-zinc-500/20' : 'bg-red-500/10 text-red-500 border-red-500/20'
                }`}>
                  <AlertTriangle className="w-3 h-3" />
                  {incident.severity}
                </span>
              </td>
              <td className="px-4 py-3 font-mono text-zinc-300">{incident.packets_per_second ?? '–'}</td>
              <td className="px-4 py-3 text-xs text-zinc-400 whitespace-normal min-w-48">{incident.reason ?? '–'}</td>
              <td className="px-4 py-3 font-mono text-neonGreen text-xs">{incident.detection_time || 'Not measured'}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {hasOlder && (
        <button onClick={() => load(incidents.at(-1).id)} className="w-full py-3 text-sm text-neonBlue hover:bg-zinc-800/50">
          Show older incidents
        </button>
      )}
    </div>
  );
}
