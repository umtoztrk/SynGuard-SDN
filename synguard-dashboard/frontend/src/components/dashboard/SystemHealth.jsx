import { describeHealth } from '../../live';

const COLORS = { good: 'text-zinc-300', warning: 'text-amber-400', bad: 'text-red-400' };

// What the controller reports about itself. An empty list is no good news, so it says why there is nothing.
export default function SystemHealth({ connected, status }) {
  const rows = connected ? describeHealth(status?.health) : [];
  if (rows.length === 0) return <p className="text-sm text-zinc-500">The controller does not report anything at the moment.</p>;
  return (
    <dl className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-x-8">
      {rows.map(({ name, text, level }, index) => (
        <div key={index} className="flex flex-wrap justify-between gap-x-4 text-sm py-2 border-t border-zinc-800/50">
          <dt className="text-zinc-500">{name}</dt>
          <dd className={`font-mono text-right break-words ${COLORS[level]}`}>{text}</dd>
        </div>
      ))}
    </dl>
  );
}
