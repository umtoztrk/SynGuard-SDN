import { canSeeAttacks, decidedByModel, describeBlock, describeDropped, describeSender } from '../../live';

function Row({ name, children }) {
  return (
    <div className="flex flex-wrap justify-between items-center gap-x-4 text-sm mb-2 border-t border-zinc-800/50 pt-2">
      <span className="text-zinc-500">{name}</span>
      <span className="font-mono text-right">{children}</span>
    </div>
  );
}

// attacks: those that are not blocked first. The first one is shown in detail.
export default function AttackGaugeWidget({ attacks, connected, status }) {
  const [alert, ...others] = attacks;
  const byModel = decidedByModel(alert);
  const percent = Math.round((alert?.probability ?? 0) * 100);
  const visible = canSeeAttacks(connected, status);
  const block = alert && describeBlock(alert.block);
  const sender = alert && describeSender(alert);

  let state = { text: 'UNKNOWN', color: 'text-amber-400' };
  if (alert) state = { text: 'ATTACK DETECTED', color: 'text-red-500 animate-pulse' };
  else if (visible && status.active_blocks > 0) state = { text: 'ATTACK BLOCKED', color: 'text-amber-400' };
  else if (visible) state = { text: 'NO ATTACK', color: 'text-neonGreen' };

  return (
    <div className="flex flex-col items-center justify-center p-4">
      <div className="relative w-40 h-40">
        <svg className="w-full h-full transform -rotate-90">
          <circle cx="80" cy="80" r="70" fill="none" stroke="#27272a" strokeWidth="12" />
          <circle
            cx="80"
            cy="80"
            r="70"
            fill="none"
            stroke="#ef4444"
            strokeWidth="12"
            strokeDasharray="440"
            strokeDashoffset={alert ? 440 - (440 * (byModel ? percent : 100)) / 100 : 440}
            className="transition-all duration-1000 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-4xl font-bold ${alert ? 'text-red-500' : 'text-zinc-500'}`}>
            {alert ? (byModel ? `${percent}%` : 'RULE') : '–'}
          </span>
          <span className="text-xs text-zinc-400 mt-1">{alert && !byModel ? 'No model decision' : 'Model probability'}</span>
        </div>
      </div>

      <div className="mt-6 w-full bg-zinc-950 rounded-lg p-3 border border-zinc-800">
        <div className="flex flex-wrap justify-between items-center gap-x-4 text-sm mb-2">
          <span className="text-zinc-400">Status</span>
          <span className={`font-semibold ${state.color}`}>{state.text}</span>
        </div>
        <Row name="Active blocks">{visible ? status.active_blocks : '–'}</Row>
        {alert && (
          <>
            <Row name="Block"><span className={block.good ? 'text-neonGreen' : 'text-amber-400'}>{block.text}</span>
              {describeDropped(alert.dropped_packets) && <span className="block text-xs text-zinc-500">{describeDropped(alert.dropped_packets)}</span>}
            </Row>
            <Row name="Sender">
              <span className="text-red-400">{sender.name}</span>
              <span className="block text-xs text-zinc-500">{sender.detail}</span>
            </Row>
            <Row name="Target">{alert.target_ip ?? 'Unknown'}</Row>
            <Row name="Decision time"><span className="text-neonBlue">{alert.decision_time ?? 'Not measured'}</span></Row>
            {!alert.stored && <div className="text-xs text-amber-400 mb-2">Not stored in the archive yet</div>}
            <div className="mt-2 text-xs border-t border-zinc-800 pt-2">
              <span className="block text-zinc-500 mb-1">Decided by</span>
              <span className="text-red-400 font-mono break-words">{alert.reason}</span>
            </div>
            {others.length > 0 && (
              <div className="mt-2 text-xs border-t border-zinc-800 pt-2">
                <span className="block text-zinc-500 mb-1">{others.length} more at the same time</span>
                {others.slice(0, 5).map((other) => (
                  <div key={other.event_id} className="flex flex-wrap justify-between gap-x-4 font-mono">
                    <span className="text-red-400">{describeSender(other).name}</span>
                    <span className={describeBlock(other.block).good ? 'text-neonGreen' : 'text-amber-400'}>{describeBlock(other.block).text}</span>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
