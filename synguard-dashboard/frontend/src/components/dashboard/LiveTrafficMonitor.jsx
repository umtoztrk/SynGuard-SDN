import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid } from 'recharts';
import { topFlows } from '../../live';

function FlowTooltip({ active, payload }) {
  const point = payload?.[0]?.payload;
  if (!active || !point) return null;
  return (
    <div className="bg-zinc-900 border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-200">
      <div className="text-zinc-400">{new Date(point.time).toLocaleTimeString()}</div>
      <div className="font-semibold">{point.total} packets/s</div>
      {topFlows(point).map(([flow, rate]) => <div key={flow} className="font-mono">{flow}: {rate}</div>)}
    </div>
  );
}

export default function LiveTrafficMonitor({ points, isAlerting }) {
  const color = isAlerting ? '#ef4444' : '#0bf4f3';
  
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={points} margin={{ top: 5, right: 0, left: -20, bottom: 0 }}>
        <defs>
          <linearGradient id="colorFlow" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={color} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={color} stopOpacity={0}/>
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
        <XAxis 
            dataKey="time" 
            type="number" 
            scale="time" 
            domain={['dataMin', 'dataMax']} 
            tickFormatter={(tick) => new Date(tick).toLocaleTimeString()} 
            stroke="#52525b" 
            fontSize={12} 
            tickMargin={10} 
        />
        <YAxis stroke="#52525b" fontSize={12} tickFormatter={(tick) => (tick >= 1000 ? `${tick / 1000}k` : `${tick}`)} />
        <Tooltip content={<FlowTooltip />} />
        <Area 
            type="monotone" 
            dataKey="total" 
            name="Packets/s"
            stroke={color} 
            strokeWidth={2}
            fillOpacity={1} 
            fill="url(#colorFlow)" 
            isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
