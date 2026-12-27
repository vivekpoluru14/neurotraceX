import React, { useState } from 'react';
import { MalwareSample, NetworkPacket } from '../types';
import { Network, Lock, ShieldAlert, Cpu, Radio, Globe } from 'lucide-react';

interface WiresharkInspectorProps {
  selectedSample: MalwareSample;
}

export const WiresharkInspector: React.FC<WiresharkInspectorProps> = ({ selectedSample }) => {
  const [selectedPacketId, setSelectedPacketId] = useState<number>(
    selectedSample?.networkTelemetry?.[0]?.id || 101
  );

  if (!selectedSample) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center space-y-4 text-center font-mono py-16 bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl">
        <Network className="w-12 h-12 text-slate-500 animate-pulse" />
        <h3 className="text-lg font-bold text-slate-300">NO SAMPLE SELECTED</h3>
        <p className="text-xs text-slate-400">Please select or upload a sample to view network packet captures.</p>
      </div>
    );
  }

  const activePacket = selectedSample.networkTelemetry.find(p => p.id === selectedPacketId) || selectedSample.networkTelemetry[0];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-400 border border-cyan-800">
              WIRESHARK PCAP TELEMETRY
            </span>
            <span className="text-xs font-mono text-emerald-400">JA3/JA4 FINGERPRINT ENGINE</span>
          </div>
          <h2 className="text-xl font-bold font-mono text-white mt-1">
            Network Packet Stream & C2 Channel Inspector
          </h2>
          <p className="text-xs text-slate-400">
            Reconstruct TCP socket streams, HTTP GET/POST heartbeats, and encrypted TLS handshakes from infected host memory.
          </p>
        </div>

        <div className="flex items-center space-x-2 font-mono text-xs text-cyan-300 bg-slate-950 px-3 py-2 rounded-xl border border-slate-800">
          <Globe className="w-4 h-4 text-cyan-400" />
          <span>Active C2 Target: <strong>185.234.218.42:443</strong></span>
        </div>
      </div>

      {/* Main Network Telemetry Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Packet Stream Table */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <Network className="w-4 h-4 text-cyan-400" />
              <span>CAPTURED PACKET STREAM ({selectedSample.networkTelemetry.length} RECORDED)</span>
            </h3>
            <span className="text-[10px] font-mono text-rose-400 bg-rose-950 px-2 py-0.5 rounded border border-rose-800">
              C2 BEACON DETECTED
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-2.5">NO</th>
                  <th className="p-2.5">TIME</th>
                  <th className="p-2.5">SOURCE</th>
                  <th className="p-2.5">DESTINATION</th>
                  <th className="p-2.5">PROTO</th>
                  <th className="p-2.5">INFO</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {selectedSample.networkTelemetry.map((p) => {
                  const isSelected = p.id === selectedPacketId;
                  return (
                    <tr
                      key={p.id}
                      onClick={() => setSelectedPacketId(p.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/80 text-cyan-200' : 'hover:bg-slate-800/50 text-slate-300'
                      }`}
                    >
                      <td className="p-2.5 font-bold text-slate-400">{p.id}</td>
                      <td className="p-2.5 text-slate-400">{p.timestampSec.toFixed(2)}s</td>
                      <td className="p-2.5">{p.sourceIp}:{p.sourcePort}</td>
                      <td className="p-2.5 font-semibold text-rose-300">{p.destIp}:{p.destPort}</td>
                      <td className="p-2.5">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                          p.protocol === 'TLS' ? 'bg-purple-950 text-purple-300' :
                          p.protocol === 'HTTP' ? 'bg-emerald-950 text-emerald-300' : 'bg-blue-950 text-blue-300'
                        }`}>
                          {p.protocol}
                        </span>
                      </td>
                      <td className="p-2.5 text-slate-200 max-w-xs truncate">{p.info}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Col: Packet Details & Hex Payload Inspector */}
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-2xl space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                <Radio className="w-4 h-4 text-cyan-400" />
                <span>PACKET #{activePacket?.id || 101} DETAILS</span>
              </h3>
              <span className="text-cyan-400 text-[10px]">{activePacket?.length} bytes</span>
            </div>

            <div className="space-y-2 bg-slate-950 p-3 rounded-xl border border-slate-800 text-[11px]">
              <div><span className="text-slate-500">Source IP:</span> <span className="text-white">{activePacket?.sourceIp}:{activePacket?.sourcePort}</span></div>
              <div><span className="text-slate-500">Dest C2 IP:</span> <span className="text-rose-400 font-bold">{activePacket?.destIp}:{activePacket?.destPort}</span></div>
              <div><span className="text-slate-500">Protocol:</span> <span className="text-cyan-400 font-bold">{activePacket?.protocol}</span></div>
              <div><span className="text-slate-500">Packet Info:</span> <span className="text-slate-200">{activePacket?.info}</span></div>
            </div>

            {/* Hex Payload Snippet */}
            <div className="space-y-2">
              <span className="text-xs font-bold text-slate-300 block">RAW C2 SOCKET PAYLOAD (HEX)</span>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 text-rose-300 font-mono text-[11px] leading-relaxed break-all">
                {activePacket?.hexPayload || '16 03 01 01 FC 01 00 01 F8 03 03 B4 2F AF 99 12'}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
